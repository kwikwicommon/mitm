package mitm

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"sync/atomic"
)

// Keep the observation prefix in memory. Only the tail of a large body needs
// staging while the proxy is still forwarding bytes. It is never stored in
// plaintext and never needs to be assembled into a contiguous second copy.
const (
	MaxCaptureBodyBuffer = streamLargeBodiesThresholdBytes
	captureBlockBytes    = 64 << 10
)

var largeCaptureSlots = make(chan struct{}, 16)

// CapturedStreamBody is immutable once handed to an event sink. The producer
// owns the first reference. A lane must retain it before returning success and
// release its reference on ack, discard or retirement.
type CapturedStreamBody struct {
	owners atomic.Int32
	file   *os.File
	aead   cipher.AEAD
	prefix []byte
	size   int
}

func openStreamBody(prefix []byte) (*CapturedStreamBody, error) {
	select {
	case largeCaptureSlots <- struct{}{}:
	default:
		return nil, fmt.Errorf("capture staging capacity exhausted")
	}
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		<-largeCaptureSlots
		return nil, err
	}
	block, err := aes.NewCipher(key[:])
	clear(key[:])
	if err != nil {
		<-largeCaptureSlots
		return nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		<-largeCaptureSlots
		return nil, err
	}
	file, err := openPrivateCaptureSpool()
	if err != nil {
		<-largeCaptureSlots
		return nil, err
	}
	body := &CapturedStreamBody{file: file, aead: aead, prefix: prefix, size: len(prefix)}
	body.owners.Store(1)
	return body, nil
}

func (b *CapturedStreamBody) Retain() {
	b.owners.Add(1)
}

func (b *CapturedStreamBody) Release() {
	if b.owners.Add(-1) == 0 {
		_ = b.file.Close()
		b.aead, b.prefix = nil, nil
		<-largeCaptureSlots
	}
}

func (b *CapturedStreamBody) Size() int {
	return b.size
}

// ReadAt authenticates each fixed-size block independently. Offset and length
// are included in the tag so blocks cannot be reordered or substituted.
func (b *CapturedStreamBody) ReadAt(dst []byte, offset int64) (int, error) {
	if offset < 0 || offset > int64(b.size) {
		return 0, fmt.Errorf("invalid body offset")
	}
	pos := int(offset)
	n := 0
	if pos < len(b.prefix) {
		n = copy(dst, b.prefix[pos:])
		pos += n
	}
	if n < len(dst) && pos < b.size {
		stride := captureBlockBytes + b.aead.Overhead()
		scratch := make([]byte, stride)
		defer clear(scratch)
		for n < len(dst) && pos < b.size {
			index := (pos - len(b.prefix)) / captureBlockBytes
			start := len(b.prefix) + index*captureBlockBytes
			length := min(captureBlockBytes, b.size-start)
			sealed := scratch[:length+b.aead.Overhead()]
			if _, err := b.file.ReadAt(sealed, int64(index*stride)); err != nil {
				return n, err
			}
			plain, err := b.aead.Open(sealed[:0], nil, sealed, captureBlockTag(index, length))
			if err != nil {
				return n, err
			}
			count := copy(dst[n:], plain[pos-start:])
			pos += count
			n += count
		}
	}
	if n < len(dst) {
		return n, io.EOF
	}
	return n, nil
}

func captureBlockTag(index, length int) []byte {
	return []byte(fmt.Sprintf("%d/%d", index, length))
}

type streamingBodyCapture struct {
	preview http3BodyPreview
	body    *CapturedStreamBody
	pending []byte
	allowed bool
}

func newStreamingBodyCapture(consumer *runtimeEventConsumer, declared int64) *streamingBodyCapture {
	limit := int64(capturePreviewLimit())
	return &streamingBodyCapture{
		preview: http3BodyPreview{limit: limit},
		allowed: consumer != nil && consumer.streamSink != nil && !inProcessCapture.Load() &&
			declared <= MaxCaptureBodyBuffer && (declared < 0 || declared > limit),
	}
}

func (c *streamingBodyCapture) Write(p []byte) (int, error) {
	size := len(p)
	remaining := int(c.preview.limit) - len(c.preview.body)
	_, _ = c.preview.Write(p)
	if !c.allowed || size <= remaining {
		return size, nil
	}
	p = p[remaining:]
	if c.body == nil {
		var err error
		c.body, err = openStreamBody(c.preview.body)
		if err != nil {
			c.allowed = false
			return size, nil
		}
		c.pending = make([]byte, 0, captureBlockBytes)
	}
	if c.body.size+len(c.pending)+len(p) > MaxCaptureBodyBuffer {
		c.release()
		return size, nil
	}
	for len(p) > 0 {
		n := min(captureBlockBytes-len(c.pending), len(p))
		c.pending = append(c.pending, p[:n]...)
		p = p[n:]
		if len(c.pending) == captureBlockBytes && !c.flush() {
			c.release()
			break
		}
	}
	// Capture storage failures never propagate to the network copy loop.
	return size, nil
}

func (c *streamingBodyCapture) flush() bool {
	if len(c.pending) == 0 {
		return true
	}
	b := c.body
	index := (b.size - len(b.prefix)) / captureBlockBytes
	block := b.aead.Seal(nil, nil, c.pending, captureBlockTag(index, len(c.pending)))
	if n, err := b.file.Write(block); err != nil || n != len(block) {
		return false
	}
	b.size += len(c.pending)
	clear(c.pending)
	c.pending = c.pending[:0]
	return true
}

func (c *streamingBodyCapture) complete(err error) *CapturedStreamBody {
	if err != nil || c.body == nil || !c.flush() {
		return nil
	}
	return c.body
}

func (c *streamingBodyCapture) release() {
	c.allowed = false
	if c.body != nil {
		c.body.Release()
		c.body = nil
		clear(c.pending)
		c.pending = nil
	}
}
