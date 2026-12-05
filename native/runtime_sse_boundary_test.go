package mitm

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

type sseByteReader struct{ data []byte }

func (r *sseByteReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	p[0] = r.data[0]
	r.data = r.data[1:]
	return 1, nil
}
func (r *sseByteReader) Close() error { return nil }

func TestSSEFieldsAndFragmentedUTF8(t *testing.T) {
	for _, separator := range []string{"\n", "\r\n", "\r"} {
		payload := strings.Join([]string{"\ufeff: heartbeat", "event: token", "id: 7", "id: invalid\x00id", "retry: 1200", "retry: 1.5", "data: \u4f60\u597d🙂", "data", "data: second", "unknown", "", ""}, separator)
		events := parseSSEEvents([]byte(payload))
		if len(events) != 1 || events[0].event != "token" || events[0].id != "7" || events[0].retry != "1200" || events[0].data != "\u4f60\u597d🙂\n\nsecond" {
			t.Fatalf("incorrect SSE fields: %+v", events)
		}
		source := &sseByteReader{data: []byte(payload)}
		actual, err := io.ReadAll(newStreamingSSEBody(source, 0, nil))
		if err != nil || !bytes.Equal(actual, []byte(payload)) {
			t.Fatalf("fragmented UTF-8 or line endings changed: %q err=%v", actual, err)
		}
	}
}

func TestSSEUnexpectedDisconnectPropagatesReadError(t *testing.T) {
	source := &http3FailingReader{}
	actual, err := io.ReadAll(newStreamingSSEBody(source, 0, nil))
	if err == nil || !strings.Contains(err.Error(), "injected read failure") {
		t.Fatalf("disconnect not propagated: %q %v", actual, err)
	}
}

func TestSSEConsumerCloseStopsProducer(t *testing.T) {
	source := io.NopCloser(strings.NewReader(strings.Repeat("data: text\n\n", 1000)))
	body := newStreamingSSEBody(source, 0, nil)
	if err := body.Close(); err != nil && !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
}
