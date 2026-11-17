package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"github.com/quic-go/quic-go/http3"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

type http3TestTransport func(*http.Request) (*http.Response, error)

func (f http3TestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type http3FailingReader struct{ sent bool }

func (r *http3FailingReader) Read(p []byte) (int, error) {
	if r.sent {
		return 0, errors.New("injected read failure")
	}
	r.sent = true
	return copy(p, "partial"), nil
}
func (r *http3FailingReader) Close() error { return nil }

func TestHTTP3BodyIntegrityAcrossCaptureBoundary(t *testing.T) {
	resetProxyStateForTest()
	t.Cleanup(resetProxyStateForTest)
	previous := http3Client
	t.Cleanup(func() { http3Client = previous })
	for _, size := range []int{(8 << 20) - 1, 8 << 20, (8 << 20) + 1, 17 << 20} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			payload := bytes.Repeat([]byte{0x00, 0xff, 0x71}, size/3+1)[:size]
			http3Client = &http.Client{Transport: http3TestTransport(func(r *http.Request) (*http.Response, error) {
				got, err := io.ReadAll(r.Body)
				if err != nil || sha256.Sum256(got) != sha256.Sum256(payload) {
					t.Fatalf("forwarded request mismatch: size=%d err=%v", len(got), err)
				}
				if r.ContentLength != int64(size) {
					t.Fatalf("content length=%d", r.ContentLength)
				}
				return &http.Response{StatusCode: 200, Header: http.Header{"Alt-Svc": {`h3=":443"; ma=3600`}}, Body: io.NopCloser(bytes.NewReader(payload)), ContentLength: int64(size)}, nil
			})}
			recorder := httptest.NewRecorder()
			handleHTTP3(recorder, httptest.NewRequest("POST", "https://example.test/upload", bytes.NewReader(payload)))
			if recorder.Code != 200 || sha256.Sum256(recorder.Body.Bytes()) != sha256.Sum256(payload) {
				t.Fatalf("response mismatch: code=%d size=%d", recorder.Code, recorder.Body.Len())
			}
			if recorder.Header().Get("Alt-Svc") != `h3=":443"; ma=3600` {
				t.Fatal("Alt-Svc changed")
			}
			cacheMutex.Lock()
			response := responseCache[len(responseCache)-1]
			request := requestCache[len(requestCache)-1]
			cacheMutex.Unlock()
			if request.BodySize != size || !request.BodyTruncated || response.BodySize != size || !response.BodyTruncated {
				t.Fatalf("capture accounting mismatch: request=%d response=%d", request.BodySize, response.BodySize)
			}
			if response.ProtocolVersion != "HTTP/3" {
				t.Fatalf("protocol=%s", response.ProtocolVersion)
			}
		})
	}
}

func TestHTTP3RequestReadFailureDoesNotForwardPartialBody(t *testing.T) {
	resetProxyStateForTest()
	t.Cleanup(resetProxyStateForTest)
	previous := http3Client
	t.Cleanup(func() { http3Client = previous })
	http3Client = &http.Client{Transport: http3TestTransport(func(*http.Request) (*http.Response, error) { t.Fatal("partial request forwarded"); return nil, nil })}
	request := httptest.NewRequest("POST", "https://example.test/upload", nil)
	request.Body = &http3FailingReader{}
	recorder := httptest.NewRecorder()
	handleHTTP3(recorder, request)
	if recorder.Code != http.StatusBadRequest || !strings.Contains(recorder.Body.String(), "injected read failure") {
		t.Fatalf("failure not explicit: %d %s", recorder.Code, recorder.Body.String())
	}
}

func TestHTTP3ResponseReadFailureAbortsStream(t *testing.T) {
	resetProxyStateForTest()
	t.Cleanup(resetProxyStateForTest)
	defer func() {
		if got := recover(); got != http.ErrAbortHandler {
			t.Fatalf("expected stream abort, got %v", got)
		}
		cacheMutex.Lock()
		defer cacheMutex.Unlock()
		if !responseCache[len(responseCache)-1].BodyTruncated {
			t.Fatal("partial response missing truncation marker")
		}
	}()
	streamHTTP3Response(httptest.NewRecorder(), 1, time.Now(), &http.Response{StatusCode: 200, Header: http.Header{}, Body: &http3FailingReader{}}, nil)
}

func TestHTTP3ResponseFlushesBeforeEOFAndPreservesTrailers(t *testing.T) {
	resetProxyStateForTest()
	t.Cleanup(resetProxyStateForTest)
	reader, writer := io.Pipe()
	response := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/grpc"}}, Trailer: http.Header{"Grpc-Status": nil, "Grpc-Message": nil, "X-Trailer": nil}, Body: reader}
	recorder := httptest.NewRecorder()
	firstRead := make(chan struct{})
	response.Body = &http3ReadObserver{source: reader, observed: firstRead}
	done := make(chan struct{})
	go func() { streamHTTP3Response(recorder, 1, time.Now(), response, nil); close(done) }()
	if _, err := writer.Write([]byte("first")); err != nil {
		t.Fatal(err)
	}
	// The observer signals when the proxy asks for the next chunk, after writing and flushing the first.
	select {
	case <-firstRead:
	case <-time.After(2 * time.Second):
		t.Fatal("response buffered until EOF")
	}
	if !recorder.Flushed || recorder.Body.String() != "first" {
		t.Fatal("first chunk not flushed")
	}
	response.Trailer.Set("Grpc-Status", "13")
	response.Trailer.Set("Grpc-Message", "cancelled%20by%20upstream")
	response.Trailer["X-Trailer"] = []string{"one", "two"}
	writer.Close()
	<-done
	result := recorder.Result()
	if result.Trailer.Get("Grpc-Status") != "13" || len(result.Trailer.Values("X-Trailer")) != 2 {
		t.Fatalf("lost trailers: %v", result.Trailer)
	}
}

type http3ReadObserver struct {
	source   io.ReadCloser
	observed chan struct{}
	reads    int
}

func (r *http3ReadObserver) Read(p []byte) (int, error) {
	r.reads++
	if r.reads == 2 {
		close(r.observed)
	}
	return r.source.Read(p)
}
func (r *http3ReadObserver) Close() error { return r.source.Close() }

func TestHTTP3SSEReconnectPreservesLastEventIDAndConnectionIdentity(t *testing.T) {
	resetProxyStateForTest()
	t.Cleanup(resetProxyStateForTest)
	previous := http3Client
	t.Cleanup(func() { http3Client = previous })
	for _, lastID := range []string{"", "event-7"} {
		http3Client = &http.Client{Transport: http3TestTransport(func(r *http.Request) (*http.Response, error) {
			if r.Header.Get("Last-Event-ID") != lastID {
				t.Fatalf("lost reconnect id: %v", r.Header)
			}
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader("id: event-7\ndata: 你好\ndata: world\n\n"))}, nil
		})}
		request := httptest.NewRequest("GET", "https://example.test/events", nil)
		request.Header.Set("Last-Event-ID", lastID)
		recorder := httptest.NewRecorder()
		handleHTTP3(recorder, request)
		if recorder.Body.String() != "id: event-7\ndata: 你好\ndata: world\n\n" || !recorder.Flushed {
			t.Fatalf("SSE changed: %q", recorder.Body.String())
		}
	}
	cacheMutex.Lock()
	defer cacheMutex.Unlock()
	if len(requestCache) != 2 || requestCache[0].ID == requestCache[1].ID {
		t.Fatal("reconnects merged")
	}
}

func TestHTTP3LiveQUICForwardsLargeBodyToControlledTarget(t *testing.T) {
	resetProxyStateForTest()
	t.Cleanup(resetProxyStateForTest)
	previous := http3Client
	t.Cleanup(func() { http3Client = previous })
	payload := bytes.Repeat([]byte{0, 255, 65}, 6<<20)
	expected := sha256.Sum256(payload)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received, err := io.ReadAll(r.Body)
		if err != nil || sha256.Sum256(received) != expected {
			t.Errorf("target request integrity: bytes=%d err=%v", len(received), err)
		}
		w.Header().Set("Alt-Svc", `h3=":443"`)
		w.Write(received)
	}))
	defer upstream.Close()
	target, _ := url.Parse(upstream.URL)
	http3Client = &http.Client{Transport: http3TestTransport(func(r *http.Request) (*http.Response, error) {
		clone := r.Clone(r.Context())
		clone.URL.Scheme = target.Scheme
		clone.URL.Host = target.Host
		return http.DefaultTransport.RoundTrip(clone)
	})}
	packet, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	certificate := newTestCertificate(t)
	server := &http3.Server{TLSConfig: http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{certificate}}), Handler: http.HandlerFunc(handleHTTP3)}
	defer server.Close()
	defer packet.Close()
	go server.Serve(packet)
	transport := &http3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	defer transport.Close()
	// Race instrumentation and loaded CI hosts can take longer to transfer the
	// full 18 MiB in both directions; integrity assertions remain unchanged.
	client := &http.Client{Transport: transport, Timeout: 60 * time.Second}
	response, err := client.Post("https://"+packet.LocalAddr().String()+"/echo", "application/octet-stream", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	hasher := sha256.New()
	size, err := io.Copy(hasher, response.Body)
	if err != nil || size != int64(len(payload)) || !bytes.Equal(hasher.Sum(nil), expected[:]) {
		t.Fatalf("QUIC response integrity: bytes=%d err=%v", size, err)
	}
	if response.ProtoMajor != 3 || response.Header.Get("Alt-Svc") != `h3=":443"` {
		t.Fatalf("protocol/Alt-Svc changed: %s %v", response.Proto, response.Header)
	}
}
