package mitm

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func TestHTTP2GRPCTrailersReachClientAndCapture(t *testing.T) {
	resetProxyStateForTest()
	t.Cleanup(resetProxyStateForTest)
	installTestCaptureRoot(t)
	for _, status := range []string{"0", "1", "13"} {
		t.Run(status, func(t *testing.T) {
			upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.ProtoMajor != 2 {
					t.Errorf("upstream negotiated %s", r.Proto)
				}
				w.Header().Set("Content-Type", "application/grpc")
				w.Header().Set("Trailer", "Grpc-Status, Grpc-Message, X-Trace-Bin")
				w.WriteHeader(200)
				w.Write([]byte{0, 0, 0, 0, 2, 8, 1})
				w.Header().Set("Grpc-Status", status)
				w.Header().Set("Grpc-Message", "cancelled%20by%20upstream")
				w.Header().Add("X-Trace-Bin", "YWJj")
				w.Header().Add("X-Trace-Bin", "ZGVm")
			}))
			upstream.EnableHTTP2 = true
			upstream.StartTLS()
			defer upstream.Close()
			events := make(chan GRPCMetadataData, 8)
			responses := make(chan ResponseData, 8)
			SetRequestInterceptionEnabled(false)
			SetRuntimeEventSink(func(_ int64, kind, payload string) bool {
				if kind == "grpc_trailer" {
					var event GRPCMetadataData
					if json.Unmarshal([]byte(payload), &event) == nil {
						events <- event
					}
				}
				if kind == "response" || kind == "response_observe" {
					var event ResponseData
					if json.Unmarshal([]byte(payload), &event) == nil {
						responses <- event
					}
				}
				return true
			})
			t.Cleanup(ClearRuntimeEventSink)
			port := reservePort(t)
			if err := StartProxyServer(port); err != nil {
				t.Fatal(err)
			}
			defer StopProxyServer()
			runtimeProxyGateway.mu.Lock()
			runtimeProxyGateway.httpTransport.CloseIdleConnections()
			runtimeProxyGateway.httpTransport = upstream.Client().Transport.(*http.Transport).Clone()
			if runtimeProxyGateway.http3Transport != nil {
				_ = runtimeProxyGateway.http3Transport.Close()
				runtimeProxyGateway.http3Transport = nil
			}
			runtimeProxyGateway.mu.Unlock()
			SetRequestInterceptionEnabled(false)
			proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
			transport := &http.Transport{ForceAttemptHTTP2: true, Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
			response, err := client.Post(upstream.URL+"/demo.Service/Get", "application/grpc", bytes.NewReader([]byte{0, 0, 0, 0, 2, 8, 1}))
			if err != nil {
				t.Fatal(err)
			}
			if response.ProtoMajor != 2 || response.TLS == nil || response.TLS.NegotiatedProtocol != "h2" {
				t.Fatalf("client negotiated %s", response.Proto)
			}
			body, err := io.ReadAll(response.Body)
			response.Body.Close()
			if err != nil || !bytes.Equal(body, []byte{0, 0, 0, 0, 2, 8, 1}) {
				t.Fatalf("body mismatch: %x %v", body, err)
			}
			if response.Header.Get("Grpc-Status") != "" {
				t.Fatal("wire trailer promoted to initial header")
			}
			if response.Trailer.Get("Grpc-Status") != status || response.Trailer.Get("Grpc-Message") != "cancelled%20by%20upstream" || len(response.Trailer.Values("X-Trace-Bin")) != 2 {
				t.Fatalf("lost wire trailers: %v header=%v", response.Trailer, response.Header)
			}
			select {
			case event := <-events:
				if event.GRPCStatus != status || event.Metadata["grpc-message"] != "cancelled%20by%20upstream" {
					t.Fatalf("lost native trailer: %+v", event)
				}
			case <-time.After(time.Second):
				t.Fatal("missing native trailer event")
			}
			select {
			case event := <-responses:
				found := false
				for _, entry := range event.HeaderEntries {
					if entry.Name == "Grpc-Status" && entry.Value == status {
						found = true
					}
				}
				if !found {
					t.Fatalf("missing captured trailer: %+v", event.HeaderEntries)
				}
			case <-time.After(time.Second):
				t.Fatal("missing response capture")
			}
		})
	}
}

func TestProxyGRPCFullDuplexBeforeRequestEOF(t *testing.T) {
	for _, cancelEarly := range []bool{false, true} {
		t.Run(fmt.Sprint(cancelEarly), func(t *testing.T) {
			resetProxyStateForTest()
			t.Cleanup(resetProxyStateForTest)
			installTestCaptureRoot(t)
			frame := []byte{0, 0, 0, 0, 2, 8, 1}
			serverDone := make(chan struct{})
			upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(serverDone)
				if r.ProtoMajor != 2 {
					t.Errorf("upstream negotiated %s", r.Proto)
				}
				first := make([]byte, len(frame))
				if _, err := io.ReadFull(r.Body, first); err != nil {
					return
				}
				if !bytes.Equal(first, frame) {
					t.Error("first request frame changed")
				}
				w.Header().Set("Content-Type", "application/grpc")
				w.Header().Set("Trailer", "Grpc-Status")
				w.WriteHeader(200)
				w.Write(first)
				w.(http.Flusher).Flush()
				if cancelEarly {
					<-r.Context().Done()
					return
				}
				rest, err := io.ReadAll(r.Body)
				if err != nil {
					return
				}
				w.Write(rest)
				w.Header().Set("Grpc-Status", "0")
			}))
			upstream.EnableHTTP2 = true
			upstream.StartTLS()
			defer upstream.Close()
			port := reservePort(t)
			if err := StartProxyServer(port); err != nil {
				t.Fatal(err)
			}
			runtimeProxyGateway.mu.Lock()
			runtimeProxyGateway.httpTransport.CloseIdleConnections()
			runtimeProxyGateway.httpTransport = upstream.Client().Transport.(*http.Transport).Clone()
			if runtimeProxyGateway.http3Transport != nil {
				_ = runtimeProxyGateway.http3Transport.Close()
				runtimeProxyGateway.http3Transport = nil
			}
			runtimeProxyGateway.mu.Unlock()
			SetRequestInterceptionEnabled(false)
			proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
			transport := &http.Transport{ForceAttemptHTTP2: true, Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
			source, sink := io.Pipe()
			defer source.Close()
			defer sink.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			request, _ := http.NewRequestWithContext(ctx, "POST", upstream.URL+"/demo.Service/Chat", source)
			request.Header.Set("Content-Type", "application/grpc")
			result := make(chan *http.Response, 1)
			failure := make(chan error, 1)
			go func() {
				response, err := client.Do(request)
				if err != nil {
					failure <- err
					return
				}
				result <- response
			}()
			if _, err := sink.Write(frame); err != nil {
				t.Fatal(err)
			}
			var response *http.Response
			select {
			case response = <-result:
			case err := <-failure:
				t.Fatal(err)
			case <-time.After(2 * time.Second):
				t.Fatal("response waited for request EOF")
			}
			defer response.Body.Close()
			received := make([]byte, len(frame))
			if _, err := io.ReadFull(response.Body, received); err != nil || !bytes.Equal(received, frame) {
				t.Fatalf("first response before EOF: %x %v", received, err)
			}
			if cancelEarly {
				cancel()
				sink.CloseWithError(context.Canceled)
				response.Body.Close()
			} else {
				sink.Write(frame)
				sink.Close()
				remaining, err := io.ReadAll(response.Body)
				if err != nil || !bytes.Equal(remaining, frame) || response.Trailer.Get("Grpc-Status") != "0" {
					t.Fatalf("half close failed: %x %v %v", remaining, err, response.Trailer)
				}
			}
			select {
			case <-serverDone:
			case <-time.After(2 * time.Second):
				t.Fatal("upstream stream did not stop")
			}
		})
	}
}

func TestGRPCIncrementalCaptureBoundsLargeFrames(t *testing.T) {
	capture := &grpcIncrementalCapture{requestID: 1}
	header := []byte{0, 0x04, 0, 0, 0}
	capture.consume(header)
	chunk := bytes.Repeat([]byte{65}, 32*1024)
	for i := 0; i < 1000; i++ {
		capture.consume(chunk)
		if len(capture.payload) > maxCapturedBodyPreviewBytes {
			t.Fatal("unbounded frame preview")
		}
	}
	if capture.index != 0 || capture.remaining == 0 {
		t.Fatal("large frame completed unexpectedly")
	}
	capture.finish()
	if len(capture.payload) != 0 || capture.index != 1 {
		t.Fatal("incomplete frame not released")
	}
}
