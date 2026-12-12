package mitm

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

func ingressFixture(t testing.TB, handler http.Handler, sink RuntimeEventSink) (*url.URL, *httptest.Server, *http.Client) {
	t.Helper()
	return ingressFixtureWithSinks(t, handler, sink, nil, nil)
}

func ingressFixtureWithSinks(t testing.TB, handler http.Handler, sink RuntimeEventSink, binary RuntimeBodyEventSink, streams RuntimeStreamEventSink) (*url.URL, *httptest.Server, *http.Client) {
	t.Helper()
	resetProxyStateForTest()
	root := installTestCaptureRoot(t)
	upstream := httptest.NewUnstartedServer(handler)
	upstream.EnableHTTP2 = true
	upstream.StartTLS()
	t.Cleanup(upstream.Close)
	t.Cleanup(resetProxyStateForTest)
	if binary != nil {
		SetRuntimeCaptureEventSink(binary, streams)
	} else {
		SetRuntimeEventSink(sink)
	}
	SetRequestInterceptionEnabled(false)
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
	pool := x509.NewCertPool()
	pool.AddCert(root)
	uri := &url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", port)}
	transport := &http.Transport{
		Proxy: http.ProxyURL(uri), ForceAttemptHTTP2: true,
		TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
	}
	t.Cleanup(transport.CloseIdleConnections)
	return uri, upstream, &http.Client{Transport: transport, Timeout: 45 * time.Second}
}

func connectFixture(ctx context.Context, proxyAddr, target string) (net.Conn, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	req := &http.Request{Method: http.MethodConnect, Host: target, URL: &url.URL{Opaque: target}}
	if err := req.Write(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil || response.StatusCode != 200 {
		_ = conn.Close()
		return nil, fmt.Errorf("CONNECT failed: %v (%v)", err, response)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func TestIngressNegotiatesH2OnlyAndGRPC(t *testing.T) {
	server := grpc.NewServer()
	defer server.Stop()
	healthpb.RegisterHealthServer(server, health.NewServer())
	uri, upstream, client := ingressFixture(t, server, nil)
	target := upstream.Listener.Addr().String()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dial := func(ctx context.Context, _ string) (net.Conn, error) {
		return connectFixture(ctx, uri.Host, target)
	}
	config := client.Transport.(*http.Transport).TLSClientConfig.Clone()
	config.ServerName = "127.0.0.1"
	config.NextProtos = []string{"h2"}
	conn, err := dial(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	tunnel := tls.Client(conn, config)
	defer tunnel.Close()
	if err := tunnel.HandshakeContext(ctx); err != nil || tunnel.ConnectionState().NegotiatedProtocol != "h2" {
		t.Fatalf("h2-only client failed: %v", err)
	}
	channel, err := grpc.NewClient("passthrough:///"+target, grpc.WithContextDialer(dial),
		grpc.WithTransportCredentials(credentials.NewTLS(config)))
	if err != nil {
		t.Fatal(err)
	}
	defer channel.Close()
	reply, err := healthpb.NewHealthClient(channel).Check(ctx, &healthpb.HealthCheckRequest{})
	if err != nil || reply.GetStatus() != healthpb.HealthCheckResponse_SERVING {
		t.Fatalf("gRPC health check: %v, %v", reply, err)
	}
}

func TestIngressConnectExpiresBeforeClientHello(t *testing.T) {
	uri, upstream, _ := ingressFixture(t, http.NotFoundHandler(), nil)
	// Shorten the production timeout for this instance only.
	mitmProxy.Opts.ConnectTimeout = 150 * time.Millisecond
	conn, err := connectFixture(context.Background(), uri.Host, upstream.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("idle CONNECT did not close: %v", err)
	}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func TestDesktopCaptureStreamsLargeBodies(t *testing.T) {
	const download = 50 << 20
	events := &callbackRecorder{}
	_, upstream, client := ingressFixture(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		n, err := io.Copy(io.Discard, req.Body)
		if err != nil || fmt.Sprint(n) != req.URL.Query().Get("size") {
			t.Errorf("upload size %d: %v", n, err)
		}
		w.WriteHeader(http.StatusCreated)
		if n == 12<<20 {
			_, _ = io.CopyN(w, zeroReader{}, download)
		}
	}), func(id int64, kind, payload string) bool {
		row := callbackEvent{ID: id, Type: kind}
		switch kind {
		case "request_observe":
			row.Request = &RequestData{}
			if err := json.Unmarshal([]byte(payload), row.Request); err != nil {
				t.Error(err)
			}
		case "response_observe":
			row.Response = &ResponseData{}
			if err := json.Unmarshal([]byte(payload), row.Response); err != nil {
				t.Error(err)
			}
		}
		events.add(row)
		return true
	})
	for _, size := range []int64{12 << 20, 20 << 20, 200 << 20} {
		req, err := http.NewRequest("POST", fmt.Sprintf("%s/upload?size=%d", upstream.URL, size), io.LimitReader(zeroReader{}, size))
		if err != nil {
			t.Fatal(err)
		}
		if size != 20<<20 {
			req.ContentLength = size
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		n, err := io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if err != nil || resp.StatusCode != 201 || (size == 12<<20 && n != download) {
			t.Fatalf("upload %d returned %d with %d bytes: %v", size, resp.StatusCode, n, err)
		}
	}
	previewSize := base64.StdEncoding.EncodedLen(maxCapturedBodyPreviewBytes)
	uploaded := events.waitFor(t, "bounded upload preview", func(row callbackEvent) bool {
		return row.Request != nil && !row.Request.RequestStreaming && row.Request.BodyTruncated && row.Request.BodySize == 12<<20 && len(row.Request.BodyBase64) == previewSize
	})
	events.waitFor(t, "streaming upload headers", func(row callbackEvent) bool {
		return row.ID == uploaded.ID && row.Request != nil && row.Request.RequestStreaming && row.Request.BodyBase64 == ""
	})
	events.waitFor(t, "bounded download preview", func(row callbackEvent) bool {
		return row.ID == uploaded.ID && row.Response != nil && row.Response.BodyTruncated &&
			row.Response.BodySize == download && len(row.Response.BodyBase64) == previewSize
	})
}

func TestDesktopStreamingFirstChunkDoesNotWaitForEOF(t *testing.T) {
	release := make(chan struct{})
	_, upstream, client := ingressFixture(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", req.URL.Query().Get("type"))
		_, _ = io.WriteString(w, "first")
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-req.Context().Done():
		}
	}), nil)
	defer close(release)
	for _, typ := range []string{"application/x-ndjson", "multipart/x-mixed-replace; boundary=a", "application/octet-stream"} {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		req, err := http.NewRequestWithContext(ctx, "GET", upstream.URL+"?type="+url.QueryEscape(typ), nil)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		chunk := make([]byte, 5)
		_, err = io.ReadFull(resp.Body, chunk)
		_ = resp.Body.Close()
		cancel()
		if err != nil || string(chunk) != "first" {
			t.Fatalf("first chunk of %s: %q, %v", typ, chunk, err)
		}
	}
}

func TestWebSocketCaptureLimitsKeepForwarding(t *testing.T) {
	for _, mode := range []string{"payload", "bytes", "frames"} {
		t.Run(mode, func(t *testing.T) {
			var notices atomic.Int32
			SetRuntimeEventSink(func(id int64, kind, payload string) bool {
				if kind == "websocket_frame" && strings.Contains(payload, `"captureLimitReached":true`) {
					notices.Add(1)
				}
				return true
			})
			t.Cleanup(ClearRuntimeEventSink)
			budget := &webSocketCaptureBudget{}
			length := 1
			switch mode {
			case "payload":
				length = webSocketFrameLimit() + 1
			case "bytes":
				budget.bytes = maxWebSocketSessionPayloadBytes
			case "frames":
				budget.frames = maxWebSocketSessionFrameCount
			}
			var wire bytes.Buffer
			for _, payload := range [][]byte{make([]byte, length), []byte("still connected")} {
				if err := writeWebSocketFrame(&wire, webSocketFrame{fin: true, opcode: 2, payload: payload}, true); err != nil {
					t.Fatal(err)
				}
			}
			source, in := net.Pipe()
			out, target := net.Pipe()
			defer target.Close()
			defer in.Close()
			_ = target.SetDeadline(time.Now().Add(3 * time.Second))
			done := make(chan error, 1)
			go func() {
				defer out.Close()
				done <- forwardWebSocketFrames(context.Background(), in, out, 123, webSocketDirectionClientToServer, true, &sync.Mutex{}, "", budget)
			}()
			go func() {
				defer source.Close()
				_, _ = source.Write(wire.Bytes())
			}()
			got, err := io.ReadAll(target)
			if err != nil || !bytes.Equal(got, wire.Bytes()) {
				t.Fatalf("frame passthrough changed bytes: %v", err)
			}
			if err := <-done; err != nil || notices.Load() != 1 {
				t.Fatalf("forwarding failed: %v, notices=%d", err, notices.Load())
			}
		})
	}
}

func BenchmarkMITMRequest(b *testing.B) {
	_, origin, client := ingressFixture(b, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}), func(int64, string, string) bool { return true })
	b.ReportAllocs()
	for b.Loop() {
		resp, err := client.Get(origin.URL)
		if err != nil {
			b.Fatal(err)
		}
		_, err = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK || resp.ProtoMajor != 2 {
			b.Fatalf("unexpected MITM response: %d, %v", resp.StatusCode, err)
		}
	}
}

func TestDesktopConnectionSoak(t *testing.T) {
	if os.Getenv("FORCESNIFF_RUN_SOAK") != "1" {
		t.Skip("nightly 1000-connection soak")
	}
	countFDs := func() int {
		for _, dir := range []string{"/proc/self/fd", "/dev/fd"} {
			if entries, err := os.ReadDir(dir); err == nil {
				return len(entries)
			}
		}
		t.Fatal("file descriptor accounting unavailable")
		return 0
	}
	beforeG, beforeFD := runtime.NumGoroutine(), countFDs()
	t.Run("active", func(t *testing.T) {
		uri, origin, _ := ingressFixture(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(204)
		}), nil)
		transports := make([]*http.Transport, 1000)
		for i := range transports {
			transports[i] = &http.Transport{Proxy: http.ProxyURL(uri), MaxConnsPerHost: 1}
			t.Cleanup(transports[i].CloseIdleConnections)
		}
		plain := httptest.NewServer(origin.Config.Handler)
		defer plain.Close()
		end := time.Now().Add(30 * time.Minute)
		for time.Now().Before(end) {
			var wg sync.WaitGroup
			for _, tr := range transports {
				wg.Go(func() {
					resp, err := (&http.Client{Transport: tr, Timeout: 10 * time.Second}).Get(plain.URL)
					if err != nil {
						t.Error(err)
						return
					}
					_ = resp.Body.Close()
					if resp.StatusCode != 204 {
						t.Errorf("status=%d", resp.StatusCode)
					}
				})
			}
			wg.Wait()
			if t.Failed() {
				return
			}
			time.Sleep(5 * time.Second)
		}
	})
	deadline := time.Now().Add(30 * time.Second)
	for {
		runtime.GC()
		g, fd := runtime.NumGoroutine(), countFDs()
		if g <= beforeG+3 && fd <= beforeFD+2 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("resources did not return to baseline: goroutines %d -> %d, fds %d -> %d", beforeG, g, beforeFD, fd)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func FuzzIngressClientHello(f *testing.F) {
	f.Add([]byte{22, 3, 3, 0, 4, 1, 0, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		if hello, err := parseClientHelloRecord(data); err == nil {
			_ = fingerprintClientHello(hello)
		}
	})
}

func FuzzIngressWebSocketFrame(f *testing.F) {
	f.Add([]byte{0x81, 2, 'o', 'k'})
	f.Add([]byte{0x82, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, data []byte) {
		frame, err := readWebSocketFrame(bytes.NewReader(data))
		if err == nil && len(frame.payload) > webSocketFrameLimit() {
			t.Fatal("oversized frame allocated")
		}
	})
}

func FuzzIngressGRPCFrames(f *testing.F) {
	f.Add([]byte{0, 0, 0, 0, 2, 8, 1}, false)
	f.Fuzz(func(t *testing.T, data []byte, web bool) {
		if len(data) > 64<<10 {
			t.Skip()
		}
		for _, frame := range decodeGRPCFrames(data, web) {
			if int64(len(frame.Payload)) > frame.DeclaredLength {
				t.Fatal("frame contains bytes from the next message")
			}
		}
	})
}

func TestEncryptedCaptureStreamOwnershipAndCancellation(t *testing.T) {
	consumer := &runtimeEventConsumer{streamSink: func(int64, string, []byte, *CapturedStreamBody) bool { return true }}
	body := bytes.Repeat([]byte("private fixture response"), 70000)
	start := len(largeCaptureSlots)
	for _, abort := range []bool{false, true} {
		collector := newStreamingBodyCapture(consumer, -1)
		for offset := 0; offset < len(body); offset += 4109 {
			end := min(offset+4109, len(body))
			if _, err := collector.Write(body[offset:end]); err != nil {
				t.Fatal(err)
			}
		}
		if abort {
			if collector.complete(context.Canceled) != nil {
				t.Fatal("incomplete stream published a complete body")
			}
			collector.release()
			continue
		}
		source := collector.complete(nil)
		if source == nil || source.Size() != len(body) {
			t.Fatal("complete capture was not staged")
		}
		source.Retain()
		collector.release()
		for offset := 0; offset < len(body); offset += 98303 {
			end := min(offset+98303, len(body))
			dst := make([]byte, end-offset)
			n, err := source.ReadAt(dst, int64(offset))
			if err != nil || n != len(dst) || !bytes.Equal(dst, body[offset:end]) {
				t.Fatalf("staged range %d:%d changed: %v", offset, end, err)
			}
		}
		if _, err := source.file.WriteAt([]byte{0, 1, 2, 3, 4, 5, 6, 7}, 0); err != nil {
			t.Fatal(err)
		}
		if _, err := source.ReadAt(make([]byte, 1), int64(len(source.prefix))); err == nil {
			t.Fatal("corrupted capture passed authentication")
		}
		source.Release()
	}
	if len(largeCaptureSlots) != start {
		t.Fatal("capture slot survived release")
	}
}

func TestIngressStagesLargeDownloadThroughHostLane(t *testing.T) {
	content := bytes.Repeat([]byte("0123456789abcdef"), 200000)
	delivered := make(chan *CapturedStreamBody, 1)
	_, origin, client := ingressFixtureWithSinks(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", fmt.Sprint(len(content)))
		_, _ = w.Write(content)
	}), nil, func(int64, string, string, []byte) bool { return true },
		func(id int64, kind string, payload []byte, body *CapturedStreamBody) bool {
			var event ResponseData
			if kind != "response_observe" || json.Unmarshal(payload, &event) != nil ||
				event.RequestID != id || event.BodySize != len(content) || event.BodyTruncated {
				t.Errorf("invalid stream envelope for %d: %s", id, kind)
			}
			body.Retain()
			delivered <- body
			return true
		})
	resp, err := client.Get(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || !bytes.Equal(wire, content) || resp.ProtoMajor != 2 {
		t.Fatalf("download changed in transit: %s %v", resp.Proto, err)
	}
	select {
	case body := <-delivered:
		defer body.Release()
		got := make([]byte, len(content))
		if n, err := body.ReadAt(got, 0); n != len(content) || err != nil || !bytes.Equal(got, content) {
			t.Fatalf("host received an incomplete body: %d, %v", n, err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("download did not use the host binary lane")
	}
}

func TestWebSocketProxyContinuesDuplexAfterCaptureLimit(t *testing.T) {
	var notices atomic.Int32
	uri, _, _ := ingressFixture(t, http.NotFoundHandler(), func(_ int64, kind, payload string) bool {
		if kind == "websocket_frame" && strings.Contains(payload, `"captureLimitReached":true`) {
			notices.Add(1)
		}
		return true
	})
	upgrader := websocket.Upgrader{}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		conn, err := upgrader.Upgrade(w, req, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		for {
			op, message, err := conn.ReadMessage()
			if err != nil || conn.WriteMessage(op, message) != nil {
				return
			}
		}
	}))
	defer origin.Close()
	dialer := websocket.Dialer{Proxy: http.ProxyURL(uri), HandshakeTimeout: 5 * time.Second,
		WriteBufferSize: webSocketFrameLimit() + 1024}
	conn, _, err := dialer.Dial("ws://"+origin.Listener.Addr().String()+"/echo", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	for seq := 0; seq < 257; seq++ {
		message := []byte(fmt.Sprintf("after-limit-%d", seq))
		if seq == 0 {
			message = bytes.Repeat([]byte{0x6f}, webSocketFrameLimit()+1)
		}
		if err := conn.WriteMessage(websocket.BinaryMessage, message); err != nil {
			t.Fatal(err)
		}
		op, echoed, err := conn.ReadMessage()
		if err != nil || op != websocket.BinaryMessage || !bytes.Equal(echoed, message) {
			t.Fatalf("message %d failed after the limit: %v", seq, err)
		}
	}
	if notices.Load() != 1 {
		t.Fatalf("limit notifications=%d", notices.Load())
	}
}

func TestIdleWebSocketPumpsExitTogetherOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	left, client := net.Pipe()
	right, upstream := net.Pipe()
	defer left.Close()
	defer right.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = proxyWebSocketFrames(4123, client, client, upstream, upstream, "fixture.test", ctx)
	}()
	cancel()
	select {
	case <-done:
		if _, ok := webSocketConnections.Load(int64(4123)); ok {
			t.Fatal("cancelled connection remains injectable")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("idle WebSocket pumps did not terminate")
	}
}

func TestCaptureCleanupOnGatewayFailureAndConcurrentStop(t *testing.T) {
	entered := make(chan struct{})
	_, origin, client := ingressFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-r.Context().Done()
	}), func(int64, string, string) bool { return true })
	addon := mitmProxy.Addons[len(mitmProxy.Addons)-1].(*ForceSniffAddon)
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	response, err := client.Get(closed.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusBadGateway {
		t.Fatalf("unexpected origin failure status %d", response.StatusCode)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if resp, err := client.Get(origin.URL); err == nil {
			_ = resp.Body.Close()
		}
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("request never reached the upstream")
	}
	stop := make(chan struct{}, 2)
	for range 2 {
		go func() { StopProxyServer(); stop <- struct{}{} }()
	}
	deadline := time.After(5 * time.Second)
	for range 2 {
		select {
		case <-stop:
		case <-deadline:
			t.Fatal("concurrent stop stalled")
		}
	}
	select {
	case <-done:
	case <-deadline:
		t.Fatal("stop did not release the client")
	}
	for {
		pending := false
		addon.flowMeta.Range(func(_, _ any) bool { pending = true; return false })
		if !pending {
			return
		}
		select {
		case <-deadline:
			t.Fatal("flow metadata survived cancellation or early 502")
		case <-time.After(10 * time.Millisecond):
		}
	}
}
