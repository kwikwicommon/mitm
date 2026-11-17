package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/lqqyt2423/go-mitmproxy/proxy"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	uuid "github.com/satori/go.uuid"
)

type http2StreamStub struct {
	id uint32
}

type http2BodyStub struct {
	stream *http2StreamStub
}

func (b *http2BodyStub) Read([]byte) (int, error) { return 0, io.EOF }
func (b *http2BodyStub) Close() error             { return nil }

type plainBodyStub struct{}

func (plainBodyStub) Read([]byte) (int, error) { return 0, io.EOF }
func (plainBodyStub) Close() error             { return nil }

type http3BodyStub struct {
	id quic.StreamID
}

func (b *http3BodyStub) Read([]byte) (int, error) { return 0, io.EOF }
func (b *http3BodyStub) Close() error             { return nil }
func (b *http3BodyStub) StreamID() quic.StreamID  { return b.id }

type endpointConn struct {
	local  net.Addr
	remote net.Addr
}

func (c endpointConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c endpointConn) Write([]byte) (int, error)        { return 0, io.ErrClosedPipe }
func (c endpointConn) Close() error                     { return nil }
func (c endpointConn) LocalAddr() net.Addr              { return c.local }
func (c endpointConn) RemoteAddr() net.Addr             { return c.remote }
func (c endpointConn) SetDeadline(time.Time) error      { return nil }
func (c endpointConn) SetReadDeadline(time.Time) error  { return nil }
func (c endpointConn) SetWriteDeadline(time.Time) error { return nil }

type hostPortAddr string

func (a hostPortAddr) Network() string { return "tcp" }
func (a hostPortAddr) String() string  { return string(a) }

func TestHTTP2PseudoHeaders(t *testing.T) {
	target, err := url.Parse("https://example.com/v1/items?x=1")
	if err != nil {
		t.Fatal(err)
	}
	clientID := uuid.NewV4()
	client := &proxy.ClientConn{
		Id: clientID,
		Conn: endpointConn{
			local:  hostPortAddr("127.0.0.1:8080"),
			remote: hostPortAddr("10.0.0.8:40000"),
		},
	}
	request := &http.Request{
		Method:     "POST",
		URL:        target,
		Proto:      "HTTP/2.0",
		ProtoMajor: 2,
		Host:       "example.com",
		RequestURI: "/v1/items?x=1",
		Body:       &http2BodyStub{stream: &http2StreamStub{id: 7}},
	}

	provenance := clientRequestSourceProvenance(request, request.Proto, request.ProtoMajor, client, nil)
	assertHTTP2RequestProvenance(t, provenance, 7, clientID.String())

	h2Alias := clientRequestSourceProvenance(request, "h2", 0, client, nil)
	if h2Alias["streamId"] != 7 {
		t.Fatalf("h2 alias streamId = %#v", h2Alias["streamId"])
	}
	majorOnly := clientRequestSourceProvenance(request, "HTTP/1.1", 2, client, nil)
	if _, ok := majorOnly["pseudoHeaders"].(map[string]any); !ok {
		t.Fatal("ProtoMajor 2 did not produce pseudo-headers")
	}

	missingStream := clientRequestSourceProvenance(&http.Request{
		Method:     "GET",
		URL:        target,
		Proto:      "HTTP/2.0",
		ProtoMajor: 2,
		Host:       "example.com",
		RequestURI: "/v1/items?x=1",
		Body:       plainBodyStub{},
	}, "HTTP/2.0", 2, client, nil)
	if _, ok := missingStream["streamId"]; ok {
		t.Fatalf("reflection failure invented streamId %#v", missingStream["streamId"])
	}
	if _, ok := missingStream["pseudoHeaders"]; !ok {
		t.Fatal("HTTP/2 without a readable stream id dropped pseudo-headers")
	}

	fallbackClient := &proxy.ClientConn{Conn: client.Conn}
	fallback := clientRequestSourceProvenance(request, "HTTP/2.0", 2, fallbackClient, nil)
	if fallback["connectionId"] != "127.0.0.1:8080|10.0.0.8:40000" {
		t.Fatalf("connection id fallback = %#v", fallback["connectionId"])
	}

	flowReq := &proxy.Request{Method: "POST", URL: target, Proto: "HTTP/2.0"}
	fromFlow := flowRequestSourceProvenance(flowReq, client)
	headers := pseudoHeaderMap(t, fromFlow)
	if headers[":method"] != "POST" || headers[":path"] != "/v1/items?x=1" || headers[":scheme"] != "https" {
		t.Fatalf("flow pseudo-headers = %#v", headers)
	}
	if _, ok := fromFlow["streamId"]; ok {
		t.Fatal("flow request without a raw body invented a stream id")
	}

	emptyScheme := clientRequestSourceProvenance(&http.Request{
		Method:     "GET",
		URL:        &url.URL{Path: "/"},
		Proto:      "HTTP/2.0",
		ProtoMajor: 2,
		Host:       "example.com",
		RequestURI: "/",
	}, "HTTP/2.0", 2, nil, nil)
	if pseudoHeaderMap(t, emptyScheme)[":scheme"] != "https" {
		t.Fatalf("empty h2 scheme = %#v", pseudoHeaderMap(t, emptyScheme)[":scheme"])
	}

	http1 := &http.Request{
		Method:     "GET",
		URL:        mustURL(t, "http://example.com/plain"),
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		Host:       "example.com",
		RequestURI: "/plain",
		Body:       &http2BodyStub{stream: &http2StreamStub{id: 9}},
	}
	if got := clientRequestSourceProvenance(http1, http1.Proto, http1.ProtoMajor, client, nil); got != nil {
		t.Fatalf("HTTP/1.1 provenance = %#v", got)
	}
	encoded, err := json.Marshal(RequestData{
		Method:          "GET",
		URL:             "http://example.com/plain",
		Protocol:        "http",
		ProtocolVersion: "HTTP/1.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte("sourceProvenance")) || bytes.Contains(encoded, []byte("pseudoHeaders")) {
		t.Fatalf("HTTP/1.1 JSON included provenance: %s", encoded)
	}

	responseProvenance := responseSourceProvenance(provenance, 200)
	responseHeaders := pseudoHeaderMap(t, responseProvenance)
	if len(responseHeaders) != 1 || responseHeaders[":status"] != "200" {
		t.Fatalf("response pseudo-headers = %#v", responseHeaders)
	}
	if _, isString := responseProvenance["pseudoHeaders"].(map[string]any)[":status"].(string); !isString {
		t.Fatal(":status was not a string")
	}
	merged := mergeSourceProvenance(provenance, responseProvenance)
	mergedHeaders := pseudoHeaderMap(t, merged)
	for _, key := range []string{":method", ":scheme", ":authority", ":path"} {
		if mergedHeaders[key] != pseudoHeaderMap(t, provenance)[key] {
			t.Fatalf("merge dropped %s: %#v", key, mergedHeaders)
		}
	}
	if mergedHeaders[":status"] != "200" {
		t.Fatalf("merge status = %#v", mergedHeaders[":status"])
	}
	if merged["streamId"] != 7 || merged["connectionId"] != clientID.String() {
		t.Fatalf("merge dropped identity %#v", merged)
	}

	t.Run("live", func(t *testing.T) {
		captured := make(chan map[string]any, 1)
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			captured <- clientRequestSourceProvenance(r, r.Proto, r.ProtoMajor, nil, nil)
			w.WriteHeader(http.StatusNoContent)
		}))
		server.EnableHTTP2 = true
		server.StartTLS()
		t.Cleanup(server.Close)

		response, err := server.Client().Get(server.URL + "/live?q=1")
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		if response.ProtoMajor != 2 {
			t.Fatalf("client negotiated %s", response.Proto)
		}
		got := <-captured
		if got["streamId"] != 1 {
			t.Fatalf("live HTTP/2 streamId = %#v provenance=%#v", got["streamId"], got)
		}
		liveHeaders := pseudoHeaderMap(t, got)
		livePath, _ := liveHeaders[":path"].(string)
		if liveHeaders[":method"] != "GET" || liveHeaders[":scheme"] != "https" || !strings.HasPrefix(livePath, "/live") {
			t.Fatalf("live pseudo-headers = %#v", liveHeaders)
		}
		if _, ok := got["connectionId"]; ok {
			t.Fatal("live server request invented an HTTP/2 connection id")
		}
	})
}

func TestHTTP3PseudoHeaders(t *testing.T) {
	request := &http.Request{
		Method:     "GET",
		URL:        &url.URL{Path: "/v1/items", RawQuery: "x=1"},
		Proto:      "HTTP/3.0",
		ProtoMajor: 3,
		Host:       "api.example",
		RequestURI: "/v1/items?x=1",
		Body:       &http3BodyStub{id: 8},
	}
	provenance := clientRequestSourceProvenance(request, "HTTP/3", 3, nil, nil)
	if provenance["quicStreamId"] != 8 {
		t.Fatalf("quicStreamId = %#v", provenance["quicStreamId"])
	}
	if _, ok := provenance["streamId"]; ok {
		t.Fatal("HTTP/3 provenance used the HTTP/2 streamId key")
	}
	if _, ok := provenance["connectionId"]; ok {
		t.Fatal("HTTP/3 provenance used the TCP connectionId key")
	}
	headers := pseudoHeaderMap(t, provenance)
	if headers[":method"] != "GET" || headers[":scheme"] != "https" || headers[":authority"] != "api.example" || headers[":path"] != "/v1/items?x=1" {
		t.Fatalf("HTTP/3 pseudo-headers = %#v", headers)
	}

	withoutStream := clientRequestSourceProvenance(&http.Request{
		Method:     "GET",
		URL:        &url.URL{Path: "/"},
		Proto:      "h3",
		ProtoMajor: 3,
		Host:       "api.example",
		RequestURI: "/",
		Body:       plainBodyStub{},
	}, "h3", 3, nil, nil)
	if _, ok := withoutStream["quicStreamId"]; ok {
		t.Fatalf("missing StreamID invented quicStreamId %#v", withoutStream["quicStreamId"])
	}
	if _, ok := withoutStream["pseudoHeaders"]; !ok {
		t.Fatal("HTTP/3 without a stream id dropped pseudo-headers")
	}

	http1 := clientRequestSourceProvenance(&http.Request{
		Method:     "GET",
		URL:        mustURL(t, "http://example.com/"),
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		Host:       "example.com",
		RequestURI: "/",
		Body:       &http3BodyStub{id: 4},
	}, "HTTP/1.1", 1, nil, nil)
	if http1 != nil {
		t.Fatalf("HTTP/1.1 produced HTTP/3 provenance %#v", http1)
	}

	responseProvenance := responseSourceProvenance(provenance, 204)
	if pseudoHeaderMap(t, responseProvenance)[":status"] != "204" {
		t.Fatalf("HTTP/3 response provenance = %#v", responseProvenance["pseudoHeaders"])
	}
	merged := mergeSourceProvenance(provenance, responseProvenance)
	mergedHeaders := pseudoHeaderMap(t, merged)
	if mergedHeaders[":method"] != "GET" || mergedHeaders[":path"] != "/v1/items?x=1" || mergedHeaders[":status"] != "204" {
		t.Fatalf("HTTP/3 merge = %#v", mergedHeaders)
	}
	if merged["quicStreamId"] != 8 {
		t.Fatalf("HTTP/3 merge dropped quicStreamId %#v", merged["quicStreamId"])
	}

	var connID mirrorConnID
	copy(connID.b[:], []byte{0xab, 0xcd, 0x01})
	connID.l = 3
	reflected := quicConnectionIDFromValue(reflect.ValueOf(&mirrorHTTP3Conn{
		conn: &mirrorQuicConn{
			connIDGenerator: &mirrorConnIDGenerator{
				activeSrcConnIDs: map[uint64]mirrorConnID{0: connID},
			},
		},
	}))
	if reflected != "abcd01" {
		t.Fatalf("reflected QUIC connection id = %q", reflected)
	}

	t.Run("live", func(t *testing.T) {
		cert := newTestCertificate(t)
		packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		captured := make(chan map[string]any, 1)
		server := &http3.Server{
			TLSConfig: http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{cert}}),
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				captured <- clientRequestSourceProvenance(r, r.Proto, r.ProtoMajor, nil, w)
				w.WriteHeader(http.StatusNoContent)
			}),
		}
		serveErr := make(chan error, 1)
		go func() {
			serveErr <- server.Serve(packetConn)
		}()
		t.Cleanup(func() {
			_ = server.Close()
			_ = packetConn.Close()
		})

		transport := &http3.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
				NextProtos:         []string{http3.NextProtoH3},
			},
		}
		t.Cleanup(func() { _ = transport.Close() })
		client := &http.Client{Timeout: 5 * time.Second, Transport: transport}
		response, err := client.Get("https://" + packetConn.LocalAddr().String() + "/v1/items?x=1")
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		io.Copy(io.Discard, response.Body)
		got := <-captured
		if got == nil {
			t.Fatal("live HTTP/3 handler did not record provenance")
		}
		if _, ok := got["quicStreamId"]; !ok {
			t.Fatalf("live HTTP/3 missing quicStreamId: %#v", got)
		}
		connID, _ := got["quicConnectionId"].(string)
		if connID == "" || strings.Contains(connID, ":") {
			t.Fatalf("live quicConnectionId = %#v", got["quicConnectionId"])
		}
		liveHeaders := pseudoHeaderMap(t, got)
		if liveHeaders[":method"] != "GET" || liveHeaders[":scheme"] != "https" || liveHeaders[":path"] != "/v1/items?x=1" {
			t.Fatalf("live HTTP/3 pseudo-headers = %#v", liveHeaders)
		}
		if liveHeaders[":authority"] == "" {
			t.Fatal("live HTTP/3 missing :authority")
		}
		select {
		case err := <-serveErr:
			if err != nil && !strings.Contains(err.Error(), "closed") && !strings.Contains(err.Error(), "server closed") {
				t.Fatal(err)
			}
		default:
		}
	})
}

type mirrorConnID struct {
	b [20]byte
	l uint8
}

type mirrorConnIDGenerator struct {
	activeSrcConnIDs map[uint64]mirrorConnID
}

type mirrorQuicConn struct {
	connIDGenerator *mirrorConnIDGenerator
}

type mirrorHTTP3Conn struct {
	conn *mirrorQuicConn
}

func assertHTTP2RequestProvenance(t *testing.T, provenance map[string]any, streamID int, connectionID string) {
	t.Helper()
	if provenance["streamId"] != streamID {
		t.Fatalf("streamId = %#v", provenance["streamId"])
	}
	if provenance["connectionId"] != connectionID {
		t.Fatalf("connectionId = %#v", provenance["connectionId"])
	}
	if _, ok := provenance["quicStreamId"]; ok {
		t.Fatal("HTTP/2 provenance included quicStreamId")
	}
	headers := pseudoHeaderMap(t, provenance)
	if headers[":method"] != "POST" || headers[":scheme"] != "https" || headers[":authority"] != "example.com" || headers[":path"] != "/v1/items?x=1" {
		t.Fatalf("pseudo-headers = %#v", headers)
	}
}

func pseudoHeaderMap(t *testing.T, provenance map[string]any) map[string]any {
	t.Helper()
	if provenance == nil {
		t.Fatal("missing sourceProvenance")
	}
	headers, ok := provenance["pseudoHeaders"].(map[string]any)
	if !ok || len(headers) == 0 {
		t.Fatalf("pseudoHeaders = %#v", provenance["pseudoHeaders"])
	}
	return headers
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func newTestCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
