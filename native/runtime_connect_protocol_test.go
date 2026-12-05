package mitm

import (
	"bufio"
	"io"
	"strings"
	"testing"
)

func TestConnectClassificationPreservesHTTPAndOpaqueBytes(t *testing.T) {
	for _, sample := range []struct {
		name string
		data string
		http bool
	}{
		{"standard", "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n", true},
		{"extension method", "PROPFIND /dav HTTP/1.1\r\nHost: localhost\r\n\r\n", true},
		{"long request line", "REPORT /" + strings.Repeat("a", 16384) + " HTTP/1.1\r\n\r\n", true},
		{"server banner", "SSH-2.0-example\r\n", false},
		{"binary", "\x00\x01\x02\x03", false},
		{"incomplete", "GET /", false},
	} {
		t.Run(sample.name, func(t *testing.T) {
			reader, matched := sniffHTTPConnectRequest(bufio.NewReaderSize(strings.NewReader(sample.data), 32))
			if matched != sample.http {
				t.Fatalf("HTTP classification = %v, want %v", matched, sample.http)
			}
			preserved, err := io.ReadAll(reader)
			if err != nil || string(preserved) != sample.data {
				t.Fatalf("classification changed stream bytes: %v", err)
			}
		})
	}
}
