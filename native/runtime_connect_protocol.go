package mitm

import (
	"bufio"
	"bytes"
	"regexp"
	"strings"
)

var httpMethodToken = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")

// Classification leaves all bytes in the returned reader, including opaque
// protocols. HTTP extension methods follow the same route as standard methods.
func sniffHTTPConnectRequest(reader *bufio.Reader) (*bufio.Reader, bool) {
	const maxRequestLineBytes = 1 << 20
	for {
		available := reader.Buffered()
		if available > 0 {
			prefix, _ := reader.Peek(available)
			if end := bytes.IndexByte(prefix, '\n'); end >= 0 {
				line := strings.TrimSuffix(string(prefix[:end]), "\r")
				parts := strings.Split(line, " ")
				return reader, len(parts) == 3 && httpMethodToken.MatchString(parts[0]) &&
					parts[1] != "" && (parts[2] == "HTTP/1.0" || parts[2] == "HTTP/1.1")
			}
		}
		if available >= maxRequestLineBytes {
			return reader, false
		}
		if available == reader.Size() {
			size := reader.Size() * 2
			if size > maxRequestLineBytes {
				size = maxRequestLineBytes
			}
			reader = bufio.NewReaderSize(reader, size)
		}
		if _, err := reader.Peek(available + 1); err != nil {
			return reader, false
		}
	}
}
