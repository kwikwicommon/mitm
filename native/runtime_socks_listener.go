package mitm

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

func serveLocalSocks5(client net.Conn, proxyPort int) {
	defer client.Close()
	host, _, err := net.SplitHostPort(client.RemoteAddr().String())
	if err != nil || !net.ParseIP(host).IsLoopback() {
		return
	}
	_ = client.SetDeadline(time.Now().Add(10 * time.Second))
	reader := bufio.NewReader(client)
	var hello [2]byte
	if _, err := io.ReadFull(reader, hello[:]); err != nil || hello[0] != 5 || hello[1] == 0 {
		return
	}
	methods := make([]byte, hello[1])
	if _, err := io.ReadFull(reader, methods); err != nil {
		return
	}
	supportsNoAuth := false
	for _, method := range methods {
		if method == 0 {
			supportsNoAuth = true
			break
		}
	}
	if !supportsNoAuth {
		_, _ = client.Write([]byte{5, 255})
		return
	}
	if _, err := client.Write([]byte{5, 0}); err != nil {
		return
	}
	var command [4]byte
	if _, err := io.ReadFull(reader, command[:]); err != nil || command[0] != 5 || command[2] != 0 {
		return
	}
	if command[1] != 1 {
		writeLocalSocksReply(client, 7)
		return
	}
	host, err = readSocksDestination(reader, command[3])
	if err != nil {
		writeLocalSocksReply(client, 8)
		return
	}
	var port [2]byte
	if _, err := io.ReadFull(reader, port[:]); err != nil || binary.BigEndian.Uint16(port[:]) == 0 {
		writeLocalSocksReply(client, 8)
		return
	}
	address := net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(port[:]))))
	proxyAddress := net.JoinHostPort("127.0.0.1", strconv.Itoa(proxyPort))
	proxy, err := net.DialTimeout("tcp", proxyAddress, 3*time.Second)
	if err != nil {
		writeLocalSocksReply(client, 1)
		return
	}
	defer proxy.Close()
	_ = proxy.SetDeadline(time.Now().Add(6 * time.Second))
	request := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: address},
		Host:   address,
		Header: make(http.Header),
	}
	if err := request.Write(proxy); err != nil {
		writeLocalSocksReply(client, 1)
		return
	}
	downstream := bufio.NewReader(proxy)
	response, err := http.ReadResponse(downstream, request)
	if err != nil || response.StatusCode != http.StatusOK {
		writeLocalSocksReply(client, 2)
		return
	}
	if err := writeLocalSocksReply(client, 0); err != nil {
		return
	}
	_ = client.SetDeadline(time.Time{})
	_ = proxy.SetDeadline(time.Time{})
	transferBidirectional(
		&bufferedConn{Conn: client, reader: reader},
		&bufferedConn{Conn: proxy, reader: downstream},
	)
}

func writeLocalSocksReply(client net.Conn, status byte) error {
	_, err := client.Write([]byte{5, status, 0, 1, 0, 0, 0, 0, 0, 0})
	return err
}

func readSocksDestination(reader *bufio.Reader, kind byte) (string, error) {
	var bytes []byte
	switch kind {
	case 1:
		bytes = make([]byte, net.IPv4len)
	case 4:
		bytes = make([]byte, net.IPv6len)
	case 3:
		length, err := reader.ReadByte()
		if err != nil || length == 0 {
			return "", fmt.Errorf("invalid SOCKS5 domain length")
		}
		bytes = make([]byte, length)
	default:
		return "", fmt.Errorf("unsupported SOCKS5 address type")
	}
	if _, err := io.ReadFull(reader, bytes); err != nil {
		return "", err
	}
	if kind == 3 {
		for _, b := range bytes {
			if !(b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '.' || b == '-') {
				return "", fmt.Errorf("invalid SOCKS5 domain")
			}
		}
		return string(bytes), nil
	}
	return net.IP(bytes).String(), nil
}
