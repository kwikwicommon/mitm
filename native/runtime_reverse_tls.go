package mitm

import (
	"crypto/tls"
	"net"
	"strconv"
	"time"
)

// The TLS front end is loopback-only. Once decrypted, requests go through the
// same origin-form validation and capture pipeline as the plain local entry.
func serveLocalReverseTLS(client net.Conn, proxyPort int, certificateFor func(string) (*tls.Certificate, error)) {
	defer client.Close()
	peer, _, err := net.SplitHostPort(client.RemoteAddr().String())
	if err != nil || !net.ParseIP(peer).IsLoopback() || !hasLocalReverseEntries() {
		return
	}
	certificate, err := certificateFor("127.0.0.1")
	if err != nil {
		return
	}
	front := tls.Server(client, &tls.Config{
		Certificates:           []tls.Certificate{*certificate},
		SessionTicketsDisabled: true,
		MinVersion:             tls.VersionTLS12,
		NextProtos:             []string{"http/1.1"},
	})
	_ = front.SetDeadline(time.Now().Add(5 * time.Second))
	if err := front.Handshake(); err != nil {
		return
	}
	_ = front.SetDeadline(time.Time{})
	backend, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(proxyPort)), 3*time.Second)
	if err != nil {
		return
	}
	defer backend.Close()
	transferBidirectional(front, backend)
}

func hasLocalReverseEntries() bool {
	reverseProxyRulesMu.RLock()
	defer reverseProxyRulesMu.RUnlock()
	for _, rule := range reverseProxyRules {
		if rule.LocalEntry && rule.Enabled {
			return true
		}
	}
	return false
}
