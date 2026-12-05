package mitm

import (
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"strings"
	"time"
)

func captureClientTLSFailureForConsumer(consumer *runtimeEventConsumer, authority string, conn net.Conn, err error) {
	var remote *net.OpError
	if !consumer.available() || !errors.As(err, &remote) || remote.Op != "remote error" {
		return
	}
	var rejection string
	message := strings.ToLower(remote.Err.Error())
	for _, known := range []string{
		"unknown certificate authority", "unknown certificate", "bad certificate", "certificate unknown",
	} {
		if strings.Contains(message, known) {
			rejection = known
			break
		}
	}
	if rejection == "" || authority == "" {
		return
	}
	target := &url.URL{Scheme: "https", Host: authority}
	if target.Hostname() == "" {
		return
	}
	clientAddress, clientPort := resolveClientAddress(conn)
	id := nextNativeEventID()
	payload, _ := json.Marshal(RequestData{
		ID: id, Method: "CONNECT", URL: target.String(),
		Host: target.Hostname(), Protocol: "https",
		Timestamp: time.Now(), ClientAddress: clientAddress, ClientPort: clientPort,
		SourceProvenance: map[string]any{"clientTlsFailure": rejection},
	})
	consumer.dispatch(id, "request_observe", string(payload))
}
