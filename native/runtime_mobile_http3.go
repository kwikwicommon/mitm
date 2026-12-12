package mitm

import (
	"context"
	"fmt"
	"log"
	"net"
	"sync"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

type mobileHTTP3DeviceKey struct{}

type mobileHTTP3Source struct {
	ID      uint64 `json:"id"`
	Address string `json:"address"`
	server  *http3.Server
	conn    net.PacketConn
	owner   *http3.Server
}

var mobileHTTP3Sources = struct {
	sync.Mutex
	nextID   uint64
	sessions map[uint64]*mobileHTTP3Source
}{sessions: make(map[uint64]*mobileHTTP3Source)}

// A source-specific loopback listener attributes encrypted QUIC without
// modifying the client's packets, SNI, or HTTP headers.
func startMobileHTTP3Source(deviceID string) (*mobileHTTP3Source, error) {
	if !mobileTunnelDeviceID.MatchString(deviceID) {
		return nil, fmt.Errorf("invalid mobile tunnel device identity")
	}
	http3State.mu.Lock()
	defer http3State.mu.Unlock()
	if http3State.server == nil {
		return nil, fmt.Errorf("the HTTP/3 capture listener is not running")
	}
	mobileHTTP3Sources.Lock()
	defer mobileHTTP3Sources.Unlock()
	if len(mobileHTTP3Sources.sessions) >= 16 {
		return nil, fmt.Errorf("mobile HTTP/3 source limit reached")
	}
	packet, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	mobileHTTP3Sources.nextID++
	source := &mobileHTTP3Source{ID: mobileHTTP3Sources.nextID, Address: packet.LocalAddr().String(), conn: packet, owner: http3State.server}
	source.server = &http3.Server{
		TLSConfig:      http3State.server.TLSConfig.Clone(),
		QUICConfig:     inboundQUICConfig(),
		MaxHeaderBytes: 32 << 10,
		Handler:   bindHTTP3Handler(http3State.consumer),
		ConnContext: func(ctx context.Context, connection *quic.Conn) context.Context {
			return context.WithValue(trackHTTP3Connection(ctx, connection), mobileHTTP3DeviceKey{}, deviceID)
		},
	}
	mobileHTTP3Sources.sessions[source.ID] = source
	safeGo("mobile-http3", func() {
		defer stopMobileHTTP3Source(source.ID)
		if err := source.server.Serve(packet); err != nil && !isHTTP3Closed(err) {
			log.Printf("[PROXY] mobile HTTP/3 source stopped: %v", err)
		}
	}, nil)
	return source, nil
}

func stopMobileHTTP3Source(id uint64) {
	mobileHTTP3Sources.Lock()
	source := mobileHTTP3Sources.sessions[id]
	delete(mobileHTTP3Sources.sessions, id)
	mobileHTTP3Sources.Unlock()
	if source != nil {
		source.close()
	}
}

func stopMobileHTTP3Sources(owner *http3.Server) {
	if owner == nil {
		return
	}
	mobileHTTP3Sources.Lock()
	var sources []*mobileHTTP3Source
	for id, source := range mobileHTTP3Sources.sessions {
		if source.owner == owner {
			sources = append(sources, source)
			delete(mobileHTTP3Sources.sessions, id)
		}
	}
	mobileHTTP3Sources.Unlock()
	for _, source := range sources {
		source.close()
	}
}

func (s *mobileHTTP3Source) close() {
	_ = s.server.Close()
	_ = s.conn.Close()
}
