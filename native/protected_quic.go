package mitm

import (
	"context"
	"crypto/tls"
	"errors"
	"net"

	"github.com/quic-go/quic-go"
)

func dialProtectedQUIC(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error),
	address string, tlsConfig *tls.Config, config *quic.Config,
) (*quic.Conn, error) {
	outbound, err := dial(ctx, "udp", address)
	if err != nil {
		return nil, err
	}
	peer := outbound.RemoteAddr()
	packet := connectedQUICPacketConn{Conn: outbound, peer: peer}
	connection, err := quic.DialEarly(ctx, packet, peer, tlsConfig, config)
	if err != nil {
		_ = outbound.Close()
		return nil, err
	}
	go func() {
		<-connection.Context().Done()
		_ = outbound.Close()
	}()
	return connection, nil
}

// quic-go uses datagrams while the protected UDP connection stays tied to
// the selected origin and cannot migrate to a different remote address.
type connectedQUICPacketConn struct {
	net.Conn
	peer net.Addr
}

func (packet connectedQUICPacketConn) ReadFrom(buffer []byte) (int, net.Addr, error) {
	n, err := packet.Read(buffer)
	return n, packet.peer, err
}

func (packet connectedQUICPacketConn) WriteTo(buffer []byte, address net.Addr) (int, error) {
	if address == nil || address.String() != packet.peer.String() {
		return 0, errors.New("protected QUIC peer address changed")
	}
	return packet.Write(buffer)
}
