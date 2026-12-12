package main

// DNS-over-QUIC client (RFC 9250): one bidirectional QUIC
// stream per query, 2-byte length framing, DNS ID zero on
// the wire, ALPN "doq", TLS 1.3 with full certificate
// verification against the resolver hostname (dialed by IP
// literal so no system DNS lookup leaks or sinkholes the
// bootstrap). Connections are reused across queries; a
// failed connection is dropped and the query retried once
// on a fresh one when budget remains. No 0-RTT: replayable
// early data is not worth it for DNS here.

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

// doqTLSConfig is a test hook (unit tests pin a local CA);
// production always verifies against system roots.
var doqTLSConfig = func(serverName string) *tls.Config {
	return &tls.Config{
		ServerName: serverName,
		NextProtos: []string{"doq"},
		MinVersion: tls.VersionTLS13,
	}
}

type doqUpstream struct {
	addr       string // ip:port (853)
	serverName string

	mu   sync.Mutex
	conn *quic.Conn
}

func (u *doqUpstream) transport() byte { return transportDoQ }

func (u *doqUpstream) describe() string {
	return "doq:" + u.serverName + "@" + u.addr
}

func (u *doqUpstream) query(
	ctx context.Context, msg []byte,
) ([]byte, error) {
	resp, err := u.queryOnce(ctx, msg)
	if err != nil && ctx.Err() == nil {
		// Stale reused connection (NAT/idle death):
		// one retry on a fresh connection.
		u.dropConn()
		return u.queryOnce(ctx, msg)
	}
	return resp, err
}

func (u *doqUpstream) getConn(
	ctx context.Context,
) (*quic.Conn, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.conn != nil {
		select {
		case <-u.conn.Context().Done():
			u.conn = nil
		default:
			return u.conn, nil
		}
	}
	tlsConf := doqTLSConfig(u.serverName)
	quicConf := &quic.Config{
		HandshakeIdleTimeout: 5 * time.Second,
		MaxIdleTimeout:       30 * time.Second,
		KeepAlivePeriod:      15 * time.Second,
	}
	conn, err := quic.DialAddr(ctx, u.addr, tlsConf, quicConf)
	if err != nil {
		return nil, err
	}
	u.conn = conn
	return conn, nil
}

func (u *doqUpstream) dropConn() {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.conn != nil {
		_ = u.conn.CloseWithError(0, "")
		u.conn = nil
	}
}

func (u *doqUpstream) queryOnce(
	ctx context.Context, msg []byte,
) ([]byte, error) {
	conn, err := u.getConn(ctx)
	if err != nil {
		return nil, err
	}
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = stream.SetDeadline(deadline)
	}
	// RFC 9250: DNS ID MUST be zero over DoQ; the stream
	// itself correlates query and response.
	wire := append([]byte{}, msg...)
	wire[0], wire[1] = 0, 0
	frame := make([]byte, 2+len(wire))
	binary.BigEndian.PutUint16(frame, uint16(len(wire)))
	copy(frame[2:], wire)
	if _, err := stream.Write(frame); err != nil {
		return nil, err
	}
	// Half-close (quic-go Close = send-direction FIN):
	// signals end of the query on this stream.
	if err := stream.Close(); err != nil {
		return nil, err
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(stream, lenBuf[:]); err != nil {
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen < 12 || respLen > 65535 {
		return nil, fmt.Errorf("bad DoQ response length %d", respLen)
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(stream, resp); err != nil {
		return nil, err
	}
	// Restore the stub's transaction ID for validation
	// and delivery (question echo remains the real check).
	resp[0], resp[1] = msg[0], msg[1]
	return resp, nil
}
