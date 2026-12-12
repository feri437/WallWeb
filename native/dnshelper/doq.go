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
	resp, conn, err := u.queryOnce(ctx, msg)
	if err != nil && ctx.Err() == nil {
		// Stale reused connection (NAT/idle death):
		// one retry on a fresh connection. Drop only
		// the connection that failed (PART B): another
		// goroutine may already have replaced it, and
		// closing the fresh one punished every query.
		u.dropConn(conn)
		resp, _, err = u.queryOnce(ctx, msg)
	}
	return resp, err
}

func (u *doqUpstream) getConn(
	ctx context.Context,
) (*quic.Conn, error) {
	u.mu.Lock()
	if u.conn != nil {
		select {
		case <-u.conn.Context().Done():
			u.conn = nil
		default:
			conn := u.conn
			u.mu.Unlock()
			return conn, nil
		}
	}
	u.mu.Unlock()
	// Dial WITHOUT the lock (PART B): holding it across
	// the handshake serialized every concurrent query
	// behind one slow/filtered dial until its budget
	// died. Racing dials are harmless: the loser is
	// closed and the stored winner is used.
	tlsConf := doqTLSConfig(u.serverName)
	quicConf := &quic.Config{
		HandshakeIdleTimeout: 5 * time.Second,
		// Keepalive/idle pair (PART B): quic-go pings
		// at min(KeepAlivePeriod, idleTimeout/2), so
		// the old 60s/30s pair actually pinged every
		// 15 s. 25 s ping / 60 s idle keeps the conn
		// warm through a DNS-only session at half the
		// radio wakeups; the helper idle-exits after
		// 10 min without queries regardless.
		MaxIdleTimeout:  60 * time.Second,
		KeepAlivePeriod: 25 * time.Second,
	}
	conn, err := quic.DialAddr(ctx, u.addr, tlsConf, quicConf)
	if err != nil {
		return nil, err
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.conn != nil {
		select {
		case <-u.conn.Context().Done():
		default:
			_ = conn.CloseWithError(0, "")
			return u.conn, nil
		}
	}
	u.conn = conn
	return conn, nil
}

func (u *doqUpstream) dropConn(failed *quic.Conn) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if failed != nil && u.conn == failed {
		_ = u.conn.CloseWithError(0, "")
		u.conn = nil
	}
}

func (u *doqUpstream) queryOnce(
	ctx context.Context, msg []byte,
) ([]byte, *quic.Conn, error) {
	conn, err := u.getConn(ctx)
	if err != nil {
		return nil, nil, err
	}
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, conn, err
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
		return nil, conn, err
	}
	// Half-close (quic-go Close = send-direction FIN):
	// signals end of the query on this stream.
	if err := stream.Close(); err != nil {
		return nil, conn, err
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(stream, lenBuf[:]); err != nil {
		return nil, conn, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen < 12 || respLen > 65535 {
		return nil, conn, fmt.Errorf("bad DoQ response length %d", respLen)
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(stream, resp); err != nil {
		return nil, conn, err
	}
	// Restore the stub's transaction ID for validation
	// and delivery (question echo remains the real check).
	resp[0], resp[1] = msg[0], msg[1]
	return resp, conn, nil
}
