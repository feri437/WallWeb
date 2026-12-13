package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

// tunnelNet is the subset of netstack.Net the SOCKS5 server
// needs; tests substitute a fake.
type tunnelNet interface {
	DialContextTCPAddrPort(ctx context.Context, addr netip.AddrPort) (net.Conn, error)
	DialUDPAddrPort(laddr, raddr netip.AddrPort) (net.PacketConn, error)
	LookupHost(host string) ([]string, error)
}

// socksServer is a minimal SOCKS5 (RFC 1928) server: no-auth,
// TCP CONNECT and UDP ASSOCIATE — exactly what the app's
// Tun2Socks forwarder and TunnelProber use. All dials go
// through the WireGuard netstack, never the host network.
type socksServer struct {
	tnet tunnelNet
	// Concurrent-client cap (cores audit PART A): the
	// accept loop spawned an unbounded goroutine per
	// connection, so any local app could exhaust the
	// core's file descriptors and kill the tunnel.
	// Aether's core caps clients the same way.
	sem chan struct{}
	// listenPacket creates the UDP relay socket; tests
	// substitute an in-memory pipe (the build VM's sandbox
	// blocks unconnected UDP sendto).
	listenPacket func() (net.PacketConn, error)
}

const maxSocksClients = 512
const maxUdpSessions = 256

func (s *socksServer) serve(ln net.Listener) error {
	if s.sem == nil {
		s.sem = make(chan struct{}, maxSocksClients)
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		select {
		case s.sem <- struct{}{}:
			go func() {
				defer func() { <-s.sem }()
				s.handle(conn)
			}()
		default:
			// At cap: refuse fast instead of queueing
			// unbounded goroutines/FDs.
			conn.Close()
		}
	}
}

func (s *socksServer) handle(conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	buf := make([]byte, 512)
	if _, err := io.ReadFull(conn, buf[:2]); err != nil {
		return
	}
	if buf[0] != 0x05 {
		return
	}
	nMethods := int(buf[1])
	if _, err := io.ReadFull(conn, buf[:nMethods]); err != nil {
		return
	}
	// No-auth only, and only when actually offered
	// (cores audit PART A): the old code selected
	// no-auth even for a client that never offered it.
	offered := false
	for _, m := range buf[:nMethods] {
		if m == 0x00 {
			offered = true
		}
	}
	if !offered {
		conn.Write([]byte{0x05, 0xFF})
		return
	}
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}
	if _, err := io.ReadFull(conn, buf[:4]); err != nil {
		return
	}
	if buf[0] != 0x05 || buf[2] != 0x00 {
		return
	}
	cmd, atyp := buf[1], buf[3]
	addr, err := readSocksAddr(conn, atyp)
	if err != nil {
		return
	}
	switch cmd {
	case 0x01: // CONNECT
		s.connect(conn, addr)
	case 0x03: // UDP ASSOCIATE
		s.udpAssociate(conn)
	default:
		writeSocksReply(conn, 0x07, netip.AddrPort{})
	}
}

// readSocksAddr reads ATYP-address + port. Domain names are
// resolved inside the tunnel (netstack DNS), never locally.
func (s *socksServer) resolve(addr socksAddr) (netip.AddrPort, error) {
	if addr.ip.IsValid() {
		return netip.AddrPortFrom(addr.ip, addr.port), nil
	}
	// Bounded resolve (cores audit PART A): netstack
	// LookupHost has no context; a stuck tunnel DNS
	// used to pin this goroutine (and its client slot)
	// forever. The lookup itself may linger in the
	// netstack, but the client is answered in 10 s.
	type lookupResult struct {
		addrs []string
		err   error
	}
	ch := make(chan lookupResult, 1)
	go func() {
		a, e := s.tnet.LookupHost(addr.domain)
		ch <- lookupResult{a, e}
	}()
	var addrs []string
	var err error
	select {
	case r := <-ch:
		addrs, err = r.addrs, r.err
	case <-time.After(10 * time.Second):
		return netip.AddrPort{}, fmt.Errorf(
			"resolve %s: timeout", addr.domain)
	}
	if err != nil || len(addrs) == 0 {
		return netip.AddrPort{}, fmt.Errorf("resolve %s: %v", addr.domain, err)
	}
	// Prefer IPv4: WARP v6 works but Tun2Socks rejects v6
	// fast, and v4 is the proven path.
	for _, a := range addrs {
		if ip, err := netip.ParseAddr(a); err == nil && ip.Is4() {
			return netip.AddrPortFrom(ip, addr.port), nil
		}
	}
	ip, err := netip.ParseAddr(addrs[0])
	if err != nil {
		return netip.AddrPort{}, err
	}
	return netip.AddrPortFrom(ip, addr.port), nil
}

type socksAddr struct {
	ip     netip.Addr
	domain string
	port   uint16
}

func readSocksAddr(r io.Reader, atyp byte) (socksAddr, error) {
	var out socksAddr
	switch atyp {
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(r, b); err != nil {
			return out, err
		}
		out.ip = netip.AddrFrom4([4]byte(b))
	case 0x03:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(r, lb); err != nil {
			return out, err
		}
		b := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(r, b); err != nil {
			return out, err
		}
		out.domain = string(b)
	case 0x04:
		b := make([]byte, 16)
		if _, err := io.ReadFull(r, b); err != nil {
			return out, err
		}
		out.ip = netip.AddrFrom16([16]byte(b))
	default:
		return out, fmt.Errorf("bad atyp %d", atyp)
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(r, pb); err != nil {
		return out, err
	}
	out.port = binary.BigEndian.Uint16(pb)
	return out, nil
}

func writeSocksReply(w io.Writer, rep byte, bound netip.AddrPort) {
	ip := bound.Addr()
	if !ip.IsValid() {
		ip = netip.IPv4Unspecified()
	}
	var msg []byte
	if ip.Is4() {
		b := ip.As4()
		msg = []byte{0x05, rep, 0x00, 0x01, b[0], b[1], b[2], b[3]}
	} else {
		b := ip.As16()
		msg = append([]byte{0x05, rep, 0x00, 0x04}, b[:]...)
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], bound.Port())
	msg = append(msg, pb[:]...)
	w.Write(msg)
}

func (s *socksServer) connect(client net.Conn, addr socksAddr) {
	dst, err := s.resolve(addr)
	if err != nil {
		writeSocksReply(client, 0x04, netip.AddrPort{})
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	remote, err := s.tnet.DialContextTCPAddrPort(ctx, dst)
	if err != nil {
		writeSocksReply(client, 0x05, netip.AddrPort{})
		return
	}
	defer remote.Close()
	bound := netip.AddrPort{}
	if la, ok := remote.LocalAddr().(*net.TCPAddr); ok {
		if ip, ok := netip.AddrFromSlice(la.IP); ok {
			bound = netip.AddrPortFrom(ip.Unmap(), uint16(la.Port))
		}
	}
	writeSocksReply(client, 0x00, bound)
	client.SetDeadline(time.Time{})
	proxyBoth(client, remote)
}

func proxyBoth(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		io.Copy(b, a)
		if tc, ok := b.(interface{ CloseWrite() error }); ok {
			tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		io.Copy(a, b)
		if tc, ok := a.(interface{ CloseWrite() error }); ok {
			tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	// One direction EOF'd (half-close): the other may
	// still be streaming a long response — the old 2 s
	// grace truncated any download that outlived it
	// after the client half-closed. Wait for it, with
	// a generous zombie cap; a vanished peer surfaces
	// as a copy error long before that.
	select {
	case <-done:
	case <-time.After(10 * time.Minute):
	}
}

// udpAssociate relays datagrams until the TCP control
// connection closes (RFC 1928). One tunnel UDP socket per
// destination, reaped after 60 s idle.
func (s *socksServer) udpAssociate(control net.Conn) {
	listen := s.listenPacket
	if listen == nil {
		listen = func() (net.PacketConn, error) {
			return net.ListenPacket("udp", "127.0.0.1:0")
		}
	}
	relay, err := listen()
	if err != nil {
		writeSocksReply(control, 0x01, netip.AddrPort{})
		return
	}
	defer relay.Close()
	bound := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), 0)
	if ua, ok := relay.LocalAddr().(*net.UDPAddr); ok {
		bound = netip.AddrPortFrom(bound.Addr(), uint16(ua.Port))
	} else if _, p, err := net.SplitHostPort(
		relay.LocalAddr().String()); err == nil {
		if port, err := strconv.Atoi(p); err == nil {
			bound = netip.AddrPortFrom(bound.Addr(), uint16(port))
		}
	}
	writeSocksReply(control, 0x00, bound)
	control.SetDeadline(time.Time{})

	closed := make(chan struct{})
	go func() {
		io.Copy(io.Discard, control)
		close(closed)
		relay.Close()
	}()

	type session struct {
		conn   net.PacketConn
		client net.Addr
		last   time.Time
	}
	var mu sync.Mutex
	sessions := map[netip.AddrPort]*session{}
	defer func() {
		mu.Lock()
		for _, sess := range sessions {
			sess.conn.Close()
		}
		mu.Unlock()
	}()

	buf := make([]byte, 65535)
	for {
		relay.SetReadDeadline(time.Now().Add(30 * time.Second))
		n, clientAddr, err := relay.ReadFrom(buf)
		if err != nil {
			select {
			case <-closed:
				return
			default:
			}
			// Idle reap, then keep waiting while control lives.
			mu.Lock()
			for dst, sess := range sessions {
				if time.Since(sess.last) > 60*time.Second {
					sess.conn.Close()
					delete(sessions, dst)
				}
			}
			mu.Unlock()
			continue
		}
		// SOCKS UDP header: RSV(2) FRAG(1) ATYP DST PORT.
		if n < 4 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 {
			continue // fragmentation unsupported: drop
		}
		hdrLen, dst, err := parseUdpHeader(buf[:n])
		if err != nil {
			continue
		}
		target, err := s.resolve(dst)
		if err != nil {
			continue
		}
		mu.Lock()
		sess, ok := sessions[target]
		if !ok && len(sessions) >= maxUdpSessions {
			// Session cap (cores audit PART A): each
			// destination pins a netstack UDP socket;
			// unbounded destinations exhaust the core.
			mu.Unlock()
			continue
		}
		if !ok {
			// Unspecified local addr of the right family.
			laddr := netip.AddrPortFrom(netip.IPv4Unspecified(), 0)
			if target.Addr().Is6() {
				laddr = netip.AddrPortFrom(netip.IPv6Unspecified(), 0)
			}
			pc, err := s.tnet.DialUDPAddrPort(laddr, target)
			if err != nil {
				mu.Unlock()
				continue
			}
			sess = &session{conn: pc, client: clientAddr}
			sessions[target] = sess
			go func(dst netip.AddrPort, sess *session) {
				rbuf := make([]byte, 65535)
				for {
					sess.conn.SetReadDeadline(
						time.Now().Add(90 * time.Second))
					m, _, err := sess.conn.ReadFrom(rbuf)
					if err != nil {
						// Reader death must retire the
						// session (all-cores audit):
						// left in the map, outbound
						// packets kept sess.last fresh
						// so idle-reap never fired,
						// while replies were lost
						// forever (reader gone).
						mu.Lock()
						if sessions[dst] == sess {
							delete(sessions, dst)
						}
						mu.Unlock()
						sess.conn.Close()
						return
					}
					mu.Lock()
					client := sess.client
					sess.last = time.Now()
					mu.Unlock()
					pkt := appendUdpHeader(nil, dst)
					pkt = append(pkt, rbuf[:m]...)
					relay.WriteTo(pkt, client)
				}
			}(target, sess)
		}
		sess.client = clientAddr
		sess.last = time.Now()
		pc := sess.conn
		mu.Unlock()
		// Connected UDP socket: Write, not WriteTo(nil)
		// (Go rejects WriteTo on a pre-connected conn).
		if w, ok := pc.(io.Writer); ok {
			w.Write(buf[hdrLen:n])
		} else {
			pc.WriteTo(buf[hdrLen:n], nil)
		}
	}
}

func parseUdpHeader(pkt []byte) (int, socksAddr, error) {
	var out socksAddr
	atyp := pkt[3]
	off := 4
	switch atyp {
	case 0x01:
		if len(pkt) < off+4+2 {
			return 0, out, fmt.Errorf("short udp header")
		}
		out.ip = netip.AddrFrom4([4]byte(pkt[off : off+4]))
		off += 4
	case 0x03:
		if len(pkt) < off+1 {
			return 0, out, fmt.Errorf("short udp header")
		}
		l := int(pkt[off])
		off++
		if len(pkt) < off+l+2 {
			return 0, out, fmt.Errorf("short udp header")
		}
		out.domain = string(pkt[off : off+l])
		off += l
	case 0x04:
		if len(pkt) < off+16+2 {
			return 0, out, fmt.Errorf("short udp header")
		}
		out.ip = netip.AddrFrom16([16]byte(pkt[off : off+16]))
		off += 16
	default:
		return 0, out, fmt.Errorf("bad atyp %d", atyp)
	}
	out.port = binary.BigEndian.Uint16(pkt[off : off+2])
	return off + 2, out, nil
}

func appendUdpHeader(dst []byte, addr netip.AddrPort) []byte {
	ip := addr.Addr()
	dst = append(dst, 0, 0, 0)
	if ip.Is4() {
		b := ip.As4()
		dst = append(dst, 0x01)
		dst = append(dst, b[:]...)
	} else {
		b := ip.As16()
		dst = append(dst, 0x04)
		dst = append(dst, b[:]...)
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], addr.Port())
	return append(dst, pb[:]...)
}

// addrPortString is a tiny helper for logs/tests.
func addrPortString(a netip.AddrPort) string {
	return net.JoinHostPort(a.Addr().String(), strconv.Itoa(int(a.Port())))
}
