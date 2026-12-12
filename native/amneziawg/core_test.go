package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func testKey(fill byte) string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{fill}, 32))
}

func validConfigText() string {
	return strings.Join([]string{
		"private_key=" + testKey(1),
		"peer_public_key=" + testKey(2),
		"address_v4=172.16.0.2",
		"address_v6=2606:4700:110:8a36:1234:5678:9abc:def0",
		"endpoint=162.159.192.1:2408",
		"endpoint=188.114.97.1:4500",
		"jc=4", "jmin=48", "jmax=96",
		"mtu=1280", "socks_port=1819", "dns=1.1.1.1,1.0.0.1",
	}, "\n")
}

func TestParseConfigValid(t *testing.T) {
	cfg, err := parseConfig(validConfigText())
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.endpoints) != 2 || cfg.jc != 4 || cfg.socksPort != 1819 {
		t.Fatalf("unexpected cfg: %+v", cfg)
	}
	uapi, err := cfg.uapiConfig(cfg.endpoints[0])
	if err != nil {
		t.Fatal(err)
	}
	// Stock-server safety pins: only junk obfuscates.
	for _, want := range []string{
		"jc=4\n", "jmin=48\n", "jmax=96\n",
		"s1=0\n", "s2=0\n", "h1=1\n", "h2=2\n", "h3=3\n", "h4=4\n",
		"allowed_ip=0.0.0.0/0\n", "allowed_ip=::/0\n",
		"endpoint=162.159.192.1:2408\n",
		// AmneziaWG 3.1 client-side params.
		"content_padding_addition=8-32\n",
		"rekey_after_time=105-135\n",
		"keepalive_timeout=8-12\n",
		"persistent_keepalive_interval=22-28\n",
	} {
		if !strings.Contains(uapi, want) {
			t.Errorf("uapi missing %q:\n%s", want, uapi)
		}
	}
	// Server-side 3.1 params must NEVER reach a stock
	// WARP/VPNBook peer (handshake would break).
	for _, banned := range []string{
		"s3=", "s4=", "header_protection_key=",
		"random_trailers=", "disable_cookies=",
	} {
		if strings.Contains(uapi, banned) {
			t.Errorf("uapi carries server-side %q:\n%s",
				banned, uapi)
		}
	}
	if strings.Contains(uapi, testKey(1)) {
		t.Error("uapi leaks base64 private key form")
	}
}

func TestParseConfigRejects(t *testing.T) {
	bad := []string{
		"", // nothing
		strings.Replace(validConfigText(), "jc=4", "jc=99", 1),
		strings.Replace(validConfigText(), "jmax=96", "jmax=10", 1),
		strings.Replace(validConfigText(), "jmax=96", "jmax=2000", 1),
		strings.Replace(validConfigText(),
			"endpoint=162.159.192.1:2408", "endpoint=nope", 1),
		strings.Replace(validConfigText(),
			"address_v4=172.16.0.2", "address_v4=999.1.1.1", 1),
		validConfigText() + "\nunknown_key=1",
		strings.Replace(validConfigText(),
			"private_key="+testKey(1), "private_key=AAAA", 1),
	}
	for i, text := range bad {
		if _, err := parseConfig(text); err == nil {
			t.Errorf("case %d: expected error", i)
		}
	}
}

// fakeNet echoes TCP and UDP for SOCKS tests.
type fakeNet struct{ echo net.Listener }

func (f *fakeNet) DialContextTCPAddrPort(
	ctx context.Context, addr netip.AddrPort,
) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp", f.echo.Addr().String())
}

func (f *fakeNet) DialUDPAddrPort(
	laddr, raddr netip.AddrPort,
) (net.PacketConn, error) {
	return net.DialUDP("udp", nil,
		&net.UDPAddr{IP: raddr.Addr().AsSlice(), Port: int(raddr.Port())})
}

func (f *fakeNet) LookupHost(host string) ([]string, error) {
	return []string{"93.184.216.34"}, nil
}

func startEcho(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go io.Copy(c, c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln
}

func startSocks(t *testing.T, fn tunnelNet) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &socksServer{tnet: fn}
	go srv.serve(ln)
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String()
}

func TestSocksConnectIPAndDomain(t *testing.T) {
	echo := startEcho(t)
	addr := startSocks(t, &fakeNet{echo: echo})
	for _, req := range [][]byte{
		// CONNECT 1.2.3.4:443 (fake dials echo regardless)
		{0x05, 0x01, 0x00, 0x01, 1, 2, 3, 4, 0x01, 0xbb},
		// CONNECT example.com:443
		append([]byte{0x05, 0x01, 0x00, 0x03, 11},
			append([]byte("example.com"), 0x01, 0xbb)...),
	} {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		conn.Write([]byte{0x05, 0x01, 0x00})
		greet := make([]byte, 2)
		if _, err := io.ReadFull(conn, greet); err != nil {
			t.Fatal(err)
		}
		if greet[0] != 0x05 || greet[1] != 0x00 {
			t.Fatalf("greeting %v", greet)
		}
		conn.Write(req)
		reply := make([]byte, 10)
		if _, err := io.ReadFull(conn, reply); err != nil {
			t.Fatal(err)
		}
		if reply[1] != 0x00 {
			t.Fatalf("connect rep=%d", reply[1])
		}
		conn.Write([]byte("ping"))
		got := make([]byte, 4)
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatal(err)
		}
		if string(got) != "ping" {
			t.Fatalf("echo %q", got)
		}
		conn.Close()
	}
}

// memPacketConn is an in-memory net.PacketConn pair end.
// The build VM sandbox blocks unconnected UDP sendto, so
// the relay plumbing is tested over pipes; the real UDP
// return path is a phone-only check.
type memAddr struct{ port int }

func (a memAddr) Network() string { return "udp" }
func (a memAddr) String() string  { return "127.0.0.1:" + itoa(a.port) }

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	digits := ""
	for i > 0 {
		digits = string(rune('0'+i%10)) + digits
		i /= 10
	}
	return digits
}

type memPacket struct {
	data []byte
	from net.Addr
}

type memPacketConn struct {
	local  memAddr
	inbox  chan memPacket
	peer   *memPacketConn
	closed chan struct{}
	once   sync.Once
	rdead  time.Time
}

func memPair(portA, portB int) (*memPacketConn, *memPacketConn) {
	a := &memPacketConn{local: memAddr{portA},
		inbox: make(chan memPacket, 16), closed: make(chan struct{})}
	b := &memPacketConn{local: memAddr{portB},
		inbox: make(chan memPacket, 16), closed: make(chan struct{})}
	a.peer, b.peer = b, a
	return a, b
}

func (c *memPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	var timeout <-chan time.Time
	if !c.rdead.IsZero() {
		timeout = time.After(time.Until(c.rdead))
	}
	select {
	case pkt := <-c.inbox:
		return copy(p, pkt.data), pkt.from, nil
	case <-c.closed:
		return 0, nil, net.ErrClosed
	case <-timeout:
		return 0, nil, os.ErrDeadlineExceeded
	}
}

func (c *memPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.peer.inbox <- memPacket{append([]byte(nil), p...), c.local}
	return len(p), nil
}

func (c *memPacketConn) Write(p []byte) (int, error) {
	return c.WriteTo(p, nil)
}

func (c *memPacketConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (c *memPacketConn) LocalAddr() net.Addr { return c.local }
func (c *memPacketConn) SetDeadline(t time.Time) error {
	c.rdead = t
	return nil
}
func (c *memPacketConn) SetReadDeadline(t time.Time) error {
	c.rdead = t
	return nil
}
func (c *memPacketConn) SetWriteDeadline(t time.Time) error { return nil }

// echoNet dials UDP to an in-memory echo peer.
type echoNet struct{ fakeNet }

func (e *echoNet) DialUDPAddrPort(
	laddr, raddr netip.AddrPort,
) (net.PacketConn, error) {
	mine, theirs := memPair(40001, int(raddr.Port()))
	go func() {
		buf := make([]byte, 2048)
		for {
			n, _, err := theirs.ReadFrom(buf)
			if err != nil {
				return
			}
			theirs.WriteTo(buf[:n], nil)
		}
	}()
	return mine, nil
}

func TestSocksUdpAssociate(t *testing.T) {
	relaySide, clientSide := memPair(1080, 50000)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srv := &socksServer{
		tnet: &echoNet{fakeNet{echo: startEcho(t)}},
		listenPacket: func() (net.PacketConn, error) {
			return relaySide, nil
		},
	}
	go srv.serve(ln)

	control, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	control.SetDeadline(time.Now().Add(5 * time.Second))
	control.Write([]byte{0x05, 0x01, 0x00})
	greet := make([]byte, 2)
	io.ReadFull(control, greet)
	control.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	reply := make([]byte, 10)
	if _, err := io.ReadFull(control, reply); err != nil {
		t.Fatal(err)
	}
	if reply[1] != 0x00 {
		t.Fatalf("udp associate rep=%d", reply[1])
	}
	if got := binary.BigEndian.Uint16(reply[8:10]); got != 1080 {
		t.Fatalf("relay port=%d want 1080", got)
	}

	pkt := []byte{0, 0, 0, 0x01, 8, 8, 8, 8, 0, 53}
	pkt = append(pkt, []byte("dns?")...)
	clientSide.WriteTo(pkt, nil)
	clientSide.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 2048)
	n, _, err := clientSide.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if n < 10 || string(buf[10:n]) != "dns?" {
		t.Fatalf("udp echo %q", buf[:n])
	}
	// Reply header must name the destination (8.8.8.8:53).
	if buf[3] != 0x01 || buf[4] != 8 || buf[8] != 0 || buf[9] != 53 {
		t.Fatalf("udp reply header %v", buf[:10])
	}
	// Fragmented datagram must be dropped, not relayed.
	frag := append([]byte{0, 0, 1, 0x01, 8, 8, 8, 8, 0, 53},
		[]byte("frag")...)
	clientSide.WriteTo(frag, nil)
	clientSide.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
	if _, _, err := clientSide.ReadFrom(buf); err == nil {
		t.Fatal("fragmented datagram was relayed")
	}
}

// Round-2 modes (2026-12-12): VPNBook plain WG
// (prove_mode=any + expected_loc + preshared), bounded
// scan cap, WARP-in-WARP nested config.
func TestParseConfigRound2Modes(t *testing.T) {
	base := validConfigText()
	anyCfg, err := parseConfig(base + "\n" +
		"prove_mode=any\nexpected_loc=de\n" +
		"preshared_key=" + testKey(3) + "\nscan=1")
	if err != nil {
		t.Fatal(err)
	}
	if anyCfg.proveMode != "any" ||
		anyCfg.expectedLoc != "DE" || !anyCfg.scan {
		t.Fatalf("unexpected any cfg: %+v", anyCfg)
	}
	uapi, err := anyCfg.uapiConfig(anyCfg.endpoints[0])
	if err != nil || !strings.Contains(uapi, "preshared_key=") {
		t.Fatalf("preshared missing from uapi: %v", err)
	}
	if _, err := parseConfig(
		base + "\nprove_mode=bogus"); err == nil {
		t.Fatal("bogus prove_mode accepted")
	}
	if _, err := parseConfig(
		base + "\nexpected_loc=DEU"); err == nil {
		t.Fatal("bad expected_loc accepted")
	}
	// Scan cap: 25 endpoints with scan=1 must refuse.
	var many strings.Builder
	many.WriteString(base + "\nscan=1")
	for i := 0; i < 23; i++ {
		many.WriteString("\nendpoint=162.159.192.1:2408")
	}
	if _, err := parseConfig(many.String()); err == nil {
		t.Fatal("scan over cap accepted")
	}
	nested, err := parseConfig(base + "\nscan=1\n" +
		"inner_private_key=" + testKey(4) + "\n" +
		"inner_peer_public_key=" + testKey(5) + "\n" +
		"inner_address_v4=172.16.0.3\n" +
		"inner_endpoint=188.114.97.1:4500\n" +
		"inner_endpoint=162.159.195.1:500")
	if err != nil {
		t.Fatal(err)
	}
	if !nested.nested() || len(nested.innerEndpoints) != 2 {
		t.Fatalf("unexpected nested cfg: %+v", nested)
	}
	innerUapi, err := nested.innerUapiConfig(
		nested.innerEndpoints[0])
	if err != nil ||
		!strings.Contains(innerUapi, "endpoint=188.114.97.1:4500") {
		t.Fatalf("inner uapi wrong: %v", err)
	}
	// Nested + prove_mode=any is a contradiction.
	if _, err := parseConfig(base + "\nprove_mode=any\n" +
		"inner_private_key=" + testKey(4) + "\n" +
		"inner_peer_public_key=" + testKey(5) + "\n" +
		"inner_address_v4=172.16.0.3\n" +
		"inner_endpoint=188.114.97.1:4500"); err == nil {
		t.Fatal("nested prove_mode=any accepted")
	}
	// Inner fields without the inner key refuse.
	if _, err := parseConfig(base +
		"\ninner_endpoint=188.114.97.1:4500"); err == nil {
		t.Fatal("orphan inner_endpoint accepted")
	}
}

// The 3.1 client-side UAPI lines must be accepted by the
// vendored amneziawg-go device itself (not just look
// right as strings) and round-trip through IpcGet.
func TestUapiAcceptedByDevice(t *testing.T) {
	cfg, err := parseConfig(validConfigText())
	if err != nil {
		t.Fatal(err)
	}
	uapi, err := cfg.uapiConfig(cfg.endpoints[0])
	if err != nil {
		t.Fatal(err)
	}
	dev, _, err := newTunnelDevice(
		cfg, cfg.addressV4, cfg.addressV6,
		&simpleBind{}, uapi)
	if err != nil {
		t.Fatalf("device rejected uapi: %v", err)
	}
	defer dev.Close()
	got, err := dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"content_padding_addition=8-32",
		"rekey_after_time=105-135",
		"keepalive_timeout=8-12",
		"persistent_keepalive_interval=22-28",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("IpcGet missing %q:\n%s", want, got)
		}
	}
	// Endpoint reset (peer remove+re-add) also accepted.
	reset, err := cfg.endpointUapi(cfg.endpoints[1])
	if err != nil {
		t.Fatal(err)
	}
	if err := dev.IpcSet(reset); err != nil {
		t.Fatalf("device rejected endpoint reset: %v", err)
	}
}
