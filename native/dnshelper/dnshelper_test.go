package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

func dnsQuery(id uint16, name string, qtype uint16) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, id)
	buf.Write([]byte{0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0})
	for _, label := range strings.Split(name, ".") {
		buf.WriteByte(byte(len(label)))
		buf.WriteString(label)
	}
	buf.WriteByte(0)
	_ = binary.Write(&buf, binary.BigEndian, qtype)
	_ = binary.Write(&buf, binary.BigEndian, uint16(1))
	return buf.Bytes()
}

// aResponse builds an A answer 93.184.216.34 echoing query.
func aResponse(query []byte) []byte {
	resp := append([]byte{}, query...)
	resp[2] = 0x81
	resp[3] = 0x80
	binary.BigEndian.PutUint16(resp[6:8], 1)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	resp = append(resp, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4,
		93, 184, 216, 34)
	return resp
}

// ---- fake DNSCrypt resolver (es1 + es2, UDP + TCP) ----

type fakeResolver struct {
	providerPub  ed25519.PublicKey
	providerPriv ed25519.PrivateKey
	resolverPriv *ecdh.PrivateKey
	magics       map[int][8]byte
	addr         string
}

func newFakeResolver(t *testing.T) *fakeResolver {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	resolverPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeResolver{
		providerPub: pub, providerPriv: priv,
		resolverPriv: resolverPriv,
		magics:       map[int][8]byte{},
	}
	pk := resolverPriv.PublicKey().Bytes()
	for _, es := range []int{1, 2} {
		var magic [8]byte
		copy(magic[:], pk[:8])
		magic[0] ^= byte(es)
		f.magics[es] = magic
	}
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.addr = udp.LocalAddr().String()
	tcp, err := net.Listen("tcp", f.addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udp.Close(); tcp.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, src, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			if resp := f.handle(buf[:n]); resp != nil {
				// UDP response must not exceed query.
				if len(resp) > n {
					resp = resp[:n]
				}
				_, _ = udp.WriteTo(resp, src)
			}
		}
	}()
	go func() {
		for {
			conn, err := tcp.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var lenBuf [2]byte
				if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
					return
				}
				packet := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
				if _, err := io.ReadFull(conn, packet); err != nil {
					return
				}
				resp := f.handle(packet)
				if resp == nil {
					return
				}
				binary.BigEndian.PutUint16(lenBuf[:], uint16(len(resp)))
				_, _ = conn.Write(append(lenBuf[:], resp...))
			}(conn)
		}
	}()
	return f
}

func (f *fakeResolver) cert(es int) []byte {
	now := time.Now().Unix()
	signed := &bytes.Buffer{}
	signed.Write(f.resolverPriv.PublicKey().Bytes())
	magic := f.magics[es]
	signed.Write(magic[:])
	_ = binary.Write(signed, binary.BigEndian, uint32(7))
	_ = binary.Write(signed, binary.BigEndian, uint32(now-3600))
	_ = binary.Write(signed, binary.BigEndian, uint32(now+86400))
	cert := &bytes.Buffer{}
	cert.WriteString("DNSC")
	_ = binary.Write(cert, binary.BigEndian, uint16(es))
	_ = binary.Write(cert, binary.BigEndian, uint16(0))
	cert.Write(ed25519.Sign(f.providerPriv, signed.Bytes()))
	cert.Write(signed.Bytes())
	return cert.Bytes()
}

func (f *fakeResolver) stamp() string {
	var buf bytes.Buffer
	buf.WriteByte(0x01)
	_ = binary.Write(&buf, binary.LittleEndian, uint64(7))
	for _, field := range [][]byte{
		[]byte(f.addr), f.providerPub,
		[]byte("2.dnscrypt-cert.fake.test"),
	} {
		buf.WriteByte(byte(len(field)))
		buf.Write(field)
	}
	return "sdns://" + base64.RawURLEncoding.EncodeToString(buf.Bytes())
}

func (f *fakeResolver) handle(packet []byte) []byte {
	// Encrypted query? client-magic prefix.
	for es, magic := range f.magics {
		if len(packet) > 52 && bytes.Equal(packet[:8], magic[:]) {
			return f.handleEncrypted(es, packet)
		}
	}
	// Plain cert TXT query.
	if len(packet) < 12 || packet[2]&0x80 != 0 {
		return nil
	}
	resp := append([]byte{}, packet[:12]...)
	resp[2], resp[3] = 0x81, 0x80
	binary.BigEndian.PutUint16(resp[6:8], 2)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	qEnd, ok := questionEnd(packet, 12)
	if !ok {
		return nil
	}
	resp = append(resp, packet[12:qEnd]...)
	for _, es := range []int{1, 2} {
		cert := f.cert(es)
		var rdata bytes.Buffer
		for len(cert) > 0 {
			n := min(len(cert), 255)
			rdata.WriteByte(byte(n))
			rdata.Write(cert[:n])
			cert = cert[n:]
		}
		resp = append(resp, 0xc0, 0x0c, 0, 16, 0, 1, 0, 0, 0, 60)
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(rdata.Len()))
		resp = append(resp, l[:]...)
		resp = append(resp, rdata.Bytes()...)
	}
	return resp
}

func (f *fakeResolver) handleEncrypted(es int, packet []byte) []byte {
	clientPK, err := ecdh.X25519().NewPublicKey(packet[8:40])
	if err != nil {
		return nil
	}
	shared, err := f.resolverPriv.ECDH(clientPK)
	if err != nil {
		return nil
	}
	key := boxSharedKey(es, shared)
	clientNonce := packet[40:52]
	nonce24 := append(append([]byte{}, clientNonce...), make([]byte, 12)...)
	plain, ok := boxOpen(es, key, nonce24, packet[52:])
	if !ok {
		return nil
	}
	i := len(plain)
	for i > 0 && plain[i-1] == 0 {
		i--
	}
	if i == 0 || plain[i-1] != 0x80 {
		return nil
	}
	query := plain[:i-1]
	resp := aResponse(query)
	// Pad to 64-byte multiple.
	padLen := 64 - (len(resp)+1)%64
	padded := append(append([]byte{}, resp...), 0x80)
	padded = append(padded, make([]byte, padLen-1)...)
	resolverNonce := make([]byte, 12)
	_, _ = rand.Read(resolverNonce)
	fullNonce := append(append([]byte{}, clientNonce...), resolverNonce...)
	sealed := boxSeal(es, key, fullNonce, padded)
	out := append([]byte("r6fnvWj8"), fullNonce...)
	return append(out, sealed...)
}

// fakeRelay forwards anonymized packets to the resolver UDP.
func fakeRelay(t *testing.T, resolverAddr string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var lenBuf [2]byte
				if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
					return
				}
				packet := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
				if _, err := io.ReadFull(conn, packet); err != nil {
					return
				}
				if len(packet) < 28 ||
					!bytes.Equal(packet[:10],
						[]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0}) {
					return
				}
				inner := packet[28:]
				// Real relays forward over UDP; the
				// build VM blocks UDP even on
				// loopback, so the fake forwards
				// over TCP (same packet bytes).
				up, err := net.Dial("tcp", resolverAddr)
				if err != nil {
					return
				}
				defer up.Close()
				_ = up.SetDeadline(time.Now().Add(5 * time.Second))
				binary.BigEndian.PutUint16(lenBuf[:], uint16(len(inner)))
				if _, err := up.Write(append(lenBuf[:], inner...)); err != nil {
					return
				}
				if _, err := io.ReadFull(up, lenBuf[:]); err != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(lenBuf[:]))
				if n > len(inner) {
					return
				}
				buf := make([]byte, n)
				if _, err := io.ReadFull(up, buf); err != nil {
					return
				}
				binary.BigEndian.PutUint16(lenBuf[:], uint16(n))
				_, _ = conn.Write(append(lenBuf[:], buf...))
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func relayStamp(addr string) string {
	raw := append([]byte{0x81, byte(len(addr))}, addr...)
	return "sdns://" + base64.RawURLEncoding.EncodeToString(raw)
}

func TestDNSCryptDirectAndAnon(t *testing.T) {
	fake := newFakeResolver(t)
	relay := fakeRelay(t, fake.addr)
	query := dnsQuery(0x1234, "example.com", 1)
	for _, spec := range []string{
		"dnscrypt:" + fake.stamp(),
		"dnscrypt:" + fake.stamp() + "+relay:" + relayStamp(relay),
	} {
		up, err := parseUpstream(spec)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(
			context.Background(), 5*time.Second)
		resp, err := up.query(ctx, query)
		cancel()
		if err != nil {
			t.Fatalf("%s: %v", spec[:20], err)
		}
		if !validResponse(query, resp) {
			t.Fatalf("invalid response %x", resp)
		}
		if !bytes.Contains(resp, []byte{93, 184, 216, 34}) {
			t.Fatalf("no A record in %x", resp)
		}
		// Second query reuses the cached certificate.
		ctx, cancel = context.WithTimeout(
			context.Background(), 5*time.Second)
		if _, err := up.query(ctx, query); err != nil {
			t.Fatalf("cached-cert query: %v", err)
		}
		cancel()
	}
}

func TestBoxRoundTripAndTamper(t *testing.T) {
	key := make([]byte, 32)
	nonce := make([]byte, 24)
	_, _ = rand.Read(key)
	_, _ = rand.Read(nonce)
	for _, es := range []int{1, 2} {
		sealed := boxSeal(es, key, nonce, []byte("hello dnscrypt"))
		plain, ok := boxOpen(es, key, nonce, sealed)
		if !ok || string(plain) != "hello dnscrypt" {
			t.Fatalf("es%d roundtrip failed", es)
		}
		sealed[len(sealed)-1] ^= 1
		if _, ok := boxOpen(es, key, nonce, sealed); ok {
			t.Fatalf("es%d accepted tampered box", es)
		}
	}
}

func TestRealStampsParse(t *testing.T) {
	quad9, err := parseDNSCryptStamp(
		"sdns://AQMAAAAAAAAADDkuOS45Ljk6ODQ0MyBnyEe4yHWM0SAkVUO-dWdG3zTfHYTAC4xHA2jfgh2GPhkyLmRuc2NyeXB0LWNlcnQucXVhZDkubmV0")
	if err != nil {
		t.Fatal(err)
	}
	if quad9.addr != "9.9.9.9:8443" ||
		quad9.provider != "2.dnscrypt-cert.quad9.net" ||
		quad9.props != 3 {
		t.Fatalf("quad9 stamp: %+v", quad9)
	}
	adguard, err := parseDNSCryptStamp(
		"sdns://AQMAAAAAAAAAETk0LjE0MC4xNC4xNDo1NDQzINErR_JS3PLCu_iZEIbq95zkSV2LFsigxDIuUso_OQhzIjIuZG5zY3J5cHQuZGVmYXVsdC5uczEuYWRndWFyZC5jb20")
	if err != nil {
		t.Fatal(err)
	}
	if adguard.addr != "94.140.14.14:5443" {
		t.Fatalf("adguard stamp: %+v", adguard)
	}
	relay, err := parseRelayStamp("sdns://gREzNy4xMjAuMjE3Ljc1OjQ0Mw")
	if err != nil || relay != "37.120.217.75:443" {
		t.Fatalf("relay stamp: %s %v", relay, err)
	}
	prefix, err := anonPrefix("192.0.2.1:443")
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00,
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1,
		0x01, 0xbb,
	}
	if !bytes.Equal(prefix, want) {
		t.Fatalf("anon prefix %x want %x", prefix, want)
	}
}

func TestValidResponseSinkAndEcho(t *testing.T) {
	query := dnsQuery(0x1234, "example.com", 1)
	good := aResponse(query)
	if !validResponse(query, good) {
		t.Fatal("good response rejected")
	}
	sink := aResponse(query)
	copy(sink[len(sink)-4:], []byte{10, 10, 34, 35})
	if validResponse(query, sink) {
		t.Fatal("sinkhole response accepted")
	}
	other := aResponse(dnsQuery(0x1234, "other.example", 1))
	if validResponse(query, other) {
		t.Fatal("question-mismatch response accepted")
	}
	// PART B parity with Kotlin DnsResponseCheck:
	// private/CGNAT A answers must not win the race
	// here only to fail app-side validation.
	for _, ip := range [][4]byte{
		{192, 168, 1, 1}, {100, 64, 1, 1},
		{127, 0, 0, 1}, {169, 254, 1, 1},
	} {
		priv := aResponse(query)
		copy(priv[len(priv)-4:], ip[:])
		if validResponse(query, priv) {
			t.Fatalf("private A %v accepted", ip)
		}
	}
	block := aResponse(query)
	copy(block[len(block)-4:], []byte{0, 0, 0, 0})
	if !validResponse(query, block) {
		t.Fatal("0.0.0.0 block answer rejected")
	}
	// AAAA: link-local and v4-mapped private rejected,
	// public accepted.
	aaaa := func(addr []byte) []byte {
		q := dnsQuery(0x1234, "example.com", 28)
		resp := append([]byte{}, q...)
		resp[2] = 0x81
		resp[3] = 0x80
		binary.BigEndian.PutUint16(resp[6:8], 1)
		resp = append(resp, 0xc0, 0x0c, 0, 28, 0, 1,
			0, 0, 0, 60, 0, 16)
		return append(resp, addr...)
	}
	q28 := dnsQuery(0x1234, "example.com", 28)
	linkLocal := make([]byte, 16)
	linkLocal[0], linkLocal[1], linkLocal[15] = 0xfe, 0x80, 1
	if validResponse(q28, aaaa(linkLocal)) {
		t.Fatal("link-local AAAA accepted")
	}
	mapped := make([]byte, 16)
	mapped[10], mapped[11] = 0xff, 0xff
	copy(mapped[12:], []byte{10, 0, 0, 5})
	if validResponse(q28, aaaa(mapped)) {
		t.Fatal("v4-mapped private AAAA accepted")
	}
	public := make([]byte, 16)
	copy(public, []byte{0x26, 0x06, 0x47, 0x00})
	public[15] = 0x11
	if !validResponse(q28, aaaa(public)) {
		t.Fatal("public AAAA rejected")
	}
}

// ---- local DoQ server ----

func TestDoQLocal(t *testing.T) {
	// The build VM blocks UDP even on loopback; DoQ then
	// cannot run here and must be verified on the phone.
	probe, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("UDP unavailable: %v", err)
	}
	if _, err := probe.WriteTo([]byte{0}, probe.LocalAddr()); err != nil {
		probe.Close()
		t.Skipf("UDP send blocked: %v", err)
	}
	probe.Close()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature |
			x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(
		rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(
		&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	})
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	old := doqTLSConfig
	doqTLSConfig = func(name string) *tls.Config {
		return &tls.Config{
			ServerName: name, NextProtos: []string{"doq"},
			MinVersion: tls.VersionTLS13, RootCAs: pool,
		}
	}
	defer func() { doqTLSConfig = old }()

	ln, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		NextProtos:   []string{"doq"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func(conn *quic.Conn) {
				for {
					stream, err := conn.AcceptStream(
						context.Background())
					if err != nil {
						return
					}
					go func(stream *quic.Stream) {
						var lenBuf [2]byte
						if _, err := io.ReadFull(
							stream, lenBuf[:]); err != nil {
							return
						}
						q := make([]byte,
							binary.BigEndian.Uint16(lenBuf[:]))
						if _, err := io.ReadFull(stream, q); err != nil {
							return
						}
						if q[0] != 0 || q[1] != 0 {
							t.Errorf("DoQ query ID not zero")
						}
						resp := aResponse(q)
						binary.BigEndian.PutUint16(
							lenBuf[:], uint16(len(resp)))
						_, _ = stream.Write(
							append(lenBuf[:], resp...))
						_ = stream.Close()
					}(stream)
				}
			}(conn)
		}
	}()

	up := &doqUpstream{
		addr: ln.Addr().String(), serverName: "localhost",
	}
	query := dnsQuery(0x4321, "example.com", 1)
	for i := 0; i < 2; i++ { // second reuses the connection
		ctx, cancel := context.WithTimeout(
			context.Background(), 5*time.Second)
		resp, err := up.query(ctx, query)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		if !validResponse(query, resp) ||
			!bytes.Contains(resp, []byte{93, 184, 216, 34}) {
			t.Fatalf("bad DoQ response %x", resp)
		}
	}
}

// ---- live test (env-gated) ----
//
// The build VM has no direct egress (TCP is intercepted, UDP
// blocked), so live DNSCrypt checks tunnel TCP through the
// VM's HTTP proxy CONNECT. DoQ cannot be live-tested here
// (UDP); it needs the phone. Run with:
//
//	DNSHELPER_LIVE=1 go test -run TestLive -v
func TestLiveDNSCrypt(t *testing.T) {
	if os.Getenv("DNSHELPER_LIVE") == "" {
		t.Skip("set DNSHELPER_LIVE=1")
	}
	proxy := os.Getenv("https_proxy")
	if proxy == "" {
		t.Skip("no https_proxy for CONNECT tunnel")
	}
	proxyURL, err := url.Parse(proxy)
	if err != nil {
		t.Fatal(err)
	}
	old := tcpDialContext
	tcpDialContext = func(
		ctx context.Context, addr string,
	) (net.Conn, error) {
		dialer := net.Dialer{}
		conn, err := dialer.DialContext(ctx, "tcp", proxyURL.Host)
		if err != nil {
			return nil, err
		}
		auth := ""
		if proxyURL.User != nil {
			cred := proxyURL.User.String()
			auth = "Proxy-Authorization: Basic " +
				base64.StdEncoding.EncodeToString([]byte(cred)) +
				"\r\n"
		}
		fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s\r\n",
			addr, addr, auth)
		br := bufio.NewReader(conn)
		status, err := br.ReadString('\n')
		if err != nil || !strings.Contains(status, " 200") {
			conn.Close()
			return nil, fmt.Errorf("CONNECT %s: %s %v", addr, status, err)
		}
		for {
			line, err := br.ReadString('\n')
			if err != nil || line == "\r\n" {
				break
			}
		}
		if br.Buffered() > 0 {
			return nil, fmt.Errorf("unexpected buffered proxy bytes")
		}
		return conn, nil
	}
	defer func() { tcpDialContext = old }()

	query := dnsQuery(0x1234, "example.com", 1)
	// Verified live 2026-12-12. Excluded after live
	// failure: Quad9 direct (cert-over-TCP returns an
	// empty packet; UDP cert path needs the phone) and
	// AdGuard via relays (cert fetch never answers,
	// likely relay port allowlists exclude 5443).
	specs := map[string]string{
		"adguard direct":                 "dnscrypt:sdns://AQMAAAAAAAAAETk0LjE0MC4xNC4xNDo1NDQzINErR_JS3PLCu_iZEIbq95zkSV2LFsigxDIuUso_OQhzIjIuZG5zY3J5cHQuZGVmYXVsdC5uczEuYWRndWFyZC5jb20",
		"dnscrypt.ca direct":             "dnscrypt:sdns://AQcAAAAAAAAAEzE4NS4xMTEuMTg4LjQ2Ojg0NDMgC-tbTwd-08e_JtBJmgsvjAG9i10itE-LBNCwjTflezQiMi5kbnNjcnlwdC1jZXJ0LmRuc2NyeXB0LmNhLTEtaXB2NA",
		"quad9 via cs-berlin relay":      "dnscrypt:sdns://AQMAAAAAAAAADDkuOS45Ljk6ODQ0MyBnyEe4yHWM0SAkVUO-dWdG3zTfHYTAC4xHA2jfgh2GPhkyLmRuc2NyeXB0LWNlcnQucXVhZDkubmV0+relay:sdns://gREzNy4xMjAuMjE3Ljc1OjQ0Mw",
		"dnscrypt.ca via cryptids relay": "dnscrypt:sdns://AQcAAAAAAAAAEzE4NS4xMTEuMTg4LjQ2Ojg0NDMgC-tbTwd-08e_JtBJmgsvjAG9i10itE-LBNCwjTflezQiMi5kbnNjcnlwdC1jZXJ0LmRuc2NyeXB0LmNhLTEtaXB2NA+relay:sdns://gRE3NS4xMTkuMTQ0LjA6ODQ0Mw",
		"quad9 via cs-nl relay":          "dnscrypt:sdns://AQMAAAAAAAAADDkuOS45Ljk6ODQ0MyBnyEe4yHWM0SAkVUO-dWdG3zTfHYTAC4xHA2jfgh2GPhkyLmRuc2NyeXB0LWNlcnQucXVhZDkubmV0+relay:sdns://gRExODUuMTA3LjgwLjg0OjQ0Mw",
	}
	if only := os.Getenv("DNSHELPER_LIVE_ONLY"); only != "" {
		for name := range specs {
			if !strings.Contains(name, only) {
				delete(specs, name)
			}
		}
	}
	for name, spec := range specs {
		up, err := parseUpstream(spec)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		ctx, cancel := context.WithTimeout(
			context.Background(), 20*time.Second)
		resp, err := up.query(ctx, query)
		cancel()
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		ok := validResponse(query, resp)
		t.Logf("%s: ok=%v %dms resp=%x", name, ok,
			time.Since(start).Milliseconds(), resp)
		if !ok {
			t.Errorf("%s: invalid response", name)
		}
	}
}

// A padding-only authenticated plaintext unpads to an
// empty response; decryptResponse must reject it instead
// of letting callers index resp[2] and panic the helper.
func TestDecryptResponsePaddingOnly(t *testing.T) {
	key := make([]byte, 32)
	clientNonce := make([]byte, 12)
	nonce24 := append(append([]byte{}, clientNonce...),
		make([]byte, 12)...)
	sealed := boxSeal(2, key, nonce24, []byte{0x80, 0, 0, 0})
	raw := append([]byte("r6fnvWj8"), nonce24...)
	raw = append(raw, sealed...)
	cert := &dnscryptCert{esVersion: 2}
	if _, err := decryptResponse(
		cert, key, clientNonce, raw,
	); err == nil {
		t.Fatal("padding-only response accepted")
	}
}
