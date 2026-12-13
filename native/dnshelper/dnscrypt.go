package main

// DNSCrypt v2 client (draft-denis-dprive-dnscrypt) with
// optional Anonymized DNSCrypt relaying
// (ANONYMIZED-DNSCRYPT.txt). Supports both deployed
// encryption systems: es-version 1 (X25519-XSalsa20Poly1305)
// and 2 (X25519-XChaCha20Poly1305, preferred). Certificates
// are fetched as plain TXT queries for the provider name and
// verified against the provider key from the sdns:// stamp
// (taken from the official minisign-signed resolver list);
// application queries are never sent unencrypted, and a
// certificate failure is a hard failure, not a fallback.

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/nacl/secretbox"
	"golang.org/x/crypto/poly1305"
	"golang.org/x/crypto/salsa20/salsa"
)

// tcpDialContext is a test hook (live tests tunnel through
// the build VM's HTTP proxy; production always dials direct).
var tcpDialContext = func(
	ctx context.Context, addr string,
) (net.Conn, error) {
	deadline, _ := ctx.Deadline()
	dialer := net.Dialer{Deadline: deadline}
	return dialer.DialContext(ctx, "tcp", addr)
}

type dnscryptResolver struct {
	addr     string // ip:port
	provider string
	provKey  ed25519.PublicKey
	props    uint64
}

type dnscryptUpstream struct {
	resolver  *dnscryptResolver
	relayAddr string // empty = direct

	mu      sync.Mutex
	fetchMu sync.Mutex
	cert    *dnscryptCert
}

type dnscryptCert struct {
	esVersion   int
	resolverPK  []byte
	clientMagic [8]byte
	serial      uint32
	tsEnd       int64
}

func (u *dnscryptUpstream) transport() byte {
	if u.relayAddr != "" {
		return transportAnon
	}
	return transportDNSCrypt
}

func (u *dnscryptUpstream) describe() string {
	if u.relayAddr != "" {
		return "anon:" + u.resolver.addr + " via " + u.relayAddr
	}
	return "dnscrypt:" + u.resolver.addr
}

// ---- sdns:// stamps ----

func decodeStamp(s string) ([]byte, error) {
	s = strings.TrimPrefix(s, "sdns://")
	return base64.RawURLEncoding.DecodeString(s)
}

// length-prefixed field reader for stamps
type stampReader struct {
	b   []byte
	pos int
}

func (r *stampReader) lp() ([]byte, error) {
	if r.pos >= len(r.b) {
		return nil, fmt.Errorf("stamp truncated")
	}
	n := int(r.b[r.pos])
	r.pos++
	if r.pos+n > len(r.b) {
		return nil, fmt.Errorf("stamp truncated")
	}
	out := r.b[r.pos : r.pos+n]
	r.pos += n
	return out, nil
}

func parseDNSCryptStamp(s string) (*dnscryptResolver, error) {
	raw, err := decodeStamp(s)
	if err != nil {
		return nil, err
	}
	if len(raw) < 10 || raw[0] != 0x01 {
		return nil, fmt.Errorf("not a DNSCrypt stamp")
	}
	r := &stampReader{b: raw, pos: 9}
	props := binary.LittleEndian.Uint64(raw[1:9])
	addr, err := r.lp()
	if err != nil {
		return nil, err
	}
	pk, err := r.lp()
	if err != nil {
		return nil, err
	}
	if len(pk) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("bad provider key length %d", len(pk))
	}
	provider, err := r.lp()
	if err != nil {
		return nil, err
	}
	addrStr := string(addr)
	if _, _, err := net.SplitHostPort(addrStr); err != nil {
		// Stamp without a port means the default 443.
		addrStr = net.JoinHostPort(addrStr, "443")
	}
	return &dnscryptResolver{
		addr:     addrStr,
		provider: string(provider),
		provKey:  ed25519.PublicKey(pk),
		props:    props,
	}, nil
}

func parseRelayStamp(s string) (string, error) {
	raw, err := decodeStamp(s)
	if err != nil {
		return "", err
	}
	if len(raw) < 3 || raw[0] != 0x81 {
		return "", fmt.Errorf("not a relay stamp")
	}
	r := &stampReader{b: raw, pos: 1}
	addr, err := r.lp()
	if err != nil {
		return "", err
	}
	addrStr := string(addr)
	if _, _, err := net.SplitHostPort(addrStr); err != nil {
		addrStr = net.JoinHostPort(addrStr, "443")
	}
	return addrStr, nil
}

// ---- certificates ----

func (u *dnscryptUpstream) getCert(
	ctx context.Context, forceRefresh bool,
) (*dnscryptCert, error) {
	u.mu.Lock()
	cached := u.cert
	u.mu.Unlock()
	now := time.Now().Unix()
	if cached != nil && !forceRefresh && now < cached.tsEnd-300 {
		return cached, nil
	}
	// Singleflight (PART B): cert expiry under DNS-only
	// load made every concurrent query fetch its own
	// certificate (plain TXT burst + radio). Serialize
	// fetches and re-check the cache after acquiring.
	u.fetchMu.Lock()
	defer u.fetchMu.Unlock()
	u.mu.Lock()
	cached = u.cert
	u.mu.Unlock()
	now = time.Now().Unix()
	if cached != nil && !forceRefresh && now < cached.tsEnd-300 {
		return cached, nil
	}
	cert, err := u.fetchCert(ctx)
	if err != nil {
		// A still-valid cached certificate survives a
		// failed refresh (never extend its validity).
		if cached != nil && now < cached.tsEnd {
			return cached, nil
		}
		return nil, err
	}
	u.mu.Lock()
	u.cert = cert
	u.mu.Unlock()
	return cert, nil
}

func (u *dnscryptUpstream) fetchCert(
	ctx context.Context,
) (*dnscryptCert, error) {
	query := buildCertQuery(u.resolver.provider, u.relayAddr != "")
	resp, err := u.exchangePlain(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("cert fetch %s: %w", u.describe(), err)
	}
	certs := parseCertResponse(query, resp)
	var best *dnscryptCert
	for _, raw := range certs {
		cert, err := parseCert(raw, u.resolver.provKey)
		if err != nil {
			continue
		}
		if best == nil ||
			cert.esVersion > best.esVersion ||
			(cert.esVersion == best.esVersion &&
				cert.serial > best.serial) {
			best = cert
		}
	}
	if best == nil {
		return nil, fmt.Errorf(
			"no valid certificate from %s", u.describe(),
		)
	}
	return best, nil
}

// buildCertQuery: TXT query for the provider name with an
// EDNS(0) OPT (1232). Through a relay the query is padded
// with the EDNS Padding option to 1024 bytes: relays drop
// responses larger than the query that triggered them.
func buildCertQuery(provider string, pad bool) []byte {
	var buf bytes.Buffer
	var id [2]byte
	_, _ = rand.Read(id[:])
	buf.Write(id[:])
	buf.Write([]byte{0x01, 0x00})             // RD
	buf.Write([]byte{0, 1, 0, 0, 0, 0, 0, 1}) // QD=1 AR=1 (OPT)
	for _, label := range strings.Split(
		strings.TrimSuffix(provider, "."), ".",
	) {
		buf.WriteByte(byte(len(label)))
		buf.WriteString(label)
	}
	buf.WriteByte(0)
	buf.Write([]byte{0, 16, 0, 1}) // TXT IN
	// OPT: root, type 41, class 1232, ttl 0, rdata below.
	buf.WriteByte(0)
	buf.Write([]byte{0, 41, 0x04, 0xd0, 0, 0, 0, 0})
	if pad {
		// Padding option (code 12) sized so the whole
		// query is 1024 bytes.
		padLen := 1024 - (buf.Len() + 2 + 4)
		if padLen < 0 {
			padLen = 0
		}
		rdLen := 4 + padLen
		buf.Write([]byte{byte(rdLen >> 8), byte(rdLen)})
		buf.Write([]byte{0, 12, byte(padLen >> 8), byte(padLen)})
		buf.Write(make([]byte, padLen))
	} else {
		buf.Write([]byte{0, 0})
	}
	return buf.Bytes()
}

// parseCertResponse extracts concatenated TXT rdata strings.
func parseCertResponse(query, resp []byte) [][]byte {
	if len(resp) < 12 || resp[0] != query[0] || resp[1] != query[1] {
		return nil
	}
	if resp[2]&0x80 == 0 || resp[3]&0x0F != 0 {
		return nil
	}
	qd := int(binary.BigEndian.Uint16(resp[4:6]))
	an := int(binary.BigEndian.Uint16(resp[6:8]))
	pos := 12
	for i := 0; i < qd; i++ {
		var ok bool
		pos, ok = questionEnd(resp, pos)
		if !ok {
			return nil
		}
	}
	var out [][]byte
	for i := 0; i < an; i++ {
		var ok bool
		pos, ok = skipName(resp, pos)
		if !ok || pos+10 > len(resp) {
			return out
		}
		rrType := binary.BigEndian.Uint16(resp[pos : pos+2])
		rdLen := int(binary.BigEndian.Uint16(resp[pos+8 : pos+10]))
		rdata := pos + 10
		if rdata+rdLen > len(resp) {
			return out
		}
		if rrType == 16 {
			var cert []byte
			p := rdata
			for p < rdata+rdLen {
				n := int(resp[p])
				p++
				if p+n > rdata+rdLen {
					cert = nil
					break
				}
				cert = append(cert, resp[p:p+n]...)
				p += n
			}
			if cert != nil {
				out = append(out, cert)
			}
		}
		pos = rdata + rdLen
	}
	return out
}

func parseCert(
	raw []byte, provKey ed25519.PublicKey,
) (*dnscryptCert, error) {
	// magic(4) es(2) minor(2) sig(64) resolver-pk(32)
	// client-magic(8) serial(4) ts-start(4) ts-end(4) ext...
	if len(raw) < 124 {
		return nil, fmt.Errorf("cert too short")
	}
	if string(raw[:4]) != "DNSC" {
		return nil, fmt.Errorf("bad cert magic")
	}
	es := int(binary.BigEndian.Uint16(raw[4:6]))
	if es != 1 && es != 2 {
		return nil, fmt.Errorf("unsupported es-version %d", es)
	}
	sig := raw[8:72]
	signed := raw[72:]
	if !ed25519.Verify(provKey, signed, sig) {
		return nil, fmt.Errorf("cert signature invalid")
	}
	cert := &dnscryptCert{esVersion: es}
	cert.resolverPK = append([]byte{}, raw[72:104]...)
	copy(cert.clientMagic[:], raw[104:112])
	cert.serial = binary.BigEndian.Uint32(raw[112:116])
	tsStart := int64(binary.BigEndian.Uint32(raw[116:120]))
	cert.tsEnd = int64(binary.BigEndian.Uint32(raw[120:124]))
	now := time.Now().Unix()
	if tsStart >= cert.tsEnd || now < tsStart || now > cert.tsEnd {
		return nil, fmt.Errorf("cert outside validity window")
	}
	return cert, nil
}

// ---- encrypted exchange ----

func (u *dnscryptUpstream) query(
	ctx context.Context, msg []byte,
) ([]byte, error) {
	cert, err := u.getCert(ctx, false)
	if err != nil {
		return nil, err
	}
	resp, err := u.exchangeEncrypted(ctx, cert, msg)
	if err != nil && ctx.Err() == nil {
		// One retry with a fresh certificate: a rotated
		// resolver key silently drops queries encrypted
		// to the old one.
		if fresh, ferr := u.getCert(ctx, true); ferr == nil &&
			fresh != cert {
			return u.exchangeEncrypted(ctx, fresh, msg)
		}
	}
	return resp, err
}

// exchangeEncrypted tries UDP first (short slice of the
// budget), then TCP — UDP/53-style filtering is common, and
// a TC answer must be retried over TCP anyway. Through a
// relay, TCP is tried first: relays forward over UDP
// upstream and cap the response at the query size, so the
// padded-to-4096 TCP form is the reliable anonymized path.
func (u *dnscryptUpstream) exchangeEncrypted(
	ctx context.Context, cert *dnscryptCert, msg []byte,
) ([]byte, error) {
	if u.relayAddr != "" {
		resp, err := u.exchangeOnce(ctx, cert, msg, true)
		if err == nil {
			return resp, nil
		}
		if ctx.Err() != nil {
			return nil, err
		}
		return u.exchangeOnce(ctx, cert, msg, false)
	}
	udpCtx, cancel := udpSlice(ctx)
	resp, err := u.exchangeOnce(udpCtx, cert, msg, false)
	cancel()
	if err == nil && len(resp) >= 12 && resp[2]&0x02 == 0 {
		return resp, nil
	}
	if ctx.Err() != nil {
		if err == nil {
			return resp, nil // TC but no budget to retry
		}
		return nil, err
	}
	return u.exchangeOnce(ctx, cert, msg, true)
}

// exchangePlain sends the certificate TXT query (the only
// unencrypted message this client ever sends; it carries the
// provider name, never a user query). Same transport order
// as encrypted exchange.
func (u *dnscryptUpstream) exchangePlain(
	ctx context.Context, msg []byte,
) ([]byte, error) {
	if u.relayAddr != "" {
		resp, err := u.sendPacket(ctx, msg, true, true)
		if err == nil {
			return resp, nil
		}
		if ctx.Err() != nil {
			return nil, err
		}
		return u.sendPacket(ctx, msg, false, true)
	}
	udpCtx, cancel := udpSlice(ctx)
	resp, err := u.sendPacket(udpCtx, msg, false, true)
	cancel()
	if err == nil && len(resp) >= 12 && resp[2]&0x02 == 0 {
		return resp, nil
	}
	if ctx.Err() != nil {
		if err != nil {
			return nil, err
		}
		return resp, nil
	}
	return u.sendPacket(ctx, msg, true, true)
}

// udpSlice caps the UDP attempt so a filtered UDP path
// still leaves budget for TCP.
func udpSlice(
	ctx context.Context,
) (context.Context, context.CancelFunc) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return context.WithTimeout(ctx, 1500*time.Millisecond)
	}
	remaining := time.Until(deadline)
	slice := remaining / 2
	if slice > 1500*time.Millisecond {
		slice = 1500 * time.Millisecond
	}
	if slice < 200*time.Millisecond {
		slice = remaining
	}
	return context.WithTimeout(ctx, slice)
}

func (u *dnscryptUpstream) exchangeOnce(
	ctx context.Context, cert *dnscryptCert, msg []byte, tcp bool,
) ([]byte, error) {
	packet, sharedKey, clientNonce, err := encryptQuery(
		cert, msg, tcp, u.relayAddr != "",
	)
	if err != nil {
		return nil, err
	}
	raw, err := u.sendPacket(ctx, packet, tcp, false)
	if err != nil {
		return nil, err
	}
	return decryptResponse(cert, sharedKey, clientNonce, raw)
}

// sendPacket delivers one packet (encrypted query or plain
// cert query) to the resolver, or to the relay with the
// anonymized prefix. TCP uses 2-byte length framing.
func (u *dnscryptUpstream) sendPacket(
	ctx context.Context, packet []byte, tcp, plain bool,
) ([]byte, error) {
	target := u.resolver.addr
	payload := packet
	if u.relayAddr != "" {
		target = u.relayAddr
		prefix, err := anonPrefix(u.resolver.addr)
		if err != nil {
			return nil, err
		}
		payload = append(prefix, packet...)
	}
	deadline, _ := ctx.Deadline()
	dialer := net.Dialer{Deadline: deadline}
	if tcp {
		conn, err := tcpDialContext(ctx, target)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		_ = conn.SetDeadline(deadline)
		var frame [2]byte
		binary.BigEndian.PutUint16(frame[:], uint16(len(payload)))
		if _, err := conn.Write(append(frame[:], payload...)); err != nil {
			return nil, err
		}
		if _, err := io.ReadFull(conn, frame[:]); err != nil {
			return nil, err
		}
		respLen := int(binary.BigEndian.Uint16(frame[:]))
		if respLen < 12 || respLen > 65535 {
			return nil, fmt.Errorf("bad TCP response length %d", respLen)
		}
		resp := make([]byte, respLen)
		if _, err := io.ReadFull(conn, resp); err != nil {
			return nil, err
		}
		return resp, nil
	}
	conn, err := dialer.DialContext(ctx, "udp", target)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(deadline)
	if _, err := conn.Write(payload); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// anonPrefix: 0xff*8 0x00 0x00 | server IP (16B, v4-mapped)
// | server port (2B BE).
func anonPrefix(resolverAddr string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(resolverAddr)
	if err != nil {
		return nil, err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return nil, fmt.Errorf("relay target not an IP: %s", host)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, err
	}
	prefix := make([]byte, 0, 28)
	prefix = append(prefix,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00)
	prefix = append(prefix, ip.To16()...)
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], uint16(port))
	prefix = append(prefix, p[:]...)
	return prefix, nil
}

// ---- box crypto ----

func encryptQuery(
	cert *dnscryptCert, msg []byte, tcp, viaRelay bool,
) (packet, sharedKey, clientNonce []byte, err error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	resolverPK, err := ecdh.X25519().NewPublicKey(cert.resolverPK)
	if err != nil {
		return nil, nil, nil, err
	}
	shared, err := priv.ECDH(resolverPK)
	if err != nil {
		return nil, nil, nil, err
	}
	sharedKey = boxSharedKey(cert.esVersion, shared)
	clientNonce = make([]byte, 12)
	if _, err := rand.Read(clientNonce); err != nil {
		return nil, nil, nil, err
	}
	// Padding (ISO 7816-4): 0x80 then NULs. UDP packets
	// target 512 bytes total (the response may not exceed
	// the query); relay TCP pads to exactly 4096 so large
	// answers survive the relay's size cap; direct TCP
	// pads the plaintext to a 64-byte multiple with at
	// most 256 padding bytes (deployed resolvers drop
	// longer TCP padding).
	headerLen := 8 + 32 + 12 + 16 // magic+pk+nonce+tag
	padLen := 1
	switch {
	case viaRelay && tcp:
		padLen = 4096 - headerLen - len(msg)
	case !tcp:
		padLen = 512 - headerLen - len(msg)
		// Round plaintext up to a 64-byte multiple.
		if rem := (len(msg) + padLen) % 64; rem != 0 {
			padLen += 64 - rem
		}
	default:
		if rem := (len(msg) + 1) % 64; rem != 0 {
			padLen = 1 + 64 - rem
		}
	}
	if padLen < 1 {
		padLen = 1
	}
	if headerLen+len(msg)+padLen > 4096 {
		padLen = 4096 - headerLen - len(msg)
		if padLen < 1 {
			return nil, nil, nil, fmt.Errorf("query too large")
		}
	}
	plain := make([]byte, 0, len(msg)+padLen)
	plain = append(plain, msg...)
	plain = append(plain, 0x80)
	plain = append(plain, make([]byte, padLen-1)...)
	nonce24 := append(append([]byte{}, clientNonce...),
		make([]byte, 12)...)
	sealed := boxSeal(cert.esVersion, sharedKey, nonce24, plain)
	packet = make([]byte, 0, headerLen+len(msg)+padLen)
	packet = append(packet, cert.clientMagic[:]...)
	packet = append(packet, priv.PublicKey().Bytes()...)
	packet = append(packet, clientNonce...)
	packet = append(packet, sealed...)
	return packet, sharedKey, clientNonce, nil
}

func decryptResponse(
	cert *dnscryptCert, sharedKey, clientNonce, raw []byte,
) ([]byte, error) {
	// resolver-magic(8) nonce(24) tag(16) ciphertext
	if len(raw) < 32+16 {
		return nil, fmt.Errorf("response too short")
	}
	if string(raw[:8]) != "r6fnvWj8" {
		return nil, fmt.Errorf("bad resolver magic")
	}
	nonce24 := raw[8:32]
	if !bytes.Equal(nonce24[:12], clientNonce) {
		return nil, fmt.Errorf("client nonce mismatch")
	}
	plain, ok := boxOpen(cert.esVersion, sharedKey, nonce24, raw[32:])
	if !ok {
		return nil, fmt.Errorf("response authentication failed")
	}
	// Strip ISO 7816-4 padding.
	i := len(plain)
	for i > 0 && plain[i-1] == 0 {
		i--
	}
	if i == 0 || plain[i-1] != 0x80 {
		return nil, fmt.Errorf("bad response padding")
	}
	// A padding-only plaintext unpads to <12 bytes;
	// callers index the DNS header (TC bit) and a
	// panic in a query goroutine kills the helper.
	if i-1 < 12 {
		return nil, fmt.Errorf("response too short")
	}
	return plain[:i-1], nil
}

var salsaConstants = [16]byte{
	'e', 'x', 'p', 'a', 'n', 'd', ' ', '3',
	'2', '-', 'b', 'y', 't', 'e', ' ', 'k',
}

func boxSharedKey(esVersion int, shared []byte) []byte {
	var zeroNonce [16]byte
	if esVersion == 1 {
		var key, in [32]byte
		copy(in[:], shared)
		salsa.HSalsa20(&key, &zeroNonce, &in, &salsaConstants)
		return key[:]
	}
	key, err := chacha20.HChaCha20(shared, zeroNonce[:])
	if err != nil {
		return nil
	}
	return key
}

// boxSeal/boxOpen are the NaCl secretbox constructions
// (tag prepended), NOT the RFC 8439 AEAD layout.
func boxSeal(
	esVersion int, key, nonce24, plain []byte,
) []byte {
	if esVersion == 1 {
		var k [32]byte
		var n [24]byte
		copy(k[:], key)
		copy(n[:], nonce24)
		return secretbox.Seal(nil, plain, &n, &k)
	}
	return xchachaSecretboxSeal(key, nonce24, plain)
}

func boxOpen(
	esVersion int, key, nonce24, sealed []byte,
) ([]byte, bool) {
	if esVersion == 1 {
		var k [32]byte
		var n [24]byte
		copy(k[:], key)
		copy(n[:], nonce24)
		return secretbox.Open(nil, sealed, &n, &k)
	}
	return xchachaSecretboxOpen(key, nonce24, sealed)
}

// XChaCha20-Poly1305 DJB secretbox variant (libsodium
// crypto_secretbox_xchacha20poly1305): Poly1305 key is the
// first 32 keystream bytes, plaintext is XORed with the
// keystream from offset 32, tag is prepended.
func xchachaStream(key, nonce24 []byte) (*chacha20.Cipher, error) {
	subKey, err := chacha20.HChaCha20(key, nonce24[:16])
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, 12)
	copy(nonce[4:], nonce24[16:24])
	return chacha20.NewUnauthenticatedCipher(subKey, nonce)
}

func xchachaSecretboxSeal(key, nonce24, plain []byte) []byte {
	stream, err := xchachaStream(key, nonce24)
	if err != nil {
		return nil
	}
	var polyKey [32]byte
	stream.XORKeyStream(polyKey[:], make([]byte, 32))
	ciphertext := make([]byte, len(plain))
	stream.XORKeyStream(ciphertext, plain)
	var tag [16]byte
	poly1305.Sum(&tag, ciphertext, &polyKey)
	return append(tag[:], ciphertext...)
}

func xchachaSecretboxOpen(
	key, nonce24, sealed []byte,
) ([]byte, bool) {
	if len(sealed) < poly1305.TagSize {
		return nil, false
	}
	stream, err := xchachaStream(key, nonce24)
	if err != nil {
		return nil, false
	}
	var polyKey [32]byte
	stream.XORKeyStream(polyKey[:], make([]byte, 32))
	tag, ciphertext := sealed[:16], sealed[16:]
	var tagArr [16]byte
	copy(tagArr[:], tag)
	if !poly1305.Verify(&tagArr, ciphertext, &polyKey) {
		return nil, false
	}
	plain := make([]byte, len(ciphertext))
	stream.XORKeyStream(plain, ciphertext)
	return plain, true
}
