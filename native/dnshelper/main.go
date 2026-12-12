// Command dnshelper is WallWeb's encrypted-DNS helper process.
//
// It exists because DNS-over-QUIC needs a real QUIC stack, which
// neither Android's public API nor a responsible pure-Kotlin
// implementation provides. DNSCrypt v2 (incl. Anonymized
// DNSCrypt relays) is implemented here too so both encrypted
// transports share one small, auditable child process instead
// of the much larger dnscrypt-proxy binary.
//
// The app talks to it over loopback TCP, one query per
// connection:
//
//	request:  u16 len | token[16] | group u8 | timeoutMs u16 | DNS query
//	response: u16 len | status u8 | transport u8 | DNS response
//
// Groups (upstream sets) are fixed at startup via -group flags;
// the token is random per launch so other apps cannot use the
// helper as a DNS oracle. Upstreams inside a group race; the
// first response passing validation (QR, txid, question echo,
// no 10.10.34.0/24 filter-sink answer) wins. The Kotlin side
// re-validates every answer before caching or returning it.
//
// There is deliberately NO plain-DNS upstream type: a group
// either answers over an encrypted transport or fails, so the
// app can fail closed (SERVFAIL) instead of leaking queries.
package main

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	transportDoQ      = 1
	transportDNSCrypt = 2
	transportAnon     = 3
)

type upstream interface {
	// query resolves one DNS wire message. Blocking; ctx
	// carries the whole remaining budget for this upstream.
	query(ctx context.Context, msg []byte) ([]byte, error)
	transport() byte
	describe() string
}

type group struct {
	upstreams []upstream
}

var groups = map[byte]*group{}
var authToken []byte
var lastActivity atomic.Int64

func main() {
	log.SetOutput(os.Stderr)
	log.SetPrefix("dnshelper: ")
	tokenHex := flag.String("token", "", "hex auth token (32 hex chars); empty = read from stdin")
	var groupFlags multiFlag
	flag.Var(&groupFlags, "group", "id=spec;spec;... (repeatable)")
	flag.Parse()

	// Token via stdin (PART B): argv is world-readable in
	// /proc/<pid>/cmdline to same-UID processes and was
	// the one secret in every core's command line. The
	// app writes the hex token as the first stdin line
	// and keeps the pipe open; EOF then means the app
	// process died, so the helper exits instead of
	// lingering as an orphan DNS oracle. -token remains
	// for manual/test launches.
	if *tokenHex == "" {
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && line == "" {
			log.Fatal("no token on stdin")
		}
		*tokenHex = strings.TrimSpace(line)
		go func() {
			_, _ = io.Copy(io.Discard, os.Stdin)
			log.Print("stdin closed (parent gone), exiting")
			os.Exit(0)
		}()
	}
	token, err := parseHex(*tokenHex)
	if err != nil || len(token) != 16 {
		log.Fatal("bad -token")
	}
	authToken = token
	for _, gf := range groupFlags {
		idStr, specs, ok := strings.Cut(gf, "=")
		if !ok {
			log.Fatalf("bad -group %q", gf)
		}
		id, err := strconv.Atoi(idStr)
		if err != nil || id < 0 || id > 255 {
			log.Fatalf("bad group id %q", idStr)
		}
		g := &group{}
		for _, spec := range strings.Split(specs, ";") {
			up, err := parseUpstream(spec)
			if err != nil {
				log.Fatalf("bad upstream %q: %v", spec, err)
			}
			g.upstreams = append(g.upstreams, up)
		}
		if len(g.upstreams) == 0 {
			log.Fatalf("group %d has no upstreams", id)
		}
		groups[byte(id)] = g
	}
	if len(groups) == 0 {
		log.Fatal("no -group given")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	// The app reads this line to learn the port.
	fmt.Printf("READY %d\n", ln.Addr().(*net.TCPAddr).Port)
	// Idle self-exit (PART B): bootstrap use from config
	// refresh started the helper and nothing stopped it,
	// so a Go process + DoQ keepalives ran forever. The
	// app respawns transparently on the next query
	// (ensureStarted), and DNS-only queries keep it warm.
	lastActivity.Store(time.Now().Unix())
	go func() {
		for range time.Tick(30 * time.Second) {
			if time.Now().Unix()-lastActivity.Load() > 600 {
				log.Print("idle 10m, exiting")
				os.Exit(0)
			}
		}
	}()
	// Connection cap (PART B): unauthenticated local apps
	// could open unbounded conns (goroutine + 30 s
	// deadline each) and exhaust FDs; excess is refused.
	sem := make(chan struct{}, 64)
	acceptErrs := 0
	for {
		conn, err := ln.Accept()
		if err != nil {
			// Backoff, never a busy log-flood loop on
			// EMFILE/listener death (PART B).
			acceptErrs++
			if acceptErrs > 100 {
				log.Fatalf("accept failing repeatedly: %v", err)
			}
			log.Printf("accept: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		acceptErrs = 0
		select {
		case sem <- struct{}{}:
			go func() {
				defer func() { <-sem }()
				handleConn(conn)
			}()
		default:
			_ = conn.Close()
		}
	}
}

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func parseHex(s string) ([]byte, error) {
	if len(s)%2 != 0 {
		return nil, fmt.Errorf("odd hex length")
	}
	out := make([]byte, len(s)/2)
	for i := range out {
		v, err := strconv.ParseUint(s[i*2:i*2+2], 16, 8)
		if err != nil {
			return nil, err
		}
		out[i] = byte(v)
	}
	return out, nil
}

func parseUpstream(spec string) (upstream, error) {
	switch {
	case strings.HasPrefix(spec, "doq:"):
		// doq:<ip>:<port>:<servername>
		parts := strings.Split(strings.TrimPrefix(spec, "doq:"), ":")
		if len(parts) != 3 || net.ParseIP(parts[0]) == nil {
			return nil, fmt.Errorf("want doq:<ip>:<port>:<servername>")
		}
		port, err := strconv.Atoi(parts[1])
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("bad doq port")
		}
		if parts[2] == "" {
			return nil, fmt.Errorf("empty doq servername")
		}
		return &doqUpstream{
			addr:       net.JoinHostPort(parts[0], parts[1]),
			serverName: parts[2],
		}, nil
	case strings.HasPrefix(spec, "dnscrypt:"):
		rest := strings.TrimPrefix(spec, "dnscrypt:")
		stampStr, relayStr, hasRelay := strings.Cut(rest, "+relay:")
		resolver, err := parseDNSCryptStamp(stampStr)
		if err != nil {
			return nil, err
		}
		up := &dnscryptUpstream{resolver: resolver}
		if hasRelay {
			relayAddr, err := parseRelayStamp(relayStr)
			if err != nil {
				return nil, err
			}
			up.relayAddr = relayAddr
		}
		return up, nil
	default:
		return nil, fmt.Errorf("unknown upstream type")
	}
}

func handleConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return
	}
	frameLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	// token16 + group + timeout2 + DNS query (<= 4096).
	if frameLen < 19+12 || frameLen > 19+4096 {
		return
	}
	frame := make([]byte, frameLen)
	if _, err := io.ReadFull(conn, frame); err != nil {
		return
	}
	if subtle.ConstantTimeCompare(frame[:16], authToken) != 1 {
		return
	}
	lastActivity.Store(time.Now().Unix())
	groupID := frame[16]
	timeoutMs := int(binary.BigEndian.Uint16(frame[17:19]))
	if timeoutMs < 100 {
		timeoutMs = 100
	}
	if timeoutMs > 20000 {
		timeoutMs = 20000
	}
	query := frame[19:]
	g, ok := groups[groupID]
	if !ok {
		writeResponse(conn, 1, 0, nil)
		return
	}
	ctx, cancel := context.WithTimeout(
		context.Background(), time.Duration(timeoutMs)*time.Millisecond,
	)
	defer cancel()
	resp, transport, err := raceGroup(ctx, g, query)
	if err != nil {
		writeResponse(conn, 1, 0, nil)
		return
	}
	writeResponse(conn, 0, transport, resp)
}

func writeResponse(conn net.Conn, status, transport byte, resp []byte) {
	if len(resp) > 65533 {
		status, transport, resp = 1, 0, nil
	}
	frame := make([]byte, 2+2+len(resp))
	binary.BigEndian.PutUint16(frame, uint16(2+len(resp)))
	frame[2] = status
	frame[3] = transport
	copy(frame[4:], resp)
	_, _ = conn.Write(frame)
}

// Upstream failure logging is rate-limited per upstream:
// a dead transport under DNS-only load must not flood the
// app diagnostic log with one line per query.
var failureLogMu sync.Mutex
var failureLogAt = map[string]time.Time{}

func logUpstreamFailure(describe string, err error) {
	failureLogMu.Lock()
	last := failureLogAt[describe]
	if time.Since(last) < 10*time.Second {
		failureLogMu.Unlock()
		return
	}
	failureLogAt[describe] = time.Now()
	failureLogMu.Unlock()
	log.Printf("%s: %v", describe, err)
}

// raceGroup runs every upstream concurrently; first valid
// answer wins and cancels the rest. Validation here is the
// same gate the Kotlin side applies (defense in depth, and it
// stops a hijacked/sink answer from winning the race).
func raceGroup(
	ctx context.Context, g *group, query []byte,
) ([]byte, byte, error) {
	type result struct {
		resp      []byte
		transport byte
		err       error
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan result, len(g.upstreams))
	var wg sync.WaitGroup
	for _, up := range g.upstreams {
		wg.Add(1)
		go func(up upstream) {
			defer wg.Done()
			resp, err := up.query(ctx, query)
			if err == nil && !validResponse(query, resp) {
				err = fmt.Errorf("invalid response from %s", up.describe())
			}
			if err != nil && ctx.Err() == nil {
				logUpstreamFailure(up.describe(), err)
			}
			results <- result{resp, up.transport(), err}
		}(up)
	}
	go func() { wg.Wait(); close(results) }()
	var lastErr error
	for r := range results {
		if r.err == nil {
			return r.resp, r.transport, nil
		}
		lastErr = r.err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no upstream answered")
	}
	return nil, 0, lastErr
}

// validResponse mirrors DnsResponseCheck.isValid in Kotlin:
// txid + QR + question echo (case-insensitive labels) and no
// non-public A/AAAA answer in any section (0.0.0.0/:: stay
// allowed as explicit block answers). TC answers are
// accepted here (the forwarder owns TC handling); probe
// paths require completeness app-side.
func validResponse(query, resp []byte) bool {
	if len(resp) < 12 || len(query) < 12 {
		return false
	}
	if resp[0] != query[0] || resp[1] != query[1] {
		return false
	}
	if resp[2]&0x80 == 0 { // QR
		return false
	}
	qdQuery := int(binary.BigEndian.Uint16(query[4:6]))
	qdResp := int(binary.BigEndian.Uint16(resp[4:6]))
	if qdQuery < 1 || qdResp < 1 {
		return false
	}
	qEnd, ok := questionEnd(query, 12)
	if !ok || len(resp) < qEnd {
		return false
	}
	// Question echo: labels case-insensitive, rest exact.
	qi := 12
	for qi < qEnd-4 {
		labelLen := int(query[qi])
		if resp[qi] != query[qi] {
			return false
		}
		if labelLen == 0 {
			qi++
			break
		}
		if labelLen&0xC0 != 0 {
			return false
		}
		for j := 1; j <= labelLen; j++ {
			a, b := query[qi+j], resp[qi+j]
			if 'A' <= a && a <= 'Z' {
				a += 32
			}
			if 'A' <= b && b <= 'Z' {
				b += 32
			}
			if a != b {
				return false
			}
		}
		qi += 1 + labelLen
	}
	for i := qEnd - 4; i < qEnd; i++ {
		if resp[i] != query[i] {
			return false
		}
	}
	pos := 12
	for i := 0; i < qdResp; i++ {
		var ok bool
		pos, ok = questionEnd(resp, pos)
		if !ok {
			return false
		}
	}
	records := int(binary.BigEndian.Uint16(resp[6:8])) +
		int(binary.BigEndian.Uint16(resp[8:10])) +
		int(binary.BigEndian.Uint16(resp[10:12]))
	truncated := resp[2]&0x02 != 0
	for i := 0; i < records; i++ {
		var ok bool
		pos, ok = skipName(resp, pos)
		if !ok {
			return truncated
		}
		if pos+10 > len(resp) {
			return truncated
		}
		rrType := binary.BigEndian.Uint16(resp[pos : pos+2])
		rdLen := int(binary.BigEndian.Uint16(resp[pos+8 : pos+10]))
		rdata := pos + 10
		if rdata+rdLen > len(resp) {
			return truncated
		}
		// Non-public A/AAAA rejects the whole answer
		// (PART B parity with Kotlin DnsResponseCheck):
		// sink-only validation let a private-answer
		// response win the race here, then fail app-side
		// validation while a good upstream was cancelled.
		if rrType == 1 && rdLen == 4 &&
			!isPublicAnswerV4(resp[rdata:rdata+4]) {
			return false
		}
		if rrType == 28 && rdLen == 16 &&
			!isPublicAnswerV6(resp[rdata:rdata+16]) {
			return false
		}
		pos = rdata + rdLen
	}
	return true
}

func questionEnd(msg []byte, start int) (int, bool) {
	nameEnd, ok := skipName(msg, start)
	if !ok {
		return 0, false
	}
	end := nameEnd + 4
	if end > len(msg) {
		return 0, false
	}
	return end, true
}

func skipName(msg []byte, start int) (int, bool) {
	pos := start
	for {
		if pos >= len(msg) {
			return 0, false
		}
		length := int(msg[pos])
		switch {
		case length == 0:
			return pos + 1, true
		case length&0xC0 == 0xC0:
			if pos+2 > len(msg) {
				return 0, false
			}
			return pos + 2, true
		case length&0xC0 != 0:
			return 0, false
		default:
			pos += 1 + length
		}
	}
}

// isPublicAnswerV4 mirrors the Kotlin rule (incl. the
// Iran filter sink 10.10.34.0/24 inside 10/8).
func isPublicAnswerV4(b []byte) bool {
	a, c, d := int(b[0]), int(b[1]), int(b[2])
	if a == 0 && c == 0 && d == 0 && b[3] == 0 {
		return true // explicit block answer
	}
	switch {
	case a == 0 || a == 10 || a == 127:
		return false
	case a == 100 && c >= 64 && c <= 127:
		return false // CGNAT
	case a == 169 && c == 254:
		return false // link-local
	case a == 172 && c >= 16 && c <= 31:
		return false
	case a == 192 && c == 168:
		return false
	case a == 192 && c == 0 && d == 0:
		return false
	case a == 192 && c == 0 && d == 2:
		return false // TEST-NET-1
	case a == 198 && c == 51 && d == 100:
		return false
	case a == 203 && c == 0 && d == 113:
		return false
	case a == 198 && (c == 18 || c == 19):
		return false // benchmarking
	case a >= 224:
		return false // multicast/reserved
	}
	return true
}

func isPublicAnswerV6(b []byte) bool {
	allZero := true
	for _, x := range b {
		if x != 0 {
			allZero = false
		}
	}
	if allZero {
		return true // explicit block answer
	}
	loopback := b[15] == 1
	for _, x := range b[:15] {
		if x != 0 {
			loopback = false
		}
	}
	if loopback {
		return false
	}
	switch {
	case b[0] == 0xFF:
		return false // multicast
	case b[0] == 0xFE && b[1]&0xC0 == 0x80:
		return false // link-local fe80::/10
	case b[0]&0xFE == 0xFC:
		return false // ULA fc00::/7
	case b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0D && b[3] == 0xB8:
		return false // documentation
	}
	// IPv4-mapped ::ffff:a.b.c.d judged by the v4 rule.
	mapped := b[10] == 0xFF && b[11] == 0xFF
	for _, x := range b[:10] {
		if x != 0 {
			mapped = false
		}
	}
	if mapped {
		return isPublicAnswerV4(b[12:16])
	}
	return true
}
