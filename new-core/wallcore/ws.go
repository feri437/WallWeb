package wallcore

// Minimal original RFC 6455 WebSocket binary transport (stdlib
// only), so WallCore can ride the same TCP/443 HTTPS ingress free
// hosts already expose (Caddy/Cloudflare-style reverse proxies
// route /wallcore to the exit binary). One Write = one binary
// message; Read is a byte stream over message payloads.

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

type wsConn struct {
	c      net.Conn
	r      *bufio.Reader
	buf    []byte
	client bool
}

func (w *wsConn) Read(p []byte) (int, error) {
	for len(w.buf) == 0 {
		op, payload, err := w.readFrame()
		if err != nil {
			return 0, err
		}
		switch op {
		case 2, 1: // binary/text payload
			w.buf = payload
		case 9: // ping -> pong
			w.writeFrame(10, payload)
		case 8:
			return 0, io.EOF
		}
	}
	n := copy(p, w.buf)
	w.buf = w.buf[n:]
	return n, nil
}

func (w *wsConn) Write(p []byte) (int, error) {
	if err := w.writeFrame(2, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (w *wsConn) writeFrame(op byte, payload []byte) error {
	var hdr []byte
	hdr = append(hdr, 0x80|op)
	mask := byte(0)
	if w.client {
		mask = 0x80
	}
	switch n := len(payload); {
	case n < 126:
		hdr = append(hdr, mask|byte(n))
	case n < 65536:
		hdr = append(hdr, mask|126, byte(n>>8), byte(n))
	default:
		hdr = append(hdr, mask|127)
		for i := 7; i >= 0; i-- {
			hdr = append(hdr, byte(uint64(n)>>(8*i)))
		}
	}
	body := payload
	if w.client {
		var key [4]byte
		rand.Read(key[:])
		hdr = append(hdr, key[:]...)
		body = make([]byte, len(payload))
		for i := range payload {
			body[i] = payload[i] ^ key[i%4]
		}
	}
	if _, err := w.c.Write(hdr); err != nil {
		return err
	}
	_, err := w.c.Write(body)
	return err
}

func (w *wsConn) readFrame() (byte, []byte, error) {
	var payload []byte
	var op byte
	for {
		h := make([]byte, 2)
		if _, err := io.ReadFull(w.r, h); err != nil {
			return 0, nil, err
		}
		fin := h[0]&0x80 != 0
		if h[0]&0x0f != 0 {
			op = h[0] & 0x0f
		}
		n := uint64(h[1] & 0x7f)
		switch n {
		case 126:
			b := make([]byte, 2)
			io.ReadFull(w.r, b)
			n = uint64(b[0])<<8 | uint64(b[1])
		case 127:
			b := make([]byte, 8)
			io.ReadFull(w.r, b)
			n = 0
			for _, x := range b {
				n = n<<8 | uint64(x)
			}
		}
		if n > 4*1024*1024 {
			return 0, nil, errors.New("wallcore ws: frame too large")
		}
		var key [4]byte
		if h[1]&0x80 != 0 {
			io.ReadFull(w.r, key[:])
		}
		data := make([]byte, n)
		if _, err := io.ReadFull(w.r, data); err != nil {
			return 0, nil, err
		}
		if h[1]&0x80 != 0 {
			for i := range data {
				data[i] ^= key[i%4]
			}
		}
		if op == 9 || op == 10 || op == 8 {
			return op, data, nil
		}
		payload = append(payload, data...)
		if fin {
			return op, payload, nil
		}
	}
}

func (w *wsConn) Close() error                       { w.writeFrame(8, nil); return w.c.Close() }
func (w *wsConn) LocalAddr() net.Addr                { return w.c.LocalAddr() }
func (w *wsConn) RemoteAddr() net.Addr               { return w.c.RemoteAddr() }
func (w *wsConn) SetDeadline(t time.Time) error      { return w.c.SetDeadline(t) }
func (w *wsConn) SetReadDeadline(t time.Time) error  { return w.c.SetReadDeadline(t) }
func (w *wsConn) SetWriteDeadline(t time.Time) error { return w.c.SetWriteDeadline(t) }

// DialWS connects TLS (TCP/443, SNI rotation) + WS upgrade to a
// WallCore exit behind an HTTPS ingress.
func DialWS(host, sni, path string) (net.Conn, error) {
	if sni == "" {
		sni = host
	}
	raw, err := dialTLS443(host, sni)
	if err != nil {
		return nil, err
	}
	var kb [16]byte
	rand.Read(kb[:])
	key := base64.StdEncoding.EncodeToString(kb[:])
	fmt.Fprintf(raw, "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nUser-Agent: Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 Chrome/131.0 Mobile Safari/537.36\r\n\r\n", path, host, key)
	br := bufio.NewReader(raw)
	resp, err := http.ReadResponse(br, &http.Request{Method: "GET"})
	if err != nil {
		raw.Close()
		return nil, err
	}
	sum := sha1.Sum([]byte(key + wsGUID))
	want := base64.StdEncoding.EncodeToString(sum[:])
	if resp.StatusCode != 101 || resp.Header.Get("Sec-Websocket-Accept") != want {
		raw.Close()
		return nil, fmt.Errorf("wallcore ws: upgrade refused %s", resp.Status)
	}
	return &wsConn{c: raw, r: br, client: true}, nil
}

// WSHandler upgrades HTTP requests (behind Caddy) to WallCore
// sessions. secret must be non-empty in production.
func WSHandler(secret []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		key := r.Header.Get("Sec-Websocket-Key")
		if key == "" || !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			http.Error(w, "ok", http.StatusOK)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", 500)
			return
		}
		raw, brw, err := hj.Hijack()
		if err != nil {
			return
		}
		sum := sha1.Sum([]byte(key + wsGUID))
		fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", base64.StdEncoding.EncodeToString(sum[:]))
		brw.Flush()
		conn := &wsConn{c: raw, r: brw.Reader}
		defer conn.Close()
		if err := ServerHandshake(conn, secret); err != nil {
			return
		}
		ServeConn(NewConn(conn))
	}
}

// dialPlainWS is the no-TLS variant (local tests / behind ingress).
func dialPlainWS(hostport, path string) (net.Conn, error) {
	raw, err := net.Dial("tcp", hostport)
	if err != nil {
		return nil, err
	}
	return upgradeWS(raw, hostport, path)
}

func upgradeWS(raw net.Conn, host, path string) (net.Conn, error) {
	var kb [16]byte
	rand.Read(kb[:])
	key := base64.StdEncoding.EncodeToString(kb[:])
	fmt.Fprintf(raw, "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nUser-Agent: Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 Chrome/131.0 Mobile Safari/537.36\r\n\r\n", path, host, key)
	br := bufio.NewReader(raw)
	resp, err := http.ReadResponse(br, &http.Request{Method: "GET"})
	if err != nil {
		raw.Close()
		return nil, err
	}
	sum := sha1.Sum([]byte(key + wsGUID))
	if resp.StatusCode != 101 || resp.Header.Get("Sec-Websocket-Accept") != base64.StdEncoding.EncodeToString(sum[:]) {
		raw.Close()
		return nil, fmt.Errorf("wallcore ws: upgrade refused %s", resp.Status)
	}
	return &wsConn{c: raw, r: br, client: true}, nil
}

// dialTLS443 dials TCP/443+TLS, honoring HTTPS_PROXY CONNECT
// (chained environments); direct otherwise.
func dialTLS443(host, sni string) (net.Conn, error) {
	cfg := &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
	proxy := os.Getenv("HTTPS_PROXY")
	if proxy == "" {
		proxy = os.Getenv("https_proxy")
	}
	if proxy == "" {
		return tls.Dial("tcp", net.JoinHostPort(host, "443"), cfg)
	}
	u, err := url.Parse(proxy)
	if err != nil {
		return nil, err
	}
	raw, err := net.Dial("tcp", u.Host)
	if err != nil {
		return nil, err
	}
	req := "CONNECT " + net.JoinHostPort(host, "443") + " HTTP/1.1\r\nHost: " + net.JoinHostPort(host, "443") + "\r\n"
	if u.User != nil {
		pw, _ := u.User.Password()
		req += "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(u.User.Username()+":"+pw)) + "\r\n"
	}
	req += "\r\n"
	fmt.Fprint(raw, req)
	br := bufio.NewReader(raw)
	resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
	if err != nil || resp.StatusCode != 200 {
		raw.Close()
		return nil, fmt.Errorf("wallcore: proxy CONNECT failed %v", err)
	}
	tc := tls.Client(raw, cfg)
	if err := tc.Handshake(); err != nil {
		raw.Close()
		return nil, err
	}
	return tc, nil
}
