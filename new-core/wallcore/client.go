package wallcore

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
)

// Client exposes a local SOCKS5 proxy (TCP + UDP associate) whose
// traffic rides one multiplexed WallCore connection. In the Android
// app Tun2Socks feeds this SOCKS5, exactly like the other cores.
type Client struct {
	c       *Conn
	nextID  atomic.Uint32
	mu      sync.Mutex
	streams map[uint32]net.Conn
	udpPeer net.Addr
	udpConn *net.UDPConn
}

func NewClient(c *Conn) *Client {
	cl := &Client{c: c, streams: map[uint32]net.Conn{}}
	go cl.pump()
	return cl
}

func (cl *Client) pump() {
	for {
		f, err := cl.c.Recv()
		if err != nil {
			return
		}
		switch f.Type {
		case FrameData:
			cl.mu.Lock()
			s := cl.streams[f.Stream]
			cl.mu.Unlock()
			if s != nil {
				s.Write(f.Data)
			}
		case FrameClose:
			cl.mu.Lock()
			if s := cl.streams[f.Stream]; s != nil {
				s.Close()
				delete(cl.streams, f.Stream)
			}
			cl.mu.Unlock()
		case FrameUDP:
			if cl.udpConn != nil && cl.udpPeer != nil {
				// SOCKS5 UDP header: RSV(2) FRAG(1) ATYP(1) ADDR PORT
				host, port, _ := net.SplitHostPort(f.Addr)
				ip := net.ParseIP(host).To4()
				var p int
				fmt.Sscanf(port, "%d", &p)
				hdr := []byte{0, 0, 0, 1}
				hdr = append(hdr, ip...)
				hdr = append(hdr, byte(p>>8), byte(p))
				cl.udpConn.WriteToUDP(append(hdr, f.Data...), cl.udpPeer.(*net.UDPAddr))
			}
		}
	}
}

// Dial opens a TCP stream through the tunnel (used by tests/app).
func (cl *Client) Dial(addr string) (net.Conn, error) {
	id := cl.nextID.Add(1)
	a, b, err := tcpPair()
	if err != nil {
		return nil, err
	}
	cl.mu.Lock()
	cl.streams[id] = a
	cl.mu.Unlock()
	if err := cl.c.Send(Frame{Type: FrameOpen, Stream: id, Addr: addr}); err != nil {
		return nil, err
	}
	go func() {
		buf := make([]byte, 32*1024)
		for {
			n, err := a.Read(buf)
			if n > 0 {
				cl.c.Send(Frame{Type: FrameData, Stream: id, Data: append([]byte(nil), buf[:n]...)})
			}
			if err != nil {
				cl.c.Send(Frame{Type: FrameClose, Stream: id})
				return
			}
		}
	}()
	return b, nil
}

// SendUDP sends one datagram through the tunnel (UDP-over-TCP).
func (cl *Client) SendUDP(addr string, data []byte) error {
	return cl.c.Send(Frame{Type: FrameUDP, Addr: addr, Data: data})
}

func (cl *Client) Ping() error {
	return cl.c.Send(Frame{Type: FramePing})
}

// ServeSOCKS5 serves SOCKS5 CONNECT + UDP ASSOCIATE on l.
func (cl *Client) ServeSOCKS5(l net.Listener) error {
	for {
		s, err := l.Accept()
		if err != nil {
			return err
		}
		go cl.handleSOCKS(s)
	}
}

func readAddr(r io.Reader, atyp byte) (string, error) {
	switch atyp {
	case 1:
		b := make([]byte, 6)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		return fmt.Sprintf("%s:%d", net.IP(b[:4]), binary.BigEndian.Uint16(b[4:6])), nil
	case 3:
		var lb [1]byte
		if _, err := io.ReadFull(r, lb[:]); err != nil {
			return "", err
		}
		b := make([]byte, int(lb[0])+2)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		return fmt.Sprintf("%s:%d", b[:len(b)-2], binary.BigEndian.Uint16(b[len(b)-2:])), nil
	case 4:
		b := make([]byte, 18)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		return fmt.Sprintf("[%s]:%d", net.IP(b[:16]), binary.BigEndian.Uint16(b[16:18])), nil
	}
	return "", errors.New("bad atyp")
}

func (cl *Client) handleSOCKS(s net.Conn) {
	defer s.Close()
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(s, hdr); err != nil || hdr[0] != 5 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	io.ReadFull(s, methods)
	s.Write([]byte{5, 0})
	req := make([]byte, 4)
	if _, err := io.ReadFull(s, req); err != nil {
		return
	}
	addr, err := readAddr(s, req[3])
	if err != nil {
		return
	}
	switch req[1] {
	case 1: // CONNECT
		tgt, err := cl.Dial(addr)
		if err != nil {
			s.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
			return
		}
		defer tgt.Close()
		s.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		go io.Copy(tgt, s)
		io.Copy(s, tgt)
	case 3: // UDP ASSOCIATE
		uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return
		}
		cl.udpConn = uc
		port := uc.LocalAddr().(*net.UDPAddr).Port
		s.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)})
		buf := make([]byte, 65535)
		for {
			n, peer, err := uc.ReadFromUDP(buf)
			if err != nil || n < 10 {
				return
			}
			cl.udpPeer = peer
			atyp := buf[3]
			off := 4
			var dst string
			if atyp == 1 {
				dst = fmt.Sprintf("%s:%d", net.IP(buf[4:8]), binary.BigEndian.Uint16(buf[8:10]))
				off = 10
			} else if atyp == 3 {
				ln := int(buf[4])
				dst = fmt.Sprintf("%s:%d", buf[5:5+ln], binary.BigEndian.Uint16(buf[5+ln:7+ln]))
				off = 7 + ln
			} else {
				continue
			}
			cl.SendUDP(dst, append([]byte(nil), buf[off:n]...))
		}
	}
}

// tcpPair returns a buffered loopback pair (net.Pipe is unbuffered
// and deadlocks under multiplexed writes).
func tcpPair() (net.Conn, net.Conn, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, err
	}
	defer ln.Close()
	type res struct {
		c   net.Conn
		err error
	}
	ch := make(chan res, 1)
	go func() {
		c, err := ln.Accept()
		ch <- res{c, err}
	}()
	b, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		return nil, nil, err
	}
	r := <-ch
	return r.c, b, r.err
}
