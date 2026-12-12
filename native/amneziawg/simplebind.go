package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

// simpleBind is a plain-UDP conn.Bind (no sendmmsg/recvmmsg
// batching, no GSO). The default amneziawg-go bind is used
// normally; this exists as a fallback for environments
// where sendmmsg is unavailable (WALLWEB_AWG_SIMPLE_BIND=1)
// and lets the core be live-tested on the build VM, whose
// sandbox blocks sendmmsg with EPERM.
type simpleBind struct {
	mu     sync.Mutex
	conn4  *net.UDPConn
	conn6  *net.UDPConn
	closed bool
}

type simpleEndpoint struct {
	dst netip.AddrPort
}

func (e *simpleEndpoint) ClearSrc()           {}
func (e *simpleEndpoint) SrcToString() string { return "" }
func (e *simpleEndpoint) DstToString() string { return e.dst.String() }
func (e *simpleEndpoint) DstIP() netip.Addr   { return e.dst.Addr() }
func (e *simpleEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }
func (e *simpleEndpoint) DstToBytes() []byte {
	b := e.dst.Addr().AsSlice()
	return append(b, byte(e.dst.Port()>>8), byte(e.dst.Port()))
}

func (b *simpleBind) Open(
	port uint16,
) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conn4 != nil || b.conn6 != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	b.closed = false
	var fns []conn.ReceiveFunc
	var actual uint16
	c4, err4 := net.ListenUDP("udp4",
		&net.UDPAddr{Port: int(port)})
	if err4 == nil {
		b.conn4 = c4
		actual = uint16(c4.LocalAddr().(*net.UDPAddr).Port)
		fns = append(fns, b.receiveFunc(c4))
	}
	c6, err6 := net.ListenUDP("udp6",
		&net.UDPAddr{Port: int(actual)})
	if err6 == nil {
		b.conn6 = c6
		if actual == 0 {
			actual = uint16(c6.LocalAddr().(*net.UDPAddr).Port)
		}
		fns = append(fns, b.receiveFunc(c6))
	}
	if len(fns) == 0 {
		if err4 != nil {
			return nil, 0, err4
		}
		return nil, 0, err6
	}
	return fns, actual, nil
}

func (b *simpleBind) receiveFunc(c *net.UDPConn) conn.ReceiveFunc {
	return func(
		packets [][]byte, sizes []int, eps []conn.Endpoint,
	) (int, error) {
		n, addr, err := c.ReadFromUDPAddrPort(packets[0])
		if err != nil {
			return 0, err
		}
		sizes[0] = n
		eps[0] = &simpleEndpoint{dst: addr}
		return 1, nil
	}
}

func (b *simpleBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closed = true
	var err error
	if b.conn4 != nil {
		err = b.conn4.Close()
		b.conn4 = nil
	}
	if b.conn6 != nil {
		if e := b.conn6.Close(); err == nil {
			err = e
		}
		b.conn6 = nil
	}
	return err
}

func (b *simpleBind) SetMark(uint32) error { return nil }

func (b *simpleBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	dst, ok := ep.(*simpleEndpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	b.mu.Lock()
	c := b.conn4
	if dst.dst.Addr().Is6() {
		c = b.conn6
	}
	b.mu.Unlock()
	if c == nil {
		return errors.New("no socket for endpoint family")
	}
	for _, buf := range bufs {
		if _, err := c.WriteToUDPAddrPort(buf, dst.dst); err != nil {
			return err
		}
	}
	return nil
}

func (b *simpleBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	addr, err := netip.ParseAddrPort(s)
	if err != nil {
		// Hostname endpoint: resolve once (our config
		// always carries IP literals).
		host, port, err := net.SplitHostPort(s)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupIPAddr(
			context.Background(), host)
		if err != nil || len(ips) == 0 {
			return nil, errors.New("cannot resolve endpoint")
		}
		p, err := net.LookupPort("udp", port)
		if err != nil {
			return nil, err
		}
		ip, ok := netip.AddrFromSlice(ips[0].IP)
		if !ok {
			return nil, errors.New("bad endpoint ip")
		}
		addr = netip.AddrPortFrom(ip.Unmap(), uint16(p))
	}
	return &simpleEndpoint{dst: addr}, nil
}

func (b *simpleBind) BatchSize() int { return 1 }
