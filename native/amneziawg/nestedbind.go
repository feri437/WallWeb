package main

import (
	"errors"
	"net"
	"net/netip"
	"sync"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
)

// nestedBind is the inner device's conn.Bind for
// WARP-in-WARP: its UDP socket lives inside the outer
// tunnel's netstack, so every inner WireGuard packet
// exits through the outer WARP first. One connected UDP
// socket per endpoint family is not needed — the inner
// peer has exactly one endpoint at a time, but endpoint
// rotation re-dials: Open creates a fresh socket and
// Send/Receive always use the current one. Rotation
// calls rebind() before switching endpoint so replies
// from the new endpoint are not filtered out by the old
// connected socket.
type nestedBind struct {
	outer *netstack.Net

	mu sync.Mutex
	// Connected UDP conn from the outer netstack
	// (gonet.UDPConn: Write/ReadFrom/Close).
	sock interface {
		Write([]byte) (int, error)
		ReadFrom([]byte) (int, net.Addr, error)
		Close() error
	}
	remote netip.AddrPort
	closed bool
	// generation bumps on every rebind/close so a
	// receive loop parked on an old socket exits
	// instead of competing with the new one.
	generation int
}

func newNestedBind(outer *netstack.Net) *nestedBind {
	return &nestedBind{outer: outer}
}

// rebind points the inner UDP socket at a new endpoint.
// Called by the rotation loop before the IpcSet endpoint
// update; the device's receive funcs keep running and
// pick up the new socket on their next call.
func (b *nestedBind) rebind(endpoint string) error {
	ap, err := netip.ParseAddrPort(endpoint)
	if err != nil {
		return err
	}
	sock, err := b.outer.DialUDPAddrPort(
		netip.AddrPort{}, ap)
	if err != nil {
		return err
	}
	b.mu.Lock()
	old := b.sock
	b.sock = sock
	b.remote = ap
	b.generation++
	b.mu.Unlock()
	if old != nil {
		old.Close()
	}
	return nil
}

func (b *nestedBind) Open(
	port uint16,
) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil, 0, net.ErrClosed
	}
	if b.sock == nil {
		return nil, 0, errors.New(
			"nested bind: rebind before Open")
	}
	// The netstack assigns the local port; report a
	// fixed non-zero value (the device only logs it).
	return []conn.ReceiveFunc{b.receive}, 51820, nil
}

func (b *nestedBind) receive(
	packets [][]byte, sizes []int, eps []conn.Endpoint,
) (int, error) {
	for {
		b.mu.Lock()
		sock := b.sock
		gen := b.generation
		closed := b.closed
		// Capture remote with the socket (all-cores
		// audit): reading b.remote after ReadFrom
		// raced rebind's write and could attribute a
		// packet to the NEW endpoint.
		remote := b.remote
		b.mu.Unlock()
		if closed {
			return 0, net.ErrClosed
		}
		if sock == nil {
			return 0, net.ErrClosed
		}
		n, addr, err := sock.ReadFrom(packets[0])
		if err != nil {
			// Socket swapped by rebind: loop onto the
			// new socket instead of reporting an error
			// that would tear the device down.
			b.mu.Lock()
			swapped := b.generation != gen && !b.closed
			b.mu.Unlock()
			if swapped {
				continue
			}
			return 0, err
		}
		sizes[0] = n
		ap := remote
		if ua, ok := addr.(*net.UDPAddr); ok {
			if ip, ok2 := netip.AddrFromSlice(ua.IP); ok2 {
				ap = netip.AddrPortFrom(
					ip.Unmap(), uint16(ua.Port))
			}
		}
		eps[0] = &simpleEndpoint{dst: ap}
		return 1, nil
	}
}

func (b *nestedBind) Close() error {
	b.mu.Lock()
	b.closed = true
	b.generation++
	sock := b.sock
	b.sock = nil
	b.mu.Unlock()
	if sock != nil {
		return sock.Close()
	}
	return nil
}

func (b *nestedBind) SetMark(uint32) error { return nil }

func (b *nestedBind) Send(
	bufs [][]byte, ep conn.Endpoint,
) error {
	b.mu.Lock()
	sock := b.sock
	remote := b.remote
	b.mu.Unlock()
	if sock == nil {
		return net.ErrClosed
	}
	// Connected socket: Write goes to the bound remote.
	// Endpoint rotation rebinds first, so ep and remote
	// agree; a stale ep (packet queued before rotation)
	// is dropped rather than sent to the wrong server.
	if dst, ok := ep.(*simpleEndpoint); ok &&
		dst.dst != remote {
		return nil
	}
	for _, buf := range bufs {
		if _, err := sock.Write(buf); err != nil {
			return err
		}
	}
	return nil
}

func (b *nestedBind) ParseEndpoint(
	s string,
) (conn.Endpoint, error) {
	addr, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &simpleEndpoint{dst: addr}, nil
}

func (b *nestedBind) BatchSize() int { return 1 }
