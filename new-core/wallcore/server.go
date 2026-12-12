package wallcore

import (
	"io"
	"net"
	"sync"
	"time"
)

// ServeConn is the exit side: runs on a free foreign server
// (Stackap/panel deployer/VPS). It dials targets from the server's
// country, so the exit location is the server's location.
// Unauthenticated frames are only accepted after the caller has
// authenticated the TLS client (mTLS / shared secret handshake in
// the app integration); ServeConn itself assumes a trusted peer.
func ServeConn(c *Conn) error {
	streams := map[uint32]net.Conn{}
	pending := map[uint32][][]byte{} // data arriving before dial completes
	var mu sync.Mutex
	udpConns := map[string]*net.UDPConn{}
	defer func() {
		for _, u := range udpConns {
			u.Close()
		}
	}()
	for {
		f, err := c.Recv()
		if err != nil {
			mu.Lock()
			for _, s := range streams {
				s.Close()
			}
			mu.Unlock()
			return err
		}
		switch f.Type {
		case FrameOpen:
			go func(f Frame) {
				d := net.Dialer{Timeout: 10 * time.Second}
				tgt, err := d.Dial("tcp", f.Addr)
				if err != nil {
					c.Send(Frame{Type: FrameClose, Stream: f.Stream})
					return
				}
				mu.Lock()
				streams[f.Stream] = tgt
				queued := pending[f.Stream]
				delete(pending, f.Stream)
				mu.Unlock()
				for _, q := range queued {
					tgt.Write(q)
				}
				buf := make([]byte, 32*1024)
				for {
					n, err := tgt.Read(buf)
					if n > 0 {
						c.Send(Frame{Type: FrameData, Stream: f.Stream, Data: append([]byte(nil), buf[:n]...)})
					}
					if err != nil {
						c.Send(Frame{Type: FrameClose, Stream: f.Stream})
						return
					}
				}
			}(f)
		case FrameData:
			mu.Lock()
			tgt := streams[f.Stream]
			if tgt == nil {
				pending[f.Stream] = append(pending[f.Stream], f.Data)
			}
			mu.Unlock()
			if tgt != nil {
				tgt.Write(f.Data)
			}
		case FrameClose:
			mu.Lock()
			if tgt := streams[f.Stream]; tgt != nil {
				tgt.Close()
				delete(streams, f.Stream)
			}
			mu.Unlock()
		case FrameUDP:
			mu.Lock()
			uc := udpConns[f.Addr]
			if uc == nil {
				if addr, err := net.ResolveUDPAddr("udp4", f.Addr); err == nil {
					uc, _ = net.DialUDP("udp4", nil, addr)
					if uc != nil {
						udpConns[f.Addr] = uc
						dst := f.Addr
						go func() { // replies back through tunnel
							buf := make([]byte, 65535)
							for {
								n, err := uc.Read(buf)
								if err != nil {
									return
								}
								c.Send(Frame{Type: FrameUDP, Addr: dst, Data: append([]byte(nil), buf[:n]...)})
							}
						}()
					}
				}
			}
			mu.Unlock()
			if uc != nil {
				uc.Write(f.Data)
			}
		case FramePing:
			c.Send(Frame{Type: FramePong, Stream: f.Stream})
		}
	}
}

var _ = io.EOF
