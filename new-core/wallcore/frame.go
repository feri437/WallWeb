// WallCore — WallWeb's own connection core (AGPL-3.0).
// Multiplexed frames over one TCP/443 TLS connection: many TCP streams,
// UDP datagrams (UDP-over-TCP), DNS and keepalive share one camouflaged
// HTTPS-looking connection, so UDP death in Iran does not kill the tunnel.
package wallcore

import (
	"encoding/binary"
	"errors"
	"io"
	"math/rand"
	"sync"
)

type FrameType byte

const (
	FrameOpen  FrameType = 1 // open TCP stream to Addr
	FrameData  FrameType = 2 // TCP stream payload
	FrameClose FrameType = 3 // close stream
	FrameUDP   FrameType = 4 // UDP datagram to/from Addr
	FramePing  FrameType = 5
	FramePong  FrameType = 6
	FramePad   FrameType = 7 // padding, discarded (traffic shaping)
)

const MaxFrame = 64 * 1024

type Frame struct {
	Type   FrameType
	Stream uint32
	Addr   string // host:port for Open/UDP
	Data   []byte
}

// Wire: [type:1][stream:4][addrLen:2][addr][dataLen:4][data]
func WriteFrame(w io.Writer, f Frame) error {
	if len(f.Data) > MaxFrame || len(f.Addr) > 512 {
		return errors.New("frame too large")
	}
	hdr := make([]byte, 7)
	hdr[0] = byte(f.Type)
	binary.BigEndian.PutUint32(hdr[1:5], f.Stream)
	binary.BigEndian.PutUint16(hdr[5:7], uint16(len(f.Addr)))
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	if len(f.Addr) > 0 {
		if _, err := io.WriteString(w, f.Addr); err != nil {
			return err
		}
	}
	var dl [4]byte
	binary.BigEndian.PutUint32(dl[:], uint32(len(f.Data)))
	if _, err := w.Write(dl[:]); err != nil {
		return err
	}
	if len(f.Data) > 0 {
		_, err := w.Write(f.Data)
		return err
	}
	return nil
}

func ReadFrame(r io.Reader) (Frame, error) {
	hdr := make([]byte, 7)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return Frame{}, err
	}
	f := Frame{Type: FrameType(hdr[0]), Stream: binary.BigEndian.Uint32(hdr[1:5])}
	al := int(binary.BigEndian.Uint16(hdr[5:7]))
	if al > 512 {
		return Frame{}, errors.New("addr too large")
	}
	if al > 0 {
		b := make([]byte, al)
		if _, err := io.ReadFull(r, b); err != nil {
			return Frame{}, err
		}
		f.Addr = string(b)
	}
	var dl [4]byte
	if _, err := io.ReadFull(r, dl[:]); err != nil {
		return Frame{}, err
	}
	n := int(binary.BigEndian.Uint32(dl[:]))
	if n > MaxFrame {
		return Frame{}, errors.New("frame too large")
	}
	if n > 0 {
		f.Data = make([]byte, n)
		if _, err := io.ReadFull(r, f.Data); err != nil {
			return Frame{}, err
		}
	}
	return f, nil
}

// PadToTLSRecord pads small writes toward common TLS record sizes so
// packet-size fingerprinting sees HTTPS-like lengths, not tunnel frames.
var tlsSizes = []int{517, 1029, 2049, 4093, 8192, 16384}

func PadLen(payload int, rnd *rand.Rand) int {
	for _, s := range tlsSizes {
		if payload < s {
			// jitter inside the bucket, never exact repeats
			return s - payload - rnd.Intn(64)
		}
	}
	return 0
}

// Conn is a multiplexed WallCore connection over any stream (TLS/TCP).
type Conn struct {
	rw     io.ReadWriteCloser
	wmu    sync.Mutex
	rnd    *rand.Rand
	Pad    bool
	closed chan struct{}
	once   sync.Once
}

func NewConn(rw io.ReadWriteCloser) *Conn {
	return &Conn{rw: rw, rnd: rand.New(rand.NewSource(1)), closed: make(chan struct{})}
}

func (c *Conn) Send(f Frame) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if err := WriteFrame(c.rw, f); err != nil {
		return err
	}
	if c.Pad && (f.Type == FrameData || f.Type == FrameUDP) {
		if n := PadLen(len(f.Data), c.rnd); n > 16 {
			return WriteFrame(c.rw, Frame{Type: FramePad, Data: make([]byte, n)})
		}
	}
	return nil
}

func (c *Conn) Recv() (Frame, error) {
	for {
		f, err := ReadFrame(c.rw)
		if err != nil {
			return f, err
		}
		if f.Type == FramePad {
			continue
		}
		return f, nil
	}
}

func (c *Conn) Close() error {
	var err error
	c.once.Do(func() { close(c.closed); err = c.rw.Close() })
	return err
}
