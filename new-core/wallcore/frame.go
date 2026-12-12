// WallCore — WallWeb's own connection core (AGPL-3.0), original design.
//
// Wire format "W1" (designed for WallWeb, not borrowed from any core):
// every frame is a compact varint header followed by an optional
// address and payload:
//
//	[type:1][flags:1][stream:uvarint][addrLen:uvarint][addr][dataLen:uvarint][data]
//
// flags carry a 2-bit priority class (interactive / normal / bulk)
// so a DNS answer or a chat message is never queued behind a bulk
// download inside the tunnel — the sender reorders its own queue.
// Padding imitates the rhythm of an HTTPS session (bursts topped up
// toward jittered record sizes), not a fixed size table.
package wallcore

import (
	"encoding/binary"
	"errors"
	"io"
	"math/rand"
	"sync"
	"time"
)

type FrameType byte

const (
	FrameOpen  FrameType = 1
	FrameData  FrameType = 2
	FrameClose FrameType = 3
	FrameUDP   FrameType = 4
	FramePing  FrameType = 5
	FramePong  FrameType = 6
	FramePad   FrameType = 7
)

const (
	PriBulk        = 0
	PriNormal      = 1
	PriInteractive = 2
)

const MaxFrame = 64 * 1024

type Frame struct {
	Type     FrameType
	Priority int
	Stream   uint32
	Addr     string
	Data     []byte
}

func WriteFrame(w io.Writer, f Frame) error {
	if len(f.Data) > MaxFrame || len(f.Addr) > 512 {
		return errors.New("frame too large")
	}
	var hdr [binary.MaxVarintLen64*3 + 2]byte
	hdr[0] = byte(f.Type)
	hdr[1] = byte(f.Priority & 3)
	n := 2
	n += binary.PutUvarint(hdr[n:], uint64(f.Stream))
	n += binary.PutUvarint(hdr[n:], uint64(len(f.Addr)))
	if _, err := w.Write(hdr[:n]); err != nil {
		return err
	}
	if len(f.Addr) > 0 {
		if _, err := io.WriteString(w, f.Addr); err != nil {
			return err
		}
	}
	var dl [binary.MaxVarintLen64]byte
	m := binary.PutUvarint(dl[:], uint64(len(f.Data)))
	if _, err := w.Write(dl[:m]); err != nil {
		return err
	}
	if len(f.Data) > 0 {
		_, err := w.Write(f.Data)
		return err
	}
	return nil
}

type byteReader struct{ r io.Reader }

func (b byteReader) ReadByte() (byte, error) {
	var one [1]byte
	_, err := io.ReadFull(b.r, one[:])
	return one[0], err
}

func ReadFrame(r io.Reader) (Frame, error) {
	var head [2]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return Frame{}, err
	}
	br := byteReader{r}
	stream, err := binary.ReadUvarint(br)
	if err != nil {
		return Frame{}, err
	}
	al, err := binary.ReadUvarint(br)
	if err != nil {
		return Frame{}, err
	}
	if al > 512 {
		return Frame{}, errors.New("addr too large")
	}
	f := Frame{Type: FrameType(head[0]), Priority: int(head[1] & 3), Stream: uint32(stream)}
	if al > 0 {
		b := make([]byte, al)
		if _, err := io.ReadFull(r, b); err != nil {
			return Frame{}, err
		}
		f.Addr = string(b)
	}
	n, err := binary.ReadUvarint(br)
	if err != nil {
		return Frame{}, err
	}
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

// Rhythm padding: topping up every frame to a fixed table is itself
// a fingerprint. WallCore tops up only the first frames of a burst
// toward a jittered HTTPS-like size, then lets the burst run natural.
type rhythm struct {
	last time.Time
	seen int
}

func (r *rhythm) padLen(payload int, rnd *rand.Rand, now time.Time) int {
	if now.Sub(r.last) > 120*time.Millisecond {
		r.seen = 0
	}
	r.last = now
	r.seen++
	if r.seen > 3 || payload >= 4096 {
		return 0
	}
	target := 1024 + rnd.Intn(3072)
	if payload >= target {
		return 0
	}
	return target - payload
}

// Conn is a multiplexed WallCore connection. Sends are scheduled by
// priority class: interactive frames jump ahead of queued bulk.
type Conn struct {
	rw     io.ReadWriteCloser
	rnd    *rand.Rand
	Pad    bool
	closed chan struct{}
	once   sync.Once

	mu     sync.Mutex
	queues [3][]Frame
	wake   chan struct{}
	rhythm rhythm
}

func NewConn(rw io.ReadWriteCloser) *Conn {
	c := &Conn{
		rw:     rw,
		rnd:    rand.New(rand.NewSource(time.Now().UnixNano())),
		closed: make(chan struct{}),
		wake:   make(chan struct{}, 1),
	}
	go c.writer()
	return c
}

func (c *Conn) Send(f Frame) error {
	select {
	case <-c.closed:
		return errors.New("wallcore: closed")
	default:
	}
	p := f.Priority
	if p < 0 || p > 2 {
		p = PriNormal
	}
	c.mu.Lock()
	c.queues[p] = append(c.queues[p], f)
	c.mu.Unlock()
	select {
	case c.wake <- struct{}{}:
	default:
	}
	return nil
}

func (c *Conn) writer() {
	for {
		select {
		case <-c.closed:
			return
		case <-c.wake:
		}
		for {
			c.mu.Lock()
			var f Frame
			found := false
			for p := PriInteractive; p >= PriBulk; p-- {
				if len(c.queues[p]) > 0 {
					f = c.queues[p][0]
					c.queues[p] = c.queues[p][1:]
					found = true
					break
				}
			}
			c.mu.Unlock()
			if !found {
				break
			}
			if err := WriteFrame(c.rw, f); err != nil {
				c.Close()
				return
			}
			if c.Pad && (f.Type == FrameData || f.Type == FrameUDP) {
				if n := c.rhythm.padLen(len(f.Data), c.rnd, time.Now()); n > 16 {
					WriteFrame(c.rw, Frame{Type: FramePad, Data: make([]byte, n)})
				}
			}
		}
	}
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
