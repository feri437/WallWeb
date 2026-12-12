package wallcore

import (
	"io"
	"math/rand"
	"net"
	"testing"
	"time"
)

func pair(t *testing.T) (*Client, net.Listener) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			s, err := ln.Accept()
			if err != nil {
				return
			}
			go ServeConn(NewConn(s))
		}
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c := NewConn(raw)
	c.Pad = true
	return NewClient(c), ln
}

func TestTCPThroughTunnel(t *testing.T) {
	echo, _ := net.Listen("tcp", "127.0.0.1:0")
	defer echo.Close()
	go func() {
		for {
			s, err := echo.Accept()
			if err != nil {
				return
			}
			go io.Copy(s, s)
		}
	}()
	cl, ln := pair(t)
	defer ln.Close()
	conn, err := cl.Dial(echo.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	conn.Write([]byte("hello wallcore"))
	buf := make([]byte, 14)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "hello wallcore" {
		t.Fatalf("echo = %q err=%v", buf, err)
	}
}

func TestUDPFrameEncapsulation(t *testing.T) {
	// VM blocks UDP delivery; verify the datagram rides the TCP
	// tunnel as a frame with addr+payload intact (server side then
	// emits it as real UDP on the exit host).
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	got := make(chan Frame, 1)
	go func() {
		s, err := ln.Accept()
		if err != nil {
			return
		}
		f, err := NewConn(s).Recv()
		if err == nil {
			got <- f
		}
	}()
	raw, _ := net.Dial("tcp", ln.Addr().String())
	cl := NewClient(NewConn(raw))
	cl.SendUDP("8.8.8.8:53", []byte("dns?"))
	select {
	case f := <-got:
		if f.Type != FrameUDP || f.Addr != "8.8.8.8:53" || string(f.Data) != "dns?" {
			t.Fatalf("bad udp frame %+v", f)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no udp frame")
	}
}

func TestLadderTCPFirstBurnedAndSpeed(t *testing.T) {
	b := NewBurned()
	b.Burn("1.2.3.4", time.Hour)
	eps := []Endpoint{
		{Kind: KindHysteria2UDP, Host: "a.example", IP: "5.5.5.5", RealSpeedBps: 1e7},
		{Kind: KindRealityTCP, Host: "b.example", IP: "6.6.6.6", RealSpeedBps: 1e5},
		{Kind: KindRealityTCP, Host: "c.example", IP: "1.2.3.4", RealSpeedBps: 1e7},
		{Kind: KindXHTTP, Host: "d.example", IP: "7.7.7.7", Successes: 3, RealSpeedBps: 0},
		{Kind: KindXHTTP, Host: "e.example", IP: "8.8.8.8"},
	}
	out := Ladder(eps, b)
	if len(out) != 4 {
		t.Fatalf("burned not excluded: %d", len(out))
	}
	if out[0].Host != "b.example" {
		t.Fatalf("TCP/443 must lead, got %s", out[0].Host)
	}
	if out[len(out)-1].Kind != KindHysteria2UDP {
		t.Fatal("UDP must be last despite speed")
	}
	// zero-speed tested sinks below untested within same kind
	if out[1].Host != "e.example" || out[2].Host != "d.example" {
		t.Fatalf("zero-speed order wrong: %s %s", out[1].Host, out[2].Host)
	}
}

func TestWhitelistAndPadding(t *testing.T) {
	if !WhitelistMode(NetSignals{true, true, true, true}) {
		t.Fatal("whitelist not detected")
	}
	if WhitelistMode(NetSignals{true, false, true, true}) {
		t.Fatal("partial signals must not claim whitelist")
	}
	rnd := rand.New(rand.NewSource(7))
	var rh rhythm
	if rh.padLen(100, rnd, time.Now()) <= 0 || rh.padLen(20000, rnd, time.Now()) != 0 {
		t.Fatal("rhythm padding wrong")
	}
}
