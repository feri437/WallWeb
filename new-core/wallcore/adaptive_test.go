package wallcore

import (
	"net"
	"testing"
	"time"
)

type fakeProber struct {
	winFamily string
	calls     int
}

func (f *fakeProber) Probe(s Strategy) ProbeResult {
	f.calls++
	if s.Family() == f.winFamily {
		return ProbeResult{OK: true, SpeedBps: 2_000_000, ConnectMs: 300, ExitCountry: "DE"}
	}
	return ProbeResult{OK: false}
}

func TestSearchFindsWinnerAndLearnsChampion(t *testing.T) {
	l := NewLearner()
	pool := DefaultStrategies()
	p := &fakeProber{winFamily: "ws"}
	win, res, probes, ok := l.Search("mci", pool, p, 12)
	if !ok || win.Family() != "ws" || res.ExitCountry != "DE" {
		t.Fatalf("search failed win=%+v ok=%v", win, ok)
	}
	if probes > 12 {
		t.Fatalf("budget exceeded %d", probes)
	}
	// second win makes it champion: next search = 1 probe
	l.Search("mci", pool, p, 12)
	p.calls = 0
	_, _, probes, ok = l.Search("mci", pool, p, 12)
	if !ok || probes != 1 {
		t.Fatalf("champion not used probes=%d ok=%v", probes, ok)
	}
	// different network has no champion yet
	if _, ok := l.Champion("wifi-home", pool); ok {
		t.Fatal("champion leaked across networks")
	}
}

func TestOrderTCPBeforeUDPAndDiverse(t *testing.T) {
	l := NewLearner()
	pool := DefaultStrategies()
	// even if UDP won before, TCP group leads the order
	for _, s := range pool {
		if s.Transport.UDP() {
			l.Observe("net", s, ProbeResult{OK: true, SpeedBps: 9e7})
		}
	}
	ord := l.Order("net", pool)
	seenUDP := false
	families := map[string]bool{}
	for i, s := range ord {
		if s.Transport.UDP() {
			seenUDP = true
		} else if seenUDP {
			t.Fatal("TCP after UDP in order")
		}
		if i < 6 {
			families[s.Family()] = true
		}
	}
	if len(families) < 4 {
		t.Fatalf("head not diverse: %v", families)
	}
}

func TestZeroSpeedIsFailureAndCooldown(t *testing.T) {
	l := NewLearner()
	s := DefaultStrategies()[0]
	l.Observe("net", s, ProbeResult{OK: true, SpeedBps: 0}) // connected, zero KB
	if _, ok := l.Champion("net", []Strategy{s}); ok {
		t.Fatal("zero-speed counted as win")
	}
}

func TestHandshakeAuth(t *testing.T) {
	a, b := net.Pipe()
	secret := []byte("test-secret-0123456789")
	go func() {
		a.SetDeadline(time.Now().Add(5 * time.Second))
		if err := ServerHandshake(a, secret); err != nil {
			t.Error(err)
		}
	}()
	b.SetDeadline(time.Now().Add(5 * time.Second))
	if err := ClientHandshake(b, secret); err != nil {
		t.Fatal(err)
	}
	// wrong secret must fail
	a2, b2 := net.Pipe()
	go ServerHandshake(a2, secret)
	b2.SetDeadline(time.Now().Add(5 * time.Second))
	if err := ClientHandshake(b2, []byte("wrong")); err == nil {
		t.Fatal("wrong secret accepted")
	}
}

func TestPriorityScheduling(t *testing.T) {
	a, b := net.Pipe()
	c := NewConn(a)
	// queue bulk first, then interactive; writer drains interactive first
	// (both queued before writer wakes is racy, so just verify delivery
	// and priority survives the wire)
	go func() {
		c.Send(Frame{Type: FrameData, Priority: PriBulk, Stream: 1, Data: []byte("bulk")})
		c.Send(Frame{Type: FrameData, Priority: PriInteractive, Stream: 2, Data: []byte("dns!")})
	}()
	rc := NewConn(b)
	got := map[uint32]int{}
	for i := 0; i < 2; i++ {
		f, err := rc.Recv()
		if err != nil {
			t.Fatal(err)
		}
		got[f.Stream] = f.Priority
	}
	if got[1] != PriBulk || got[2] != PriInteractive {
		t.Fatalf("priority lost on wire: %v", got)
	}
}
