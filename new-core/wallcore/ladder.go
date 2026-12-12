package wallcore

import (
	"sort"
	"strings"
	"sync"
	"time"
)

// Transport kinds, ordered by Iran evidence 2025-2026:
// TCP/443 TLS camouflage first, UDP only as a bonus (it dies first).
type Kind int

const (
	KindRealityTCP    Kind = iota // VLESS+Reality+Vision style, TCP/443
	KindXHTTP                     // XHTTP / WS+TLS, TCP/443
	KindMASQUEh2                  // MASQUE over HTTP/2, TCP/443
	KindWallCoreTLS               // this core: multiplex over TLS TCP/443
	KindSSTP                      // TCP/443
	KindSoftEther443              // TCP/443
	KindOpenVPNTCP443             // TCP/443
	KindMASQUEh3                  // QUIC/UDP — bonus only
	KindWireGuardUDP              // UDP — bonus only
	KindHysteria2UDP              // UDP — bonus only
)

func (k Kind) UDP() bool { return k >= KindMASQUEh3 }

type Endpoint struct {
	Kind    Kind
	Host    string // domain (SNI) — rotation unit
	IP      string
	Port    int
	Country string
	// measured, not guessed
	RealSpeedBps float64 // real download sample; 0 = untested
	PingMs       int     // secondary only
	Successes    int
	Failures     int
	LastOK       time.Time
}

// Burned memory: IP/SNI/domain that got blocked is skipped and rotated
// away from. In Iran a CDN-fronted domain can burn in <24h; the domain
// and IP reputation matter more than the config itself.
type Burned struct {
	mu    sync.Mutex
	until map[string]time.Time
}

func NewBurned() *Burned { return &Burned{until: map[string]time.Time{}} }

func (b *Burned) Burn(key string, ttl time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.until[strings.ToLower(key)] = time.Now().Add(ttl)
}

func (b *Burned) IsBurned(key string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	t, ok := b.until[strings.ToLower(key)]
	return ok && time.Now().Before(t)
}

// Ladder orders endpoints: TCP/443 group before UDP group always
// (learning never promotes UDP above TCP), inside a group by real
// download speed, then success history, then ping. Burned IP or SNI
// is excluded. Diversity: at most 2 endpoints per IP in the head.
func Ladder(eps []Endpoint, burned *Burned) []Endpoint {
	var out []Endpoint
	for _, e := range eps {
		if burned != nil && (burned.IsBurned(e.IP) || burned.IsBurned(e.Host)) {
			continue
		}
		out = append(out, e)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, c := out[i], out[j]
		if a.Kind.UDP() != c.Kind.UDP() {
			return !a.Kind.UDP() // TCP first
		}
		if a.Kind != c.Kind {
			return a.Kind < c.Kind
		}
		// "connected but zero KB" is throttling: tested-zero sinks
		az, cz := a.RealSpeedBps == 0 && a.Successes > 0, c.RealSpeedBps == 0 && c.Successes > 0
		if az != cz {
			return cz
		}
		if a.RealSpeedBps != c.RealSpeedBps {
			return a.RealSpeedBps > c.RealSpeedBps
		}
		if a.Successes != c.Successes {
			return a.Successes > c.Successes
		}
		if a.PingMs == 0 {
			return false
		}
		if c.PingMs == 0 {
			return true
		}
		return a.PingMs < c.PingMs
	})
	// diversity cap per IP in first 10 tries
	head, tail := []Endpoint{}, []Endpoint{}
	perIP := map[string]int{}
	for _, e := range out {
		if len(head) < 10 && perIP[e.IP] >= 2 {
			tail = append(tail, e)
			continue
		}
		perIP[e.IP]++
		head = append(head, e)
	}
	return append(head, tail...)
}

// Shutdown / whitelist detection: fake DNS answers + UDP dead +
// foreign dead + domestic alive = whitelist mode. The app must say so
// honestly and stop burning battery; manual connect is never blocked.
type NetSignals struct {
	FakeDNS       bool // 10.10.34.x style poisoned answers
	UDPDead       bool
	ForeignDead   bool
	DomesticAlive bool
}

func WhitelistMode(s NetSignals) bool {
	return s.FakeDNS && s.UDPDead && s.ForeignDead && s.DomesticAlive
}

// RecheckInterval: in whitelist mode probe rarely, not constantly.
func RecheckInterval(whitelist bool) time.Duration {
	if whitelist {
		return 15 * time.Minute
	}
	return 30 * time.Second
}
