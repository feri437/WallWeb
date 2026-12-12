package wallcore

// Adaptive probing engine — original WallWeb design.
//
// WallCore does not assume one transport works everywhere. It keeps
// a space of connection strategies (transport x port x SNI style x
// TLS fingerprint x fragmentation x padding x DNS mode), probes a
// few of them cheaply on the current network, learns which family
// wins per operator/network, and falls back fast when the champion
// dies. Learning is diversity-preserving: the best strategy of each
// family is always kept, so the population never collapses to one
// idea that a filter change can kill overnight.

import (
	"math"
	"math/rand"
	"sort"
	"strings"
	"sync"
	"time"
)

type Transport int

const (
	TrTLS443     Transport = iota // TLS over TCP/443, multiplexed (WallCore native)
	TrTLSAltPort                  // TLS over TCP 8443/2053/2083/2087/2096 (CDN alt ports)
	TrHTTP2                       // HTTP/2-shaped stream over TCP/443
	TrWS                          // WebSocket-shaped stream over TCP/443
	TrQUIC                        // QUIC/UDP — bonus only, dies first in Iran
	TrWireGuard                   // UDP — bonus only
	TrDNS                         // DNS-tunnel emergency mode
)

func (t Transport) UDP() bool { return t == TrQUIC || t == TrWireGuard }

type SNIMode int

const (
	SNIRotate SNIMode = iota // rotating pool of clean domains
	SNIFixed                 // one pinned clean domain
	SNIEmpty                 // no SNI (some filters pass, some kill)
	SNIFront                 // CDN-fronted name
)

type Fingerprint int

const (
	FPChrome Fingerprint = iota
	FPFirefox
	FPSafari
	FPGo // plain Go TLS (last resort)
)

type FragMode int

const (
	FragNone        FragMode = iota
	FragHelloSplit           // split ClientHello across TCP segments
	FragRecordSplit          // split first TLS record
	FragByteDrip             // drip first bytes slowly (last resort)
)

type DNSMode int

const (
	DNSDoH DNSMode = iota
	DNSDoQ
	DNSCrypt
	DNSPlainInTunnel
)

// Strategy is one point in the search space.
type Strategy struct {
	Transport   Transport
	Port        int
	SNI         SNIMode
	Fingerprint Fingerprint
	Frag        FragMode
	Pad         bool // rhythm padding
	Mux         bool // multiplex many streams on one connection
	UDPOverTCP  bool // carry UDP inside TCP when UDP is dead
	DNS         DNSMode
}

// Family groups strategies by their main idea; diversity is kept
// per family.
func (s Strategy) Family() string {
	switch s.Transport {
	case TrTLS443:
		return "tls443"
	case TrTLSAltPort:
		return "tlsalt"
	case TrHTTP2:
		return "h2"
	case TrWS:
		return "ws"
	case TrQUIC:
		return "quic"
	case TrWireGuard:
		return "wg"
	case TrDNS:
		return "dns"
	}
	return "other"
}

func (s Strategy) Key() string {
	return strings.Join([]string{
		s.Family(), itoa(s.Port), itoa(int(s.SNI)), itoa(int(s.Fingerprint)),
		itoa(int(s.Frag)), btoa(s.Pad), btoa(s.Mux), btoa(s.UDPOverTCP), itoa(int(s.DNS)),
	}, "|")
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [12]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

func btoa(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// DefaultStrategies: the starting population, TCP/443 first.
// Alt CDN ports and fragmentation variants are the Iran fallbacks;
// UDP transports are present but never lead.
func DefaultStrategies() []Strategy {
	base := Strategy{Transport: TrTLS443, Port: 443, SNI: SNIRotate, Fingerprint: FPChrome, Frag: FragNone, Pad: true, Mux: true, UDPOverTCP: true, DNS: DNSDoH}
	out := []Strategy{base}
	variants := []Strategy{
		{Transport: TrTLS443, Port: 443, SNI: SNIRotate, Fingerprint: FPChrome, Frag: FragHelloSplit, Pad: true, Mux: true, UDPOverTCP: true, DNS: DNSDoH},
		{Transport: TrTLS443, Port: 443, SNI: SNIFront, Fingerprint: FPChrome, Frag: FragNone, Pad: true, Mux: true, UDPOverTCP: true, DNS: DNSDoH},
		{Transport: TrTLS443, Port: 443, SNI: SNIEmpty, Fingerprint: FPFirefox, Frag: FragRecordSplit, Pad: true, Mux: true, UDPOverTCP: true, DNS: DNSCrypt},
		{Transport: TrHTTP2, Port: 443, SNI: SNIRotate, Fingerprint: FPChrome, Pad: false, Mux: true, UDPOverTCP: true, DNS: DNSDoH},
		{Transport: TrWS, Port: 443, SNI: SNIRotate, Fingerprint: FPChrome, Pad: false, Mux: false, UDPOverTCP: true, DNS: DNSDoH},
		{Transport: TrTLS443, Port: 443, SNI: SNIRotate, Fingerprint: FPSafari, Frag: FragByteDrip, Pad: true, Mux: true, UDPOverTCP: true, DNS: DNSDoQ},
	}
	out = append(out, variants...)
	for _, p := range []int{8443, 2053, 2083, 2087, 2096} {
		s := base
		s.Transport = TrTLSAltPort
		s.Port = p
		out = append(out, s)
	}
	out = append(out,
		Strategy{Transport: TrQUIC, Port: 443, SNI: SNIRotate, Fingerprint: FPChrome, Pad: true, Mux: true, DNS: DNSDoQ},
		Strategy{Transport: TrWireGuard, Port: 51820, SNI: SNIRotate, Fingerprint: FPChrome, DNS: DNSDoH},
		Strategy{Transport: TrDNS, Port: 53, SNI: SNIRotate, Fingerprint: FPChrome, DNS: DNSCrypt},
	)
	return out
}

// ProbeResult is one measured attempt. Speed is real download
// throughput of a short sample; "connected but zero KB" is a
// failure, not a success.
type ProbeResult struct {
	OK          bool
	SpeedBps    float64
	ConnectMs   int
	ExitCountry string
}

// Prober is supplied by the app: it actually tries a strategy
// against a real exit and measures. WallCore owns the search.
type Prober interface {
	Probe(s Strategy) ProbeResult
}

type record struct {
	strategy Strategy
	wins     float64 // decayed
	losses   float64
	speed    float64 // EMA of real speed
	lastWin  time.Time
	coolTill time.Time
}

// Learner keeps per-network memory. Network key is operator/SSID
// hash supplied by the app; memory never leaves the device.
type Learner struct {
	mu      sync.Mutex
	byNet   map[string]map[string]*record
	rnd     *rand.Rand
	nowFunc func() time.Time
}

func NewLearner() *Learner {
	return &Learner{
		byNet:   map[string]map[string]*record{},
		rnd:     rand.New(rand.NewSource(time.Now().UnixNano())),
		nowFunc: time.Now,
	}
}

const decayHalfLife = 7 * 24 * time.Hour

func (l *Learner) rec(net string, s Strategy) *record {
	m := l.byNet[net]
	if m == nil {
		m = map[string]*record{}
		l.byNet[net] = m
	}
	r := m[s.Key()]
	if r == nil {
		r = &record{strategy: s}
		m[s.Key()] = r
	}
	return r
}

// Observe feeds a real result (probe or live traffic) into memory.
func (l *Learner) Observe(net string, s Strategy, res ProbeResult) {
	l.mu.Lock()
	defer l.mu.Unlock()
	r := l.rec(net, s)
	now := l.nowFunc()
	if res.OK && res.SpeedBps > 0 {
		r.wins++
		r.lastWin = now
		if r.speed == 0 {
			r.speed = res.SpeedBps
		} else {
			r.speed = 0.7*r.speed + 0.3*res.SpeedBps
		}
		r.coolTill = time.Time{}
	} else {
		r.losses++
		// fast fallback: a fresh failure cools the strategy down
		// briefly instead of retrying it in a loop
		r.coolTill = now.Add(2 * time.Minute)
	}
}

// score: Thompson-style sample from win/loss history, scaled by
// real speed. Untested strategies get an optimistic prior so the
// search explores; UDP never outranks TCP on a network where UDP
// has recently died (handled by caller ordering groups).
func (l *Learner) score(r *record) float64 {
	a, b := 1+r.wins, 1+r.losses
	// Beta sample via gamma approximation (Marsaglia-Tsang lite):
	x := gammaSample(l.rnd, a)
	y := gammaSample(l.rnd, b)
	theta := x / (x + y)
	speedFactor := 1.0
	if r.speed > 0 {
		speedFactor = 1 + math.Log10(1+r.speed/1024)/4
	}
	return theta * speedFactor
}

func gammaSample(rnd *rand.Rand, shape float64) float64 {
	if shape < 1 {
		return gammaSample(rnd, shape+1) * math.Pow(rnd.Float64(), 1/shape)
	}
	d := shape - 1.0/3.0
	c := 1 / math.Sqrt(9*d)
	for {
		x := rnd.NormFloat64()
		v := 1 + c*x
		if v <= 0 {
			continue
		}
		v = v * v * v
		u := rnd.Float64()
		if u < 1-0.0331*x*x*x*x || math.Log(u) < 0.5*x*x+d*(1-v+math.Log(v)) {
			return d * v
		}
	}
}

// Order ranks strategies for a network: champion first when fresh,
// otherwise a diverse probe order (best of each family interleaved),
// TCP group always before UDP group, cooled-down strategies last.
func (l *Learner) Order(net string, pool []Strategy) []Strategy {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.nowFunc()
	type scored struct {
		s     Strategy
		score float64
		cool  bool
	}
	var tcp, udp []scored
	for _, s := range pool {
		r := l.rec(net, s)
		sc := scored{s: s, score: l.score(r), cool: now.Before(r.coolTill)}
		if s.Transport.UDP() {
			udp = append(udp, sc)
		} else {
			tcp = append(tcp, sc)
		}
	}
	sortGroup := func(g []scored) []Strategy {
		sort.SliceStable(g, func(i, j int) bool {
			if g[i].cool != g[j].cool {
				return !g[i].cool
			}
			return g[i].score > g[j].score
		})
		// diversity: first pass one per family, then the rest
		seen := map[string]bool{}
		var head, tail []Strategy
		for _, sc := range g {
			if !seen[sc.s.Family()] {
				seen[sc.s.Family()] = true
				head = append(head, sc.s)
			} else {
				tail = append(tail, sc.s)
			}
		}
		return append(head, tail...)
	}
	return append(sortGroup(tcp), sortGroup(udp)...)
}

// Champion returns the fresh proven winner for a network, if any:
// won within 6h with no recent loss streak. Then the app connects
// directly with no search at all.
func (l *Learner) Champion(net string, pool []Strategy) (Strategy, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.nowFunc()
	var best *record
	for _, s := range pool {
		r := l.rec(net, s)
		if r.wins >= 2 && now.Sub(r.lastWin) < 6*time.Hour && now.After(r.coolTill) {
			if best == nil || r.speed > best.speed {
				best = r
			}
		}
	}
	if best == nil {
		return Strategy{}, false
	}
	return best.strategy, true
}

// Search probes in order until one works or the probe budget is
// spent. Budget is hard: searching must never burn the battery or
// look like a port scan. Returns the winner and how many probes ran.
func (l *Learner) Search(net string, pool []Strategy, prober Prober, budget int) (Strategy, ProbeResult, int, bool) {
	if budget <= 0 {
		budget = 12
	}
	if champ, ok := l.Champion(net, pool); ok {
		res := prober.Probe(champ)
		l.Observe(net, champ, res)
		if res.OK && res.SpeedBps > 0 {
			return champ, res, 1, true
		}
		// champion died: fall through to diverse search same call
	}
	probes := 0
	for _, s := range l.Order(net, pool) {
		if probes >= budget {
			break
		}
		probes++
		res := prober.Probe(s)
		l.Observe(net, s, res)
		if res.OK && res.SpeedBps > 0 {
			return s, res, probes, true
		}
	}
	return Strategy{}, ProbeResult{}, probes, false
}

// Forget wipes all learning (settings "clear memory").
func (l *Learner) Forget() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.byNet = map[string]map[string]*record{}
}
