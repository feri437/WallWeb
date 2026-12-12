package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
)

// netstackAdapter adapts *netstack.Net to tunnelNet.
type netstackAdapter struct{ n *netstack.Net }

func (a netstackAdapter) DialContextTCPAddrPort(
	ctx context.Context, addr netip.AddrPort,
) (net.Conn, error) {
	return a.n.DialContextTCPAddrPort(ctx, addr)
}

func (a netstackAdapter) DialUDPAddrPort(
	laddr, raddr netip.AddrPort,
) (net.PacketConn, error) {
	return a.n.DialUDPAddrPort(laddr, raddr)
}

func (a netstackAdapter) LookupHost(host string) ([]string, error) {
	return a.n.LookupHost(host)
}

func main() {
	log.SetFlags(0)
	log.SetPrefix("amneziawg: ")
	configPath := flag.String("config", "", "path to core config file")
	flag.Parse()
	if *configPath == "" {
		log.Fatal("missing --config")
	}
	text, err := os.ReadFile(*configPath)
	if err != nil {
		log.Fatalf("read config: %v", err)
	}
	cfg, err := parseConfig(string(text))
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	if err := run(cfg); err != nil {
		log.Fatalf("%v", err)
	}
}

// newTunnelDevice builds one netstack + WireGuard device
// pair. bind=nil picks the platform default (or the
// simple fallback on the build VM).
func newTunnelDevice(
	cfg *coreConfig,
	addressV4, addressV6 string,
	bind conn.Bind,
	uapi string,
) (*device.Device, *netstack.Net, error) {
	addrs := []netip.Addr{netip.MustParseAddr(addressV4)}
	if addressV6 != "" {
		addrs = append(addrs, netip.MustParseAddr(addressV6))
	}
	dns := []netip.Addr{}
	for _, s := range cfg.dnsServers {
		if ip, err := netip.ParseAddr(s); err == nil {
			dns = append(dns, ip)
		}
	}
	if len(dns) == 0 {
		dns = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	}
	tunDev, tnet, err := netstack.CreateNetTUN(
		addrs, dns, cfg.mtu)
	if err != nil {
		return nil, nil, fmt.Errorf("netstack: %w", err)
	}
	if bind == nil {
		// Error level only: verbose device logs can carry
		// endpoint detail; our own lines are the record.
		bind = conn.NewDefaultBind()
		if os.Getenv("WALLWEB_AWG_SIMPLE_BIND") == "1" {
			// Fallback for sendmmsg-less environments
			// (build VM sandbox); Android uses default.
			bind = &simpleBind{}
			log.Printf("using simple UDP bind (no sendmmsg)")
		}
	}
	dev := device.NewDevice(
		tunDev, bind,
		device.NewLogger(device.LogLevelError, ""))
	if err := dev.IpcSet(uapi); err != nil {
		dev.Close()
		return nil, nil, fmt.Errorf("ipc set: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, nil, fmt.Errorf("device up: %w", err)
	}
	return dev, tnet, nil
}

func serveSocks(cfg *coreConfig, tnet *netstack.Net) error {
	ln, err := net.Listen(
		"tcp", net.JoinHostPort(
			"127.0.0.1", strconv.Itoa(cfg.socksPort)))
	if err != nil {
		return fmt.Errorf("socks listen: %w", err)
	}
	log.Printf(
		"socks5 listening 127.0.0.1:%d mtu=%d jc=%d jmin=%d jmax=%d nested=%v scan=%v prove=%s",
		cfg.socksPort, cfg.mtu, cfg.jc, cfg.jmin, cfg.jmax,
		cfg.nested(), cfg.scan, cfg.proveMode)
	srv := &socksServer{tnet: netstackAdapter{tnet}}
	go func() {
		if err := srv.serve(ln); err != nil {
			log.Printf("socks serve ended: %v", err)
		}
	}()
	return nil
}

func run(cfg *coreConfig) error {
	uapi, err := cfg.uapiConfig(cfg.endpoints[0])
	if err != nil {
		return err
	}
	dev, tnet, err := newTunnelDevice(
		cfg, cfg.addressV4, cfg.addressV6, nil, uapi)
	if err != nil {
		return err
	}
	defer dev.Close()

	if cfg.nested() {
		return runNested(cfg, dev, tnet)
	}
	if err := serveSocks(cfg, tnet); err != nil {
		return err
	}
	rotateEndpoints(cfg, dev, tnet, cfg.endpoints,
		cfg.endpointUapi, nil, "outer")
	// Settled (or exhausted): keep serving until killed.
	// The app's own HTTPS proof through SOCKS5 is the final
	// gate; a core that never proved stays up only until
	// the app's probe budget kills it.
	select {}
}

// runNested is WARP-in-WARP: prove the outer tunnel,
// then bring the inner device up over it and prove the
// inner exit. SOCKS5 serves the inner netstack from the
// start (the app proof simply fails until inner is up).
// Exit country is reported, never promised: inner WARP
// may still exit in the same country as the outer.
func runNested(
	cfg *coreConfig, outerDev *device.Device,
	outerNet *netstack.Net,
) error {
	bind := newNestedBind(outerNet)
	if err := bind.rebind(cfg.innerEndpoints[0]); err != nil {
		return fmt.Errorf("nested rebind: %w", err)
	}
	innerUapi, err := cfg.innerUapiConfig(
		cfg.innerEndpoints[0])
	if err != nil {
		return err
	}
	// Inner MTU: outer MTU minus one WireGuard layer
	// (60 B header + junk headroom), floor 576.
	innerCfg := *cfg
	innerCfg.mtu = cfg.mtu - 80
	if innerCfg.mtu < 576 {
		innerCfg.mtu = 576
	}
	innerDev, innerNet, err := newTunnelDevice(
		&innerCfg, cfg.innerAddressV4,
		cfg.innerAddressV6, bind, innerUapi)
	if err != nil {
		return err
	}
	defer innerDev.Close()
	if err := serveSocks(cfg, innerNet); err != nil {
		return err
	}
	// Outer first: scan/rotate until warp=on proven.
	// The inner device handshakes through it meanwhile;
	// its endpoint rotation starts after, so a dead
	// outer does not burn the inner endpoint list.
	outerOk := rotateEndpoints(
		cfg, outerDev, outerNet, cfg.endpoints,
		cfg.endpointUapi, nil, "outer")
	if !outerOk {
		log.Printf("nested: outer not proven; inner left for app probe/kill")
		select {}
	}
	log.Printf("nested: outer proven, rotating inner endpoints")
	rotateEndpoints(
		cfg, innerDev, innerNet, cfg.innerEndpoints,
		cfg.innerEndpointUapi, bind.rebind, "inner")
	select {}
}

// rotateEndpoints tries each endpoint until one both
// handshakes and carries a real HTTPS trace matching the
// prove mode. A handshake alone is not proof: a refused
// identity handshakes and then blackholes (Aether field
// evidence). With scan=1 the order comes from the bounded
// handshake scan instead of config order. onSwitch (nested
// inner) rebinds the UDP socket before each endpoint move.
// Returns true when an endpoint proved.
func rotateEndpoints(
	cfg *coreConfig, dev *device.Device,
	tnet *netstack.Net, endpoints []string,
	endpointUapi func(string) (string, error),
	onSwitch func(string) error,
	hop string,
) bool {
	ordered := endpoints
	if cfg.scan && len(endpoints) > 1 {
		ordered = scanEndpoints(
			cfg, dev, tnet, endpoints, endpointUapi,
			onSwitch)
	}
	for i, endpoint := range ordered {
		budget := time.Duration(cfg.budgetMs) * time.Millisecond
		if i == 0 {
			budget = time.Duration(
				cfg.firstBudgetMs) * time.Millisecond
		}
		if i > 0 || cfg.scan {
			if onSwitch != nil {
				if err := onSwitch(endpoint); err != nil {
					log.Printf(
						"endpoint %s: rebind %v",
						endpoint, err)
					continue
				}
			}
			uapi, err := endpointUapi(endpoint)
			if err != nil {
				log.Printf("endpoint %s: %v", endpoint, err)
				continue
			}
			if err := dev.IpcSet(uapi); err != nil {
				log.Printf(
					"endpoint %s: ipc set: %v",
					endpoint, err)
				continue
			}
		}
		started := time.Now()
		loc, ok := proveEndpoint(cfg, dev, tnet, budget)
		if ok {
			// The Kotlin side parses this exact shape
			// (provenEndpoint) to cache the winner.
			log.Printf(
				"endpoint %s proven warp=on loc=%s hop=%s in %dms",
				endpoint, loc, hop,
				time.Since(started).Milliseconds())
			return true
		}
		log.Printf("endpoint %s not proven in %dms",
			endpoint, time.Since(started).Milliseconds())
	}
	log.Printf("no endpoint proven; staying up for app probe/kill")
	return false
}

// scanEndpoints is the bounded WARP endpoint scan: one
// handshake initiation per endpoint (max 24, enforced in
// config validation), each given a short window to answer,
// ranked by handshake RTT. Data cost is kilobytes and the
// whole scan is capped by scanTotalBudget; endpoints that
// never answer sort last in config order. The trace proof
// still decides — scan only orders the rotation.
const (
	scanPerEndpointMs = 900
	scanTotalBudget   = 20 * time.Second
)

func scanEndpoints(
	cfg *coreConfig, dev *device.Device,
	tnet *netstack.Net, endpoints []string,
	endpointUapi func(string) (string, error),
	onSwitch func(string) error,
) []string {
	deadline := time.Now().Add(scanTotalBudget)
	type scored struct {
		endpoint string
		rttMs    int64 // -1 = no handshake
		index    int
	}
	results := make([]scored, 0, len(endpoints))
	for i, endpoint := range endpoints {
		if time.Now().After(deadline) {
			results = append(results, scored{endpoint, -1, i})
			continue
		}
		if onSwitch != nil {
			if err := onSwitch(endpoint); err != nil {
				results = append(
					results, scored{endpoint, -1, i})
				continue
			}
		}
		uapi, err := endpointUapi(endpoint)
		if err != nil || dev.IpcSet(uapi) != nil {
			results = append(results, scored{endpoint, -1, i})
			continue
		}
		before := lastHandshakeNanos(dev)
		started := time.Now()
		// Kick a handshake initiation through the tunnel
		// dial (queues a packet, device initiates).
		kickHandshake(tnet)
		rtt := int64(-1)
		window := time.Duration(scanPerEndpointMs) *
			time.Millisecond
		if remain := time.Until(deadline); remain < window {
			window = remain
		}
		for time.Since(started) < window {
			if lastHandshakeNanos(dev) > before {
				rtt = time.Since(started).Milliseconds()
				break
			}
			time.Sleep(40 * time.Millisecond)
		}
		results = append(results, scored{endpoint, rtt, i})
	}
	// Answering endpoints first by RTT, then the rest in
	// config order (stable for equal keys).
	for i := 1; i < len(results); i++ {
		for j := i; j > 0; j-- {
			a, b := results[j-1], results[j]
			less := false
			switch {
			case a.rttMs < 0 && b.rttMs >= 0:
				less = true
			case a.rttMs >= 0 && b.rttMs >= 0 &&
				b.rttMs < a.rttMs:
				less = true
			}
			if !less {
				break
			}
			results[j-1], results[j] = b, a
		}
	}
	ordered := make([]string, len(results))
	answered := 0
	for i, r := range results {
		ordered[i] = r.endpoint
		if r.rttMs >= 0 {
			answered++
		}
	}
	best := ""
	if answered > 0 {
		best = ordered[0]
	}
	log.Printf(
		"endpoint scan tried=%d answered=%d best=%s",
		len(endpoints), answered, best)
	return ordered
}

// kickHandshake queues one packet so the device sends a
// handshake initiation to its current endpoint. The dial
// itself is expected to fail/time out on a dead endpoint;
// it runs in the background with a short cap.
func kickHandshake(tnet *netstack.Net) {
	go func() {
		ctx, cancel := context.WithTimeout(
			context.Background(), 2*time.Second)
		defer cancel()
		conn, err := tnet.DialContextTCPAddrPort(
			ctx, netip.MustParseAddrPort("1.1.1.1:443"))
		if err == nil {
			conn.Close()
		}
	}()
}

// lastHandshakeNanos reads the peer's last handshake time
// via UAPI at nanosecond resolution (v0.7.31: whole seconds
// hid same-second handshakes from the endpoint scan);
// 0 when never / unreadable.
func lastHandshakeNanos(dev *device.Device) int64 {
	text, err := dev.IpcGet()
	if err != nil {
		return 0
	}
	var sec, nsec int64
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(
			line, "last_handshake_time_sec="); ok {
			sec, _ = strconv.ParseInt(v, 10, 64)
		}
		if v, ok := strings.CutPrefix(
			line, "last_handshake_time_nsec="); ok {
			nsec, _ = strconv.ParseInt(v, 10, 64)
		}
	}
	return sec*1_000_000_000 + nsec
}

// proveEndpoint waits for a fresh handshake, then runs the
// HTTPS trace through the tunnel. Returns exit country.
// prove_mode=warp: trace must show warp=on. prove_mode=any
// (VPNBook): trace must show a loc (and match expected_loc
// when set) — warp=off is the correct answer there.
func proveEndpoint(
	cfg *coreConfig, dev *device.Device,
	tnet *netstack.Net, budget time.Duration,
) (string, bool) {
	deadline := time.Now().Add(budget)
	// Kick a handshake: a dial attempt queues a packet,
	// which makes the device initiate (with junk first).
	// The trace below is that dial; poll handshake first
	// with a short trace attempt loop instead of sleeping
	// blind: each attempt is bounded and cheap once up.
	for time.Now().Before(deadline) {
		remaining := time.Until(deadline)
		attempt := remaining
		if attempt > 5*time.Second {
			attempt = 5 * time.Second
		}
		loc, warpOn, err := traceOnce(tnet, attempt)
		if err == nil {
			if cfg.proveMode == "any" {
				if loc != "" && loc != "T1" &&
					(cfg.expectedLoc == "" ||
						loc == cfg.expectedLoc) {
					return loc, true
				}
				// Traffic flows but exit is wrong/
				// unknown: do not settle here.
				return loc, false
			}
			if warpOn {
				return loc, true
			}
			// Traffic flows but not via WARP: wrong exit,
			// do not settle on this endpoint.
			return loc, false
		}
		// Brief pause so a dead endpoint does not spin
		// handshake initiations at full rate.
		time.Sleep(250 * time.Millisecond)
	}
	return "", false
}

// traceOnce does one HTTPS GET of the Cloudflare trace
// through the tunnel (IP literal, no DNS; cert verified
// against the one.one.one.one name the 1.1.1.1 cert carries).
func traceOnce(
	tnet *netstack.Net, timeout time.Duration,
) (loc string, warpOn bool, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	raw, err := tnet.DialContextTCPAddrPort(
		ctx, netip.MustParseAddrPort("1.1.1.1:443"))
	if err != nil {
		return "", false, err
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(timeout))
	tlsConn := tls.Client(raw, &tls.Config{
		ServerName: "one.one.one.one",
		MinVersion: tls.VersionTLS12,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return "", false, err
	}
	defer tlsConn.Close()
	req := "GET /cdn-cgi/trace HTTP/1.1\r\n" +
		"Host: one.one.one.one\r\n" +
		"User-Agent: WallWeb-AmneziaWG\r\n" +
		"Connection: close\r\n\r\n"
	if _, err := io.WriteString(tlsConn, req); err != nil {
		return "", false, err
	}
	body, err := io.ReadAll(io.LimitReader(tlsConn, 65536))
	if err != nil {
		return "", false, err
	}
	text := string(body)
	if !strings.Contains(text, "200") {
		return "", false, fmt.Errorf("trace status line missing")
	}
	for _, line := range strings.Split(text, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "loc":
			loc = v
		case "warp":
			warpOn = v == "on" || v == "plus"
		}
	}
	if loc == "" && !warpOn {
		return "", false, fmt.Errorf("trace fields missing")
	}
	return loc, warpOn, nil
}
