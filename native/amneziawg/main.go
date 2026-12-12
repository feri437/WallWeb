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

func run(cfg *coreConfig) error {
	addrs := []netip.Addr{netip.MustParseAddr(cfg.addressV4)}
	if cfg.addressV6 != "" {
		addrs = append(addrs, netip.MustParseAddr(cfg.addressV6))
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
	tunDev, tnet, err := netstack.CreateNetTUN(addrs, dns, cfg.mtu)
	if err != nil {
		return fmt.Errorf("netstack: %w", err)
	}
	// Error level only: verbose device logs can carry
	// endpoint detail; our own lines below are the record.
	bind := conn.NewDefaultBind()
	if os.Getenv("WALLWEB_AWG_SIMPLE_BIND") == "1" {
		// Fallback for sendmmsg-less environments
		// (build VM sandbox); Android uses default.
		bind = &simpleBind{}
		log.Printf("using simple UDP bind (no sendmmsg)")
	}
	dev := device.NewDevice(
		tunDev, bind,
		device.NewLogger(device.LogLevelError, ""))
	uapi, err := cfg.uapiConfig(cfg.endpoints[0])
	if err != nil {
		return err
	}
	if err := dev.IpcSet(uapi); err != nil {
		return fmt.Errorf("ipc set: %w", err)
	}
	if err := dev.Up(); err != nil {
		return fmt.Errorf("device up: %w", err)
	}
	defer dev.Close()

	ln, err := net.Listen(
		"tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(cfg.socksPort)))
	if err != nil {
		return fmt.Errorf("socks listen: %w", err)
	}
	log.Printf("socks5 listening 127.0.0.1:%d mtu=%d jc=%d jmin=%d jmax=%d",
		cfg.socksPort, cfg.mtu, cfg.jc, cfg.jmin, cfg.jmax)
	srv := &socksServer{tnet: netstackAdapter{tnet}}
	go func() {
		if err := srv.serve(ln); err != nil {
			log.Printf("socks serve ended: %v", err)
		}
	}()

	rotateEndpoints(cfg, dev, tnet)
	// Settled (or exhausted): keep serving until killed.
	// The app's own HTTPS proof through SOCKS5 is the final
	// gate; a core that never proved stays up only until
	// the app's probe budget kills it.
	select {}
}

// rotateEndpoints tries each endpoint until one both
// handshakes and carries a real HTTPS trace with warp=on.
// A handshake alone is not proof: a refused identity
// handshakes and then blackholes (Aether field evidence).
func rotateEndpoints(cfg *coreConfig, dev *device.Device, tnet *netstack.Net) {
	for i, endpoint := range cfg.endpoints {
		budget := time.Duration(cfg.budgetMs) * time.Millisecond
		if i == 0 {
			budget = time.Duration(cfg.firstBudgetMs) * time.Millisecond
		}
		if i > 0 {
			uapi, err := cfg.endpointUapi(endpoint)
			if err != nil {
				log.Printf("endpoint %s: %v", endpoint, err)
				continue
			}
			if err := dev.IpcSet(uapi); err != nil {
				log.Printf("endpoint %s: ipc set: %v", endpoint, err)
				continue
			}
		}
		started := time.Now()
		loc, ok := proveEndpoint(dev, tnet, budget)
		if ok {
			log.Printf("endpoint %s proven warp=on loc=%s in %dms",
				endpoint, loc, time.Since(started).Milliseconds())
			return
		}
		log.Printf("endpoint %s not proven in %dms",
			endpoint, time.Since(started).Milliseconds())
	}
	log.Printf("no endpoint proven; staying up for app probe/kill")
}

// proveEndpoint waits for a fresh handshake, then runs the
// HTTPS trace through the tunnel. Returns exit country.
func proveEndpoint(
	dev *device.Device, tnet *netstack.Net, budget time.Duration,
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
		if err == nil && warpOn {
			return loc, true
		}
		if err == nil && !warpOn {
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
