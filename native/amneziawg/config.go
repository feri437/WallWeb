// WallWeb AmneziaWG-over-WARP core: obfuscated WireGuard
// (amneziawg-go, MIT) to Cloudflare WARP, exposed as a local
// SOCKS5 listener so it plugs into the same TUN -> Tun2Socks
// -> SOCKS5 flow as the Aether core. The server side is stock
// WARP, so only client-side junk packets (Jc/Jmin/Jmax) may
// obfuscate: S1/S2 stay 0 and H1..H4 keep the standard
// message types 1..4, otherwise Cloudflare would not
// understand the handshake (the combination proven by
// ByeByeRKN-style WARP clients).
package main

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// coreConfig is the file the Kotlin side writes before exec.
// Plain key=value lines; keys never appear in logs.
type coreConfig struct {
	privateKeyB64  string
	peerPublicB64  string
	addressV4      string
	addressV6      string
	endpoints      []string // host:port, tried in order
	jc, jmin, jmax int
	mtu            int
	socksPort      int
	dnsServers     []string
	// Per-endpoint budgets (ms). First endpoint is usually
	// the last proven one, so it gets the longer leash.
	firstBudgetMs int
	budgetMs      int
}

func parseConfig(text string) (*coreConfig, error) {
	cfg := &coreConfig{
		mtu:           1280,
		socksPort:     1819,
		firstBudgetMs: 9000,
		budgetMs:      6000,
	}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("bad config line %q", line)
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		var err error
		switch key {
		case "private_key":
			cfg.privateKeyB64 = value
		case "peer_public_key":
			cfg.peerPublicB64 = value
		case "address_v4":
			cfg.addressV4 = value
		case "address_v6":
			cfg.addressV6 = value
		case "endpoint":
			if _, _, err := net.SplitHostPort(value); err != nil {
				return nil, fmt.Errorf("bad endpoint %q", value)
			}
			cfg.endpoints = append(cfg.endpoints, value)
		case "jc":
			cfg.jc, err = strconv.Atoi(value)
		case "jmin":
			cfg.jmin, err = strconv.Atoi(value)
		case "jmax":
			cfg.jmax, err = strconv.Atoi(value)
		case "mtu":
			cfg.mtu, err = strconv.Atoi(value)
		case "socks_port":
			cfg.socksPort, err = strconv.Atoi(value)
		case "dns":
			for _, s := range strings.Split(value, ",") {
				if s = strings.TrimSpace(s); s != "" {
					cfg.dnsServers = append(cfg.dnsServers, s)
				}
			}
		case "first_budget_ms":
			cfg.firstBudgetMs, err = strconv.Atoi(value)
		case "budget_ms":
			cfg.budgetMs, err = strconv.Atoi(value)
		default:
			return nil, fmt.Errorf("unknown config key %q", key)
		}
		if err != nil {
			return nil, fmt.Errorf("bad %s value %q", key, value)
		}
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (c *coreConfig) validate() error {
	if _, err := keyHex(c.privateKeyB64); err != nil {
		return fmt.Errorf("private_key: %w", err)
	}
	if _, err := keyHex(c.peerPublicB64); err != nil {
		return fmt.Errorf("peer_public_key: %w", err)
	}
	// Family-checked addresses (cores audit PART A):
	// ParseAddr alone accepted a v6 address_v4 (and
	// vice versa), which netstack then mis-routed.
	if a, err := netip.ParseAddr(c.addressV4); err != nil ||
		!a.Is4() {
		return fmt.Errorf("address_v4: not an IPv4 literal")
	}
	if c.addressV6 != "" {
		if a, err := netip.ParseAddr(c.addressV6); err != nil ||
			!a.Is6() {
			return fmt.Errorf("address_v6: not an IPv6 literal")
		}
	}
	if len(c.endpoints) == 0 {
		return fmt.Errorf("no endpoints")
	}
	// Endpoints must be IP literals (cores audit
	// PART A): a hostname endpoint would be resolved
	// by the system resolver at device-up — a DNS leak
	// and a filter dependency the Kotlin side never
	// intends (it only writes literals).
	for _, ep := range c.endpoints {
		ap, err := netip.ParseAddrPort(ep)
		if err != nil || ap.Port() == 0 {
			return fmt.Errorf(
				"endpoint %q: not an IP:port literal", ep)
		}
	}
	// DNS servers must be IP literals too; invalid ones
	// were silently dropped in run(), silently swapping
	// the user's chosen resolver for 1.1.1.1.
	for _, d := range c.dnsServers {
		if _, err := netip.ParseAddr(d); err != nil {
			return fmt.Errorf("dns %q: not an IP literal", d)
		}
	}
	// Junk bounds: amneziawg-go rejects junk over 1280 bytes;
	// keep the proven WARP range (Jc 3..6, sizes 40..128).
	if c.jc < 0 || c.jc > 16 {
		return fmt.Errorf("jc out of range: %d", c.jc)
	}
	if c.jc > 0 && (c.jmin < 1 || c.jmax < c.jmin || c.jmax > 1280) {
		return fmt.Errorf("jmin/jmax out of range: %d/%d", c.jmin, c.jmax)
	}
	if c.mtu < 576 || c.mtu > 1420 {
		return fmt.Errorf("mtu out of range: %d", c.mtu)
	}
	if c.socksPort < 1 || c.socksPort > 65535 {
		return fmt.Errorf("socks_port out of range: %d", c.socksPort)
	}
	if c.firstBudgetMs < 1000 || c.budgetMs < 1000 {
		return fmt.Errorf("endpoint budgets too small")
	}
	if c.firstBudgetMs > 120000 || c.budgetMs > 120000 {
		return fmt.Errorf("endpoint budgets too large")
	}
	return nil
}

// keyHex converts a base64 WireGuard key to the hex form the
// UAPI (IpcSet) expects.
func keyHex(b64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", err
	}
	if len(raw) != 32 {
		return "", fmt.Errorf("key is %d bytes, want 32", len(raw))
	}
	return hex.EncodeToString(raw), nil
}

// uapiConfig renders the IpcSet string for one endpoint.
// S1/S2/H1..H4 are pinned to the stock-WireGuard values:
// only junk packets obfuscate against a WARP server.
func (c *coreConfig) uapiConfig(endpoint string) (string, error) {
	priv, err := keyHex(c.privateKeyB64)
	if err != nil {
		return "", err
	}
	peer, err := keyHex(c.peerPublicB64)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", priv)
	fmt.Fprintf(&b, "jc=%d\njmin=%d\njmax=%d\n", c.jc, c.jmin, c.jmax)
	b.WriteString("s1=0\ns2=0\nh1=1\nh2=2\nh3=3\nh4=4\n")
	fmt.Fprintf(&b, "public_key=%s\n", peer)
	b.WriteString("allowed_ip=0.0.0.0/0\nallowed_ip=::/0\n")
	fmt.Fprintf(&b, "endpoint=%s\n", endpoint)
	b.WriteString("persistent_keepalive_interval=25\n")
	return b.String(), nil
}

// endpointUapi renders the peer update that moves the tunnel
// to another endpoint without rebuilding the device.
func (c *coreConfig) endpointUapi(endpoint string) (string, error) {
	peer, err := keyHex(c.peerPublicB64)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf(
		"public_key=%s\nendpoint=%s\npersistent_keepalive_interval=25\n",
		peer, endpoint), nil
}
