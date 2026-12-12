// WallWeb AmneziaWG-over-WARP core: obfuscated WireGuard
// (amneziawg-go, MIT) to Cloudflare WARP, exposed as a local
// SOCKS5 listener so it plugs into the same TUN -> Tun2Socks
// -> SOCKS5 flow as the Aether core. The server side is stock
// WARP (or a stock VPNBook WireGuard server), so only
// CLIENT-side obfuscation may run: junk packets
// (Jc/Jmin/Jmax) plus the AmneziaWG 3.1 client-side params
// in peerUapi (content padding inside the encrypted
// payload, randomized rekey/keepalive timers, keepalive
// interval range). S1..S4 stay 0 and H1..H4 keep the
// standard message types 1..4, otherwise Cloudflare would
// not understand the handshake (the combination proven by
// ByeByeRKN-style WARP clients).
//
// Binary source is already protocol 3.1: go.mod pins
// amneziawg-go v3.1.20261116 and tools-build-amneziawg.sh
// pins commit 1015ffbe (v3.1.20261116-2). The remaining
// 3.1 features are SERVER-side per upstream README and
// cannot run against a stock peer: S3/S4 padding, H1..H4
// ranges, HeaderProtectionKey (also needs S1..S4 >= 12),
// RandomTrailers (both sides must enable). Deferred
// until a peer we control exists; see
// docs/amneziawg-3.1-2026-12-12.md.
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
//
// Modes (2026-12-12 round 2):
//   - plain: one WireGuard peer (WARP or VPNBook), SOCKS5
//     on its netstack. proveMode "warp" requires warp=on
//     in the trace; "any" (VPNBook) requires a real trace
//     with a loc, optionally matching expectedLoc.
//   - scan=1: bounded endpoint scan first — handshake-RTT
//     ranking over at most maxScanEndpoints endpoints,
//     then trace-proof the best. Tiny data: one handshake
//     initiation per endpoint, no trace per endpoint.
//   - nested (inner_* present): WARP-in-WARP. The outer
//     peer carries only the inner peer's UDP; SOCKS5 sits
//     on the inner netstack. Two device registrations,
//     exit country is whatever the inner WARP gives —
//     proven by trace, never promised foreign.
type coreConfig struct {
	privateKeyB64  string
	peerPublicB64  string
	presharedB64   string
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
	proveMode     string // "warp" (default) | "any"
	expectedLoc   string // optional 2-letter exit country
	scan          bool
	// Inner peer for WARP-in-WARP; empty = not nested.
	innerPrivateB64 string
	innerPeerB64    string
	innerAddressV4  string
	innerAddressV6  string
	innerEndpoints  []string
}

func (c *coreConfig) nested() bool {
	return c.innerPrivateB64 != ""
}

func parseConfig(text string) (*coreConfig, error) {
	cfg := &coreConfig{
		mtu:           1280,
		socksPort:     1819,
		firstBudgetMs: 9000,
		budgetMs:      6000,
		proveMode:     "warp",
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
		case "preshared_key":
			cfg.presharedB64 = value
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
		case "prove_mode":
			cfg.proveMode = value
		case "expected_loc":
			cfg.expectedLoc = strings.ToUpper(value)
		case "scan":
			cfg.scan = value == "1" || value == "true"
		case "inner_private_key":
			cfg.innerPrivateB64 = value
		case "inner_peer_public_key":
			cfg.innerPeerB64 = value
		case "inner_address_v4":
			cfg.innerAddressV4 = value
		case "inner_address_v6":
			cfg.innerAddressV6 = value
		case "inner_endpoint":
			if _, _, err := net.SplitHostPort(value); err != nil {
				return nil, fmt.Errorf(
					"bad inner_endpoint %q", value)
			}
			cfg.innerEndpoints = append(
				cfg.innerEndpoints, value)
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
	if c.proveMode != "warp" && c.proveMode != "any" {
		return fmt.Errorf("prove_mode %q unknown", c.proveMode)
	}
	if c.expectedLoc != "" &&
		(len(c.expectedLoc) != 2 ||
			c.expectedLoc[0] < 'A' || c.expectedLoc[0] > 'Z' ||
			c.expectedLoc[1] < 'A' || c.expectedLoc[1] > 'Z') {
		return fmt.Errorf("expected_loc %q not a country code",
			c.expectedLoc)
	}
	if c.presharedB64 != "" {
		if _, err := keyHex(c.presharedB64); err != nil {
			return fmt.Errorf("preshared_key: %w", err)
		}
	}
	// Bounded scan (battery/data cap): the Kotlin side
	// sends at most this many endpoints; more is a bug,
	// not a bigger scan.
	if c.scan && len(c.endpoints) > maxScanEndpoints {
		return fmt.Errorf(
			"scan endpoints %d over cap %d",
			len(c.endpoints), maxScanEndpoints)
	}
	if c.nested() {
		if _, err := keyHex(c.innerPrivateB64); err != nil {
			return fmt.Errorf("inner_private_key: %w", err)
		}
		if _, err := keyHex(c.innerPeerB64); err != nil {
			return fmt.Errorf(
				"inner_peer_public_key: %w", err)
		}
		if a, err := netip.ParseAddr(c.innerAddressV4); err != nil ||
			!a.Is4() {
			return fmt.Errorf(
				"inner_address_v4: not an IPv4 literal")
		}
		if c.innerAddressV6 != "" {
			if a, err := netip.ParseAddr(
				c.innerAddressV6); err != nil || !a.Is6() {
				return fmt.Errorf(
					"inner_address_v6: not an IPv6 literal")
			}
		}
		if len(c.innerEndpoints) == 0 {
			return fmt.Errorf("nested: no inner endpoints")
		}
		if len(c.innerEndpoints) > maxScanEndpoints {
			return fmt.Errorf(
				"inner endpoints %d over cap %d",
				len(c.innerEndpoints), maxScanEndpoints)
		}
		for _, ep := range c.innerEndpoints {
			ap, err := netip.ParseAddrPort(ep)
			if err != nil || ap.Port() == 0 {
				return fmt.Errorf(
					"inner_endpoint %q: not an IP:port literal",
					ep)
			}
		}
		// Nested exit is inner WARP: warp proof only.
		if c.proveMode != "warp" {
			return fmt.Errorf(
				"nested requires prove_mode=warp")
		}
	} else if len(c.innerEndpoints) > 0 ||
		c.innerPeerB64 != "" || c.innerAddressV4 != "" {
		return fmt.Errorf("inner_* without inner_private_key")
	}
	return nil
}

// maxScanEndpoints caps one endpoint scan (and the inner
// endpoint list): 24 handshakes is seconds and kilobytes;
// hundreds would be a battery/data drain on mobile.
const maxScanEndpoints = 24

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
// only junk packets obfuscate against a stock server
// (WARP or VPNBook).
func (c *coreConfig) uapiConfig(endpoint string) (string, error) {
	return c.peerUapi(
		c.privateKeyB64, c.peerPublicB64, c.presharedB64,
		endpoint)
}

// innerUapiConfig is uapiConfig for the nested inner peer
// (no preshared key on WARP; same junk obfuscation).
func (c *coreConfig) innerUapiConfig(
	endpoint string,
) (string, error) {
	return c.peerUapi(
		c.innerPrivateB64, c.innerPeerB64, "", endpoint)
}

func (c *coreConfig) peerUapi(
	privateB64, peerB64, presharedB64, endpoint string,
) (string, error) {
	priv, err := keyHex(privateB64)
	if err != nil {
		return "", err
	}
	peer, err := keyHex(peerB64)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", priv)
	fmt.Fprintf(&b, "jc=%d\njmin=%d\njmax=%d\n", c.jc, c.jmin, c.jmax)
	b.WriteString("s1=0\ns2=0\nh1=1\nh2=2\nh3=3\nh4=4\n")
	// AmneziaWG 3.1 CLIENT-side params (upstream README
	// labels these client-side; the stock peer needs no
	// matching config):
	//  - content_padding_addition: random 8..32 zero
	//    bytes inside the ENCRYPTED transport payload.
	//    WireGuard receivers read the IP total length
	//    and ignore trailing padding (stock WG already
	//    pads to 16), so packet sizes stop being an
	//    exact fingerprint. Bounded by the core's UDP
	//    window, never fragments.
	//  - rekey_after_time / keepalive_timeout ranges:
	//    handshake/keepalive timers stop ticking at the
	//    stock 120 s / 10 s constants.
	b.WriteString("content_padding_addition=8-32\n")
	b.WriteString("rekey_after_time=105-135\n")
	b.WriteString("keepalive_timeout=8-12\n")
	fmt.Fprintf(&b, "public_key=%s\n", peer)
	if presharedB64 != "" {
		psk, err := keyHex(presharedB64)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "preshared_key=%s\n", psk)
	}
	b.WriteString("allowed_ip=0.0.0.0/0\nallowed_ip=::/0\n")
	fmt.Fprintf(&b, "endpoint=%s\n", endpoint)
	// 22..28 s range (3.1): same ~25 s NAT/battery
	// cadence, no fixed-interval fingerprint.
	b.WriteString("persistent_keepalive_interval=22-28\n")
	return b.String(), nil
}

// endpointUapi renders the peer update that moves the tunnel
// to another endpoint. v0.7.31: the peer is REMOVED and
// re-added, not just re-pointed — a bare endpoint change
// keeps the old session/keypair, so the new server drops
// our data and no fresh handshake is initiated until the
// ~15 s timer, far beyond scan/prove budgets. Remove+re-add
// forces a fresh initiation to the new endpoint.
func (c *coreConfig) endpointUapi(endpoint string) (string, error) {
	return peerResetUapi(c.peerPublicB64, c.presharedB64, endpoint)
}

func (c *coreConfig) innerEndpointUapi(
	endpoint string,
) (string, error) {
	return peerResetUapi(c.innerPeerB64, "", endpoint)
}

func peerResetUapi(
	peerB64, presharedB64, endpoint string,
) (string, error) {
	peer, err := keyHex(peerB64)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "public_key=%s\nremove=true\n", peer)
	fmt.Fprintf(&b, "public_key=%s\n", peer)
	if presharedB64 != "" {
		psk, err := keyHex(presharedB64)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "preshared_key=%s\n", psk)
	}
	b.WriteString("replace_allowed_ips=true\n")
	b.WriteString("allowed_ip=0.0.0.0/0\nallowed_ip=::/0\n")
	fmt.Fprintf(&b, "endpoint=%s\n", endpoint)
	// 22..28 s range (3.1): same ~25 s NAT/battery
	// cadence, no fixed-interval fingerprint.
	b.WriteString("persistent_keepalive_interval=22-28\n")
	return b.String(), nil
}
