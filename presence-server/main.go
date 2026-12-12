// WallWeb presence counter: anonymous online count only.
// Stores hashed install ids in memory with a 90s TTL.
// No name or history is stored or logged. Source IPs are
// hashed in memory only for a per-IP rate cap (90 s), never
// stored raw or logged; the hosting platform may log IPs.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

const ttl = 90 * time.Second
const maxEntries = 100000

var idRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

type entry struct {
	exp   time.Time
	ipKey string
}

type store struct {
	mu   sync.Mutex
	seen map[string]entry
	byIP map[string]int
}

// Per-IP cap: one source may hold at most this many live
// ids, so the count cannot be inflated from one address.
const maxPerIP = 20

func (s *store) prune(now time.Time) {
	for id, e := range s.seen {
		if now.After(e.exp) {
			delete(s.seen, id)
			// The per-IP count tracks LIVE ids only:
			// it used to reset on its own 90 s timer
			// while heartbeats kept the ids alive, so
			// one address could re-add 20 more ids
			// every 90 s without any expiring.
			if s.byIP[e.ipKey] <= 1 {
				delete(s.byIP, e.ipKey)
			} else {
				s.byIP[e.ipKey]--
			}
		}
	}
}

// clientIPKey hashes the real client address. The Go
// server sits behind Caddy on loopback, so RemoteAddr is
// 127.0.0.1:<ephemeral port> for everyone — hashing it
// raw (port included) made every connection a distinct
// "IP" and the per-IP cap never bound. With Caddy's
// trusted_proxies set (see Caddyfile), X-Forwarded-For
// ends with [..., client, ingress]: the second-to-last
// entry is the client the ingress saw, immune to a
// client-spoofed prefix. A single entry is the client
// Caddy saw directly. XFF is trusted ONLY from a
// loopback peer (our own Caddy); a direct peer's header
// is ignored and its address (port stripped) is used.
func clientIPKey(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := host
	if peer := net.ParseIP(host); peer != nil &&
		peer.IsLoopback() {
		parts := strings.Split(
			r.Header.Get("X-Forwarded-For"), ",")
		var valid []string
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if net.ParseIP(p) != nil {
				valid = append(valid, p)
			}
		}
		if len(valid) >= 2 {
			ip = valid[len(valid)-2]
		} else if len(valid) == 1 {
			ip = valid[0]
		}
	}
	sum := sha256.Sum256([]byte(ip))
	return hex.EncodeToString(sum[:8])
}

func main() {
	s := &store{
		seen: map[string]entry{},
		byIP: map[string]int{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/presence", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		now := time.Now()
		var newID string
		if r.Method == http.MethodPost {
			// Read the body BEFORE taking the lock: a slow
			// client must not block every other request.
			body, err := io.ReadAll(io.LimitReader(r.Body, 256))
			if err != nil {
				http.Error(w, `{"error":"bad"}`, 400)
				return
			}
			var req struct {
				ID string `json:"id"`
			}
			if json.Unmarshal(body, &req) != nil || !idRe.MatchString(req.ID) {
				http.Error(w, `{"error":"bad"}`, 400)
				return
			}
			newID = req.ID
		} else if r.Method != http.MethodGet {
			http.Error(w, `{"error":"method"}`, 405)
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		s.prune(now)
		if newID != "" {
			ipKey := clientIPKey(r)
			if e, known := s.seen[newID]; known {
				// Renewal; the same install may move
				// networks (Wi-Fi -> mobile, VPN on/off).
				// Move its slot so neither address keeps
				// a phantom count. A move never inflates
				// the total, so the cap does not block it.
				if e.ipKey != ipKey {
					if s.byIP[e.ipKey] <= 1 {
						delete(s.byIP, e.ipKey)
					} else {
						s.byIP[e.ipKey]--
					}
					s.byIP[ipKey]++
				}
				s.seen[newID] = entry{
					exp: now.Add(ttl), ipKey: ipKey,
				}
			} else if len(s.seen) < maxEntries &&
				s.byIP[ipKey] < maxPerIP {
				s.seen[newID] = entry{
					exp: now.Add(ttl), ipKey: ipKey,
				}
				s.byIP[ipKey]++
			}
		}
		json.NewEncoder(w).Encode(
			map[string]int{"online": len(s.seen)})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	})
	srv := &http.Server{
		Addr:              ":8082",
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
	}
	srv.ListenAndServe()
}
