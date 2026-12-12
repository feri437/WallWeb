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
	"net/http"
	"regexp"
	"sync"
	"time"
)

const ttl = 90 * time.Second
const maxEntries = 100000

var idRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

type store struct {
	mu    sync.Mutex
	seen  map[string]time.Time
	byIP  map[string]int
	ipExp map[string]time.Time
}

// Per-IP cap: one source may hold at most this many live
// ids, so the count cannot be inflated from one address.
const maxPerIP = 20

func (s *store) prune(now time.Time) {
	for id, exp := range s.seen {
		if now.After(exp) {
			delete(s.seen, id)
		}
	}
	for ip, exp := range s.ipExp {
		if now.After(exp) {
			delete(s.ipExp, ip)
			delete(s.byIP, ip)
		}
	}
}

func main() {
	s := &store{
		seen:  map[string]time.Time{},
		byIP:  map[string]int{},
		ipExp: map[string]time.Time{},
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
			ipHash := sha256.Sum256([]byte(r.RemoteAddr))
			ipKey := hex.EncodeToString(ipHash[:8])
			_, known := s.seen[newID]
			if known {
				s.seen[newID] = now.Add(ttl)
			} else if len(s.seen) < maxEntries &&
				s.byIP[ipKey] < maxPerIP {
				s.seen[newID] = now.Add(ttl)
				s.byIP[ipKey]++
				s.ipExp[ipKey] = now.Add(ttl)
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
