// WallWeb presence counter: anonymous online count only.
// Stores hashed install ids in memory with a 90s TTL.
// No IP, name, or history is stored or logged.
package main

import (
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
	mu   sync.Mutex
	seen map[string]time.Time
}

func (s *store) count(now time.Time) int {
	for id, exp := range s.seen {
		if now.After(exp) {
			delete(s.seen, id)
		}
	}
	return len(s.seen)
}

func main() {
	s := &store{seen: map[string]time.Time{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/presence", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		now := time.Now()
		s.mu.Lock()
		defer s.mu.Unlock()
		if r.Method == http.MethodPost {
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
			if _, ok := s.seen[req.ID]; ok || len(s.seen) < maxEntries {
				s.seen[req.ID] = now.Add(ttl)
			}
		} else if r.Method != http.MethodGet {
			http.Error(w, `{"error":"method"}`, 405)
			return
		}
		json.NewEncoder(w).Encode(map[string]int{"online": s.count(now)})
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
