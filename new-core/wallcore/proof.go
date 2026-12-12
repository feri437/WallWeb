package wallcore

// Exit proof: a location counts only when traffic through the
// tunnel really exits in the claimed country.

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// ProveExit fetches Cloudflare trace through the tunnel and
// returns the observed loc= country.
func ProveExit(cl *Client) (string, error) {
	raw, err := cl.Dial("www.cloudflare.com:443")
	if err != nil {
		return "", err
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(20 * time.Second))
	tc := tls.Client(raw, &tls.Config{ServerName: "www.cloudflare.com", MinVersion: tls.VersionTLS12})
	if err := tc.Handshake(); err != nil {
		return "", err
	}
	fmt.Fprintf(tc, "GET /cdn-cgi/trace HTTP/1.1\r\nHost: www.cloudflare.com\r\nConnection: close\r\n\r\n")
	body, err := io.ReadAll(io.LimitReader(tc, 8192))
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(body), "\n") {
		if strings.HasPrefix(line, "loc=") {
			loc := strings.TrimSpace(line[4:])
			if len(loc) == 2 {
				return loc, nil
			}
		}
	}
	return "", errors.New("wallcore: no loc in trace")
}

// MarkProven promotes a location only on matching proof.
func MarkProven(l Location, observedLoc, date string) (Location, error) {
	if observedLoc != l.Country {
		return l, fmt.Errorf("wallcore: exit proof mismatch claimed %s observed %s", l.Country, observedLoc)
	}
	l.Tier = TierProven
	l.ProvenExit = observedLoc
	l.ProvenAt = date
	return l, nil
}
