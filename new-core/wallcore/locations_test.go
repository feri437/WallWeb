package wallcore

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCatalogHonest(t *testing.T) {
	cat := Catalog()
	if err := Validate(cat); err != nil {
		t.Fatal(err)
	}
	for _, l := range PickerLocations(cat) {
		if l.ProvenExit != l.Country {
			t.Fatalf("fake picker location %+v", l)
		}
	}
	if _, err := MarkProven(Location{Country: "DE"}, "IR", "2026-12-13"); err == nil {
		t.Fatal("mismatched proof accepted")
	}
	p, err := MarkProven(Location{Country: "DE", Host: "h"}, "DE", "2026-12-13")
	if err != nil || p.Tier != TierProven {
		t.Fatal("matching proof rejected")
	}
	// WallCore is not config-based: catalog may only contain our
	// own exit servers (deployable/proven) and planned targets.
	for _, l := range cat {
		if !OwnProviders[l.Provider] {
			t.Fatalf("borrowed/config location in catalog %+v", l)
		}
		if l.Tier == TierPlanned && (l.Host != "" || l.ProvenExit != "") {
			t.Fatalf("planned target claims an exit %+v", l)
		}
	}
	// A config/other-method provider must be rejected outright.
	if err := Validate([]Location{{Country: "JP", Provider: "V2Ray configs", Tier: TierDeployable}}); err == nil {
		t.Fatal("config-based location accepted")
	}
	if err := Validate([]Location{{Country: "US", Provider: "VPN Gate", Tier: TierDeployable}}); err == nil {
		t.Fatal("borrowed location accepted")
	}
}

func TestWSRoundTrip(t *testing.T) {
	secret := []byte("test-secret")
	srv := httptest.NewServer(WSHandler(secret))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	// plain-HTTP variant of DialWS handshake against test server:
	// reuse wsConn framing directly over TCP.
	raw, err := dialPlainWS(host, "/wallcore")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if err := ClientHandshake(raw, secret); err != nil {
		t.Fatal(err)
	}
	cl := NewClient(NewConn(raw))
	echo, err := startEcho()
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	c, err := cl.Dial(echo.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("ping-wallcore"))
	buf := make([]byte, 64)
	n, err := c.Read(buf)
	if err != nil || string(buf[:n]) != "ping-wallcore" {
		t.Fatalf("echo failed %q %v", buf[:n], err)
	}
	var _ = http.MethodGet
}

func startEcho() (net.Listener, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go io.Copy(c, c)
		}
	}()
	return ln, nil
}
