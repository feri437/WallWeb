// wallcore-client: local SOCKS5 -> WallCore tunnel -> foreign exit.
// Usage: wallcore-client -server host:443 -sni domain -socks 127.0.0.1:1080
package main

import (
	"crypto/tls"
	"flag"
	"log"
	"net"
	"os"

	"wallweb/new-core/wallcore"
)

func main() {
	server := flag.String("server", "", "exit server host:port")
	sni := flag.String("sni", "", "TLS SNI (rotation domain)")
	socks := flag.String("socks", "127.0.0.1:1080", "local SOCKS5 listen")
	plain := flag.Bool("plain", false, "plain TCP (local testing only)")
	secret := flag.String("secret-env", "WALLCORE_SECRET", "env var holding shared secret")
	flag.Parse()
	var raw net.Conn
	var err error
	if *plain {
		raw, err = net.Dial("tcp", *server)
	} else {
		raw, err = tls.Dial("tcp", *server, &tls.Config{
			ServerName: *sni,
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"h2", "http/1.1"},
		})
	}
	if err != nil {
		log.Fatal(err)
	}
	if err := wallcore.ClientHandshake(raw, []byte(os.Getenv(*secret))); err != nil {
		log.Fatal(err)
	}
	c := wallcore.NewConn(raw)
	c.Pad = true
	cl := wallcore.NewClient(c)
	ln, err := net.Listen("tcp", *socks)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("wallcore SOCKS5 on %s via %s", *socks, *server)
	log.Fatal(cl.ServeSOCKS5(ln))
}
