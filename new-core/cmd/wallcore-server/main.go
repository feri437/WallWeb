// wallcore-server: exit side for a free foreign server.
// Usage: wallcore-server -listen :443 -cert cert.pem -key key.pem
// Without cert/key it serves plain TCP (local testing only).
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
	listen := flag.String("listen", ":443", "listen address")
	cert := flag.String("cert", "", "TLS cert file")
	key := flag.String("key", "", "TLS key file")
	secret := flag.String("secret-env", "WALLCORE_SECRET", "env var holding shared secret")
	flag.Parse()
	var ln net.Listener
	var err error
	if *cert != "" {
		c, e := tls.LoadX509KeyPair(*cert, *key)
		if e != nil {
			log.Fatal(e)
		}
		ln, err = tls.Listen("tcp", *listen, &tls.Config{
			Certificates: []tls.Certificate{c},
			MinVersion:   tls.VersionTLS12,
			NextProtos:   []string{"h2", "http/1.1"},
		})
	} else {
		ln, err = net.Listen("tcp", *listen)
	}
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("wallcore-server on %s", *listen)
	for {
		s, err := ln.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go func(s net.Conn) {
			if err := wallcore.ServerHandshake(s, []byte(os.Getenv(*secret))); err == nil {
				wallcore.ServeConn(wallcore.NewConn(s))
			}
		}(s)
	}
}
