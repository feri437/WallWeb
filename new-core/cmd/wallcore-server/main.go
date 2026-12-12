// wallcore-server: exit side for a free foreign server.
// Usage: wallcore-server -listen :443 -cert cert.pem -key key.pem
// Without cert/key it serves plain TCP (local testing only).
package main

import (
	"crypto/tls"
	"flag"
	"log"
	"net"
	"net/http"
	"os"

	"wallweb/new-core/wallcore"
)

func main() {
	listen := flag.String("listen", ":443", "listen address")
	cert := flag.String("cert", "", "TLS cert file")
	key := flag.String("key", "", "TLS key file")
	secret := flag.String("secret-env", "WALLCORE_SECRET", "env var holding shared secret")
	httpAddr := flag.String("http", "", "serve WS upgrade on this addr (behind Caddy /wallcore)")
	flag.Parse()
	if *httpAddr != "" {
		secret := []byte(os.Getenv(*secret))
		if len(secret) == 0 {
			log.Fatal("secret env required in http mode")
		}
		mux := http.NewServeMux()
		mux.Handle("/wallcore", wallcore.WSHandler(secret))
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
		log.Printf("wallcore-server http on %s", *httpAddr)
		log.Fatal(http.ListenAndServe(*httpAddr, mux))
	}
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
