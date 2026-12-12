package wallcore

// Original WallCore session handshake: the server sends a random
// nonce inside the TLS connection, the client answers with
// HMAC-SHA256(sharedSecret, nonce || clientNonce), the server
// verifies in constant time and replies with its own HMAC so the
// client also knows it reached the real exit. No secret ever
// crosses the wire; a replayed answer fails on the next nonce.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"time"
)

const handshakeTimeout = 10 * time.Second

func mac(secret, a, b []byte) []byte {
	h := hmac.New(sha256.New, secret)
	h.Write(a)
	h.Write(b)
	return h.Sum(nil)
}

// ServerHandshake runs on the exit side before ServeConn.
func ServerHandshake(rw io.ReadWriter, secret []byte) error {
	if len(secret) == 0 {
		return nil // trusted-peer prototype mode, documented
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	if _, err := rw.Write(nonce); err != nil {
		return err
	}
	reply := make([]byte, 32+32)
	if _, err := io.ReadFull(rw, reply); err != nil {
		return err
	}
	clientNonce, got := reply[:32], reply[32:]
	if !hmac.Equal(got, mac(secret, nonce, clientNonce)) {
		return errors.New("wallcore: bad client proof")
	}
	_, err := rw.Write(mac(secret, clientNonce, nonce))
	return err
}

// ClientHandshake runs on the app side right after TLS dial.
func ClientHandshake(rw io.ReadWriter, secret []byte) error {
	if len(secret) == 0 {
		return nil
	}
	nonce := make([]byte, 32)
	if _, err := io.ReadFull(rw, nonce); err != nil {
		return err
	}
	clientNonce := make([]byte, 32)
	if _, err := rand.Read(clientNonce); err != nil {
		return err
	}
	out := append(append([]byte{}, clientNonce...), mac(secret, nonce, clientNonce)...)
	if _, err := rw.Write(out); err != nil {
		return err
	}
	got := make([]byte, 32)
	if _, err := io.ReadFull(rw, got); err != nil {
		return err
	}
	if !hmac.Equal(got, mac(secret, clientNonce, nonce)) {
		return errors.New("wallcore: bad server proof")
	}
	return nil
}
