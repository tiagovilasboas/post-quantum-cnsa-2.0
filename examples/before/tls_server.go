package main

import (
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"log"
)

func legacyTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.CurveP256, tls.X25519},
	}
}

func legacyKeyMaterial() {
	_, _ = rsa.GenerateKey(rand.Reader, 2048)
	_ = elliptic.P256()
	log.Println("legacy classical TLS configuration initialized")
}
