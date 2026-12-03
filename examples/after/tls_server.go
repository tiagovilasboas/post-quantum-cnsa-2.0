package main

import (
	"crypto/tls"
	"log"
)

func hybridPostQuantumTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.X25519,
		},
	}
}

func main() {
	_ = hybridPostQuantumTLSConfig()
	log.Println("TLS 1.3 with X25519MLKEM768 hybrid key exchange enabled")
}
