// Package probe inspects live TLS endpoints for hybrid post-quantum key exchange
// and CNSA 2.0 cipher/certificate readiness using native Go crypto/tls.
package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	curveSecP256r1MLKEM768  = tls.CurveID(4587)
	curveX25519MLKEM768     = tls.CurveID(4588)
	curveSecP384r1MLKEM1024 = tls.CurveID(4589)
	curveMLKEM1024          = tls.CurveID(514)
)

// Result holds the observed TLS handshake and leaf certificate properties.
type Result struct {
	Host             string `json:"host"`
	Port             int    `json:"port"`
	TLSVersion       string `json:"tls_version"`
	CipherSuite      string `json:"cipher_suite"`
	CNSA20Cipher     bool   `json:"cnsa_2_0_cipher"`
	KeyExchangeGroup string `json:"key_exchange_group"`
	PQCKexNegotiated bool   `json:"pqc_kex_negotiated"`
	CertSignatureAlg string `json:"cert_signature_alg"`
	CertPublicKey    string `json:"cert_public_key"`
	CertQuantumSafe  bool   `json:"cert_quantum_safe"`
	Error            string `json:"error,omitempty"`
}

// Probe connects to target (host or host:port) and verifies certificates.
func Probe(target string, timeout time.Duration) Result {
	return probeWithConfig(target, timeout, false)
}

func probeWithConfig(target string, timeout time.Duration, insecure bool) Result {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	host, port, err := parseHostPort(target)
	if err != nil {
		return Result{Host: target, Error: err.Error()}
	}
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: insecure, //nolint:gosec // only true in internal loopback unit tests
		CurvePreferences: []tls.CurveID{
			curveX25519MLKEM768,
			curveSecP384r1MLKEM1024,
			curveSecP256r1MLKEM768,
			curveMLKEM1024,
			tls.X25519,
			tls.CurveP256,
			tls.CurveP384,
		},
	}
	if net.ParseIP(host) == nil {
		cfg.ServerName = host
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: timeout},
		Config:    cfg,
	}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return Result{Host: host, Port: port, Error: err.Error()}
	}
	defer conn.Close()

	cs := conn.(*tls.Conn).ConnectionState()
	kexName, pqcKex := curveInfo(cs.CurveID)
	res := Result{
		Host:             host,
		Port:             port,
		TLSVersion:       tlsVersionName(cs.Version),
		CipherSuite:      tls.CipherSuiteName(cs.CipherSuite),
		CNSA20Cipher:     cs.CipherSuite == tls.TLS_AES_256_GCM_SHA384,
		KeyExchangeGroup: kexName,
		PQCKexNegotiated: pqcKex,
	}
	if len(cs.PeerCertificates) > 0 {
		res.CertSignatureAlg, res.CertPublicKey, res.CertQuantumSafe = certInfo(cs.PeerCertificates[0])
	}
	return res
}

func parseHostPort(raw string) (string, int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", 0, fmt.Errorf("empty target")
	}
	if host, portStr, err := net.SplitHostPort(trimmed); err == nil {
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return "", 0, fmt.Errorf("invalid port %q", portStr)
		}
		return host, port, nil
	}
	host := strings.TrimPrefix(strings.TrimSuffix(trimmed, "]"), "[")
	return host, 443, nil
}

func tlsVersionName(ver uint16) string {
	switch ver {
	case tls.VersionTLS13:
		return "TLSv1.3"
	case tls.VersionTLS12:
		return "TLSv1.2"
	case tls.VersionTLS11:
		return "TLSv1.1"
	case tls.VersionTLS10:
		return "TLSv1.0"
	default:
		return tls.VersionName(ver)
	}
}

func curveInfo(id tls.CurveID) (string, bool) {
	switch id {
	case curveX25519MLKEM768:
		return "X25519MLKEM768", true
	case curveSecP256r1MLKEM768:
		return "SecP256r1MLKEM768", true
	case curveSecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024", true
	case curveMLKEM1024:
		return "MLKEM1024", true
	case tls.X25519:
		return "X25519", false
	case tls.CurveP256:
		return "P-256", false
	case tls.CurveP384:
		return "P-384", false
	case tls.CurveP521:
		return "P-521", false
	case 0:
		return "none", false
	default:
		return id.String(), false
	}
}

func certInfo(cert *x509.Certificate) (string, string, bool) {
	sigAlg := cert.SignatureAlgorithm.String()
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return sigAlg, fmt.Sprintf("RSA-%d", pub.N.BitLen()), false
	case *ecdsa.PublicKey:
		return sigAlg, fmt.Sprintf("ECDSA %s", pub.Curve.Params().Name), false
	case ed25519.PublicKey:
		return sigAlg, "Ed25519", false
	default:
		if cert.PublicKeyAlgorithm == x509.DSA {
			return sigAlg, "DSA", false
		}
		return sigAlg, cert.PublicKeyAlgorithm.String(), false
	}
}

// FormatText renders a probe Result as a human-readable summary.
func FormatText(res Result) string {
	status := "PASS (hybrid PQC active)"
	if !res.PQCKexNegotiated {
		status = "WARN (no hybrid PQC group negotiated)"
	}
	if res.Error != "" {
		status = fmt.Sprintf("ERROR (%s)", res.Error)
	}
	return fmt.Sprintf(
		"Target: %s:%d\n"+
			"TLS Version: %s\n"+
			"Cipher Suite: %s (cnsa_2_0=%t)\n"+
			"Key Exchange Group: %s (pqc_kex=%t)\n"+
			"Leaf Certificate: %s / %s (quantum_safe=%t)\n"+
			"Status: %s\n",
		res.Host, res.Port,
		res.TLSVersion,
		res.CipherSuite, res.CNSA20Cipher,
		res.KeyExchangeGroup, res.PQCKexNegotiated,
		res.CertSignatureAlg, res.CertPublicKey, res.CertQuantumSafe,
		status,
	)
}
