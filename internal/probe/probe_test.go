package probe

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestProbeHybridTLS13Loopback(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			curveX25519MLKEM768,
			tls.X25519,
		},
	}
	srv.StartTLS()
	defer srv.Close()

	target := strings.TrimPrefix(srv.URL, "https://")
	res := probeWithConfig(target, 5*time.Second, true)
	if res.Error != "" {
		t.Fatalf("unexpected probe error: %s", res.Error)
	}
	if res.TLSVersion != "TLSv1.3" {
		t.Fatalf("expected TLSv1.3, got %q", res.TLSVersion)
	}
	if !res.PQCKexNegotiated || res.KeyExchangeGroup != "X25519MLKEM768" {
		t.Fatalf("expected X25519MLKEM768 PQC KEX, got group=%q pqc=%v", res.KeyExchangeGroup, res.PQCKexNegotiated)
	}
	if res.CertPublicKey == "" || res.CertSignatureAlg == "" || res.CertQuantumSafe {
		t.Fatalf("unexpected cert metadata: %+v", res)
	}
	if !strings.Contains(FormatText(res), "PASS (hybrid PQC active)") {
		t.Fatalf("unexpected FormatText output: %s", FormatText(res))
	}
}

func TestProbeClassicalTLS12Loopback(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		MinVersion:       tls.VersionTLS12,
		MaxVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.CurveP256},
	}
	srv.StartTLS()
	defer srv.Close()

	target := strings.TrimPrefix(srv.URL, "https://")
	res := probeWithConfig(target, 5*time.Second, true)
	if res.Error != "" {
		t.Fatalf("unexpected probe error: %s", res.Error)
	}
	if res.TLSVersion != "TLSv1.2" {
		t.Fatalf("expected TLSv1.2, got %q", res.TLSVersion)
	}
	if res.PQCKexNegotiated || res.CNSA20Cipher {
		t.Fatalf("expected non-PQC and non-CNSA2.0 cipher on TLS 1.2, got %+v", res)
	}
	if !strings.Contains(FormatText(res), "WARN (no hybrid PQC group negotiated)") {
		t.Fatalf("unexpected FormatText output: %s", FormatText(res))
	}
}

func TestProbeInvalidAndClosedTargets(t *testing.T) {
	bad := Probe("", time.Second)
	if bad.Error == "" {
		t.Fatal("expected error for empty target")
	}
	if !strings.Contains(FormatText(bad), "ERROR (") {
		t.Fatalf("expected ERROR in FormatText, got %s", FormatText(bad))
	}

	closed := Probe("127.0.0.1:1", 500*time.Millisecond)
	if closed.Error == "" {
		t.Fatal("expected error for closed port")
	}
}
