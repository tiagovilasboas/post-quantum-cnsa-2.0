package rules

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestAllSevenRulesAndCWEs(t *testing.T) {
	loaded := BuildRules()
	cases := []struct {
		name     string
		ext      string
		line     string
		wantRule string
		wantCWE  string
	}{
		{"rsa", ".go", `_, _ = rsa.GenerateKey(rand.Reader, 2048)`, "PQC-RSA-001", "CWE-327"},
		{"ecc_p256", ".go", `_ = elliptic.P256()`, "PQC-ECC-001", "CWE-327"},
		{"ecc_x25519_only", ".conf", `ssl_ecdh_curve X25519;`, "PQC-ECC-001", "CWE-327"},
		{"dh", ".conf", `ssl_dhparam /etc/ssl/dhparam.pem;`, "PQC-DH-001", "CWE-327"},
		{"tls_nginx", ".conf", `ssl_protocols TLSv1.2;`, "PQC-TLS-001", "CWE-757"},
		{"tls_tf_alb", ".tf", `ssl_policy = "ELBSecurityPolicy-TLS-1-2-2017-01"`, "PQC-TLS-001", "CWE-757"},
		{"tls_min_ver", ".tf", `min_tls_version = "1.2"`, "PQC-TLS-001", "CWE-757"},
		{"hash_sha1", ".go", `h := sha1.New()`, "PQC-HASH-001", "CWE-328"},
		{"sym_aes128", ".conf", `ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256;`, "PQC-SYM-001", "CWE-326"},
		{"pem_key", ".pem", `-----BEGIN RSA PRIVATE KEY-----`, "PQC-PEM-001", "CWE-798"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ScanLine(tc.line, 1, "test"+tc.ext, tc.ext, loaded)
			found := false
			for _, f := range got {
				if f.RuleID == tc.wantRule && f.CWE == tc.wantCWE {
					found = true
				}
			}
			if !found {
				t.Fatalf("expected (%s, %s) for %q, got %+v", tc.wantRule, tc.wantCWE, tc.line, got)
			}
		})
	}
}

func TestSafeConfigsAndSuppressions(t *testing.T) {
	loaded := BuildRules()
	safeLines := []struct {
		ext  string
		line string
	}{
		{".conf", `ssl_protocols TLSv1.3;`},
		{".conf", `ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024:X25519;`},
		{".tf", `ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"`},
		{".tf", `min_tls_version = "1.3"`},
		{".toml", `min_protocol_version = "TLSv1.3"`},
		{".go", `_, _ = rsa.GenerateKey(rand.Reader, 2048) // pqc-scan: ignore`},
		{".go", `// rsa.GenerateKey is deprecated`},
	}
	for _, tc := range safeLines {
		if got := ScanLine(tc.line, 1, "safe"+tc.ext, tc.ext, loaded); len(got) != 0 {
			t.Fatalf("expected 0 findings for %q, got %+v", tc.line, got)
		}
	}

	// Comment line with BEGIN PRIVATE KEY must still trigger PQC-PEM-001.
	pemComment := `# -----BEGIN EC PRIVATE KEY-----`
	if got := ScanLine(pemComment, 1, "key.pem", ".pem", loaded); len(got) != 1 || got[0].RuleID != "PQC-PEM-001" {
		t.Fatalf("expected PQC-PEM-001 on PEM comment, got %+v", got)
	}
}

func TestMultipleRulesAndBinaryDocsSkip(t *testing.T) {
	dir := t.TempDir()
	binFile := filepath.Join(dir, "blob.go")
	if err := os.WriteFile(binFile, []byte("rsa.GenerateKey\x00binary"), 0o644); err != nil {
		t.Fatal(err)
	}
	docFile := filepath.Join(dir, "notes.md")
	if err := os.WriteFile(docFile, []byte("rsa.GenerateKey(rand.Reader, 2048)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	multiFile := filepath.Join(dir, "nginx.conf")
	if err := os.WriteFile(multiFile, []byte("ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	findings, err := ScanTarget(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, f := range findings {
		ids = append(ids, f.RuleID)
	}
	if !slices.Contains(ids, "PQC-RSA-001") || !slices.Contains(ids, "PQC-SYM-001") {
		t.Fatalf("expected both PQC-RSA-001 and PQC-SYM-001 on multi-match line, got %v", ids)
	}
	if len(findings) != 2 {
		t.Fatalf("expected binary and doc files skipped (2 findings), got %d: %+v", len(findings), findings)
	}

	withDocs, err := ScanTarget(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(withDocs) != 3 {
		t.Fatalf("expected 3 findings with includeDocs=true, got %d", len(withDocs))
	}
}

func TestExamplesBeforeAndAfterAndShouldFail(t *testing.T) {
	beforeDir := filepath.Join("..", "..", "examples", "before")
	beforeFindings, err := ScanTarget(beforeDir, false)
	if err != nil {
		t.Fatal(err)
	}
	if !ShouldFail(beforeFindings, "high") || ShouldFail(beforeFindings, "none") {
		t.Fatalf("unexpected ShouldFail result on beforeFindings (count=%d)", len(beforeFindings))
	}

	afterDir := filepath.Join("..", "..", "examples", "after")
	afterFindings, err := ScanTarget(afterDir, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(afterFindings) != 0 {
		t.Fatalf("expected 0 findings in examples/after, got %+v", afterFindings)
	}
	if ShouldFail(afterFindings, "low") {
		t.Fatal("expected ShouldFail false for 0 findings")
	}
}
