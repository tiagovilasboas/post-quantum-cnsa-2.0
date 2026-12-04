package rules

import (
	"os"
	"path/filepath"
	"testing"
)

func TestScanTargetRespectsPQCIgnore(t *testing.T) {
	dir := t.TempDir()
	mustWrite := func(rel, content string) {
		t.Helper()
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	mustWrite(".pqcignore", "# ignore fixtures and mock files\ntestdata/\n*.mock.py\nlegacy/skip.go\n")
	mustWrite("testdata/legacy.py", `JWT_ALG = "RS256"`+"\n")
	mustWrite("auth.mock.py", `JWT_ALG = "RS256"`+"\n")
	mustWrite("legacy/skip.go", `MinVersion: tls.VersionTLS12`+"\n")
	mustWrite("app/signer.py", `JWT_ALG = "RS256"`+"\n")

	findings, err := ScanTarget(dir, false)
	if err != nil {
		t.Fatalf("ScanTarget failed: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding after .pqcignore, got %d: %+v", len(findings), findings)
	}
	if findings[0].FilePath != "app/signer.py" {
		t.Fatalf("expected finding in app/signer.py, got %s", findings[0].FilePath)
	}
}
