package cbom

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/tiagovilasboas/post-quantum-cnsa-2.0/internal/rules"
)

func sampleFindings() []rules.Finding {
	return []rules.Finding{
		{
			RuleID:       "PQC-RSA-001",
			CWE:          "CWE-327",
			Title:        "Quantum-vulnerable RSA key or signature usage",
			Severity:     "high",
			Algorithm:    "RSA",
			FilePath:     "tls_server.go",
			Line:         19,
			Snippet:      "rsa.GenerateKey(rand.Reader, 2048)",
			CNSA20Target: "ML-KEM-1024 (FIPS 203) / ML-DSA-87 (FIPS 204)",
			HNDLImpact:   "high - encrypted traffic or tokens can be decrypted retroactively",
			Remediation:  "Migrate to ML-KEM-1024 and ML-DSA-87.",
		},
		{
			RuleID:       "PQC-TLS-001",
			CWE:          "CWE-757",
			Title:        "Legacy TLS protocol (< TLS 1.3)",
			Severity:     "critical",
			Algorithm:    "TLS-1.2-or-older",
			FilePath:     "terraform-alb.tf",
			Line:         5,
			Snippet:      `ssl_policy = "ELBSecurityPolicy-TLS-1-2-2017-01"`,
			CNSA20Target: "TLS 1.3 with X25519MLKEM768",
			HNDLImpact:   "critical - TLS 1.2 cannot negotiate ML-KEM hybrid groups",
			Remediation:  "Enforce TLS 1.3 minimum.",
		},
	}
}

func TestBuildCBOM(t *testing.T) {
	raw, err := BuildCBOM(sampleFindings(), "demo-repo")
	if err != nil {
		t.Fatalf("BuildCBOM failed: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if parsed["bomFormat"] != "CycloneDX" || parsed["specVersion"] != "1.6" {
		t.Fatalf("unexpected CycloneDX header: %v", parsed)
	}
	serial, _ := parsed["serialNumber"].(string)
	if !strings.HasPrefix(serial, "urn:uuid:") {
		t.Fatalf("unexpected serialNumber: %q", serial)
	}
	comps, _ := parsed["components"].([]any)
	if len(comps) != 2 {
		t.Fatalf("expected 2 components, got %d", len(comps))
	}
	first := comps[0].(map[string]any)
	if first["type"] != "cryptographic-asset" {
		t.Fatalf("expected cryptographic-asset type, got %v", first["type"])
	}
	cryptoProps := first["cryptoProperties"].(map[string]any)
	if cryptoProps["assetType"] != "algorithm" {
		t.Fatalf("expected algorithm assetType, got %v", cryptoProps["assetType"])
	}
}

func TestBuildSARIF(t *testing.T) {
	raw, err := BuildSARIF(sampleFindings())
	if err != nil {
		t.Fatalf("BuildSARIF failed: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if parsed["version"] != "2.1.0" {
		t.Fatalf("expected SARIF 2.1.0, got %v", parsed["version"])
	}
	runs := parsed["runs"].([]any)
	run0 := runs[0].(map[string]any)
	results := run0["results"].([]any)
	if len(results) != 2 {
		t.Fatalf("expected 2 SARIF results, got %d", len(results))
	}
	tool := run0["tool"].(map[string]any)["driver"].(map[string]any)
	driverRules := tool["rules"].([]any)
	if len(driverRules) != 2 {
		t.Fatalf("expected 2 driver rules, got %d", len(driverRules))
	}
}

func TestEmptyOutputsProduceEmptyArrays(t *testing.T) {
	cbomRaw, err := BuildCBOM(nil, "empty")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(cbomRaw), `"components": []`) {
		t.Fatalf("expected empty components array, got %s", string(cbomRaw))
	}
	sarifRaw, err := BuildSARIF(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sarifRaw), `"results": []`) {
		t.Fatalf("expected empty results array, got %s", string(sarifRaw))
	}
}
