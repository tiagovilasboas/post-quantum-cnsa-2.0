package cbom

import (
	"strings"
	"testing"

	"github.com/tiagovilasboas/post-quantum-cnsa-2.0/internal/rules"
)

func TestDiffBytesTracksMigrationAndRegressions(t *testing.T) {
	baseFindings := []rules.Finding{
		{RuleID: "PQC-RSA-001", Algorithm: "RSA", FilePath: "auth.py", Line: 10, CNSA20Target: "ML-DSA-87", HNDLImpact: "high"},
		{RuleID: "PQC-TLS-001", Algorithm: "TLS-1.2-or-older", FilePath: "nginx.conf", Line: 4, CNSA20Target: "TLS 1.3", HNDLImpact: "critical"},
	}
	currFindings := []rules.Finding{
		{RuleID: "PQC-RSA-001", Algorithm: "RSA", FilePath: "auth.py", Line: 10, CNSA20Target: "ML-DSA-87", HNDLImpact: "high"},
		{RuleID: "PQC-RSA-001", Algorithm: "RSA", FilePath: "billing.py", Line: 22, CNSA20Target: "ML-DSA-87", HNDLImpact: "high"},
	}

	baseJSON, err := BuildCBOM(baseFindings, "repo")
	if err != nil {
		t.Fatal(err)
	}
	currJSON, err := BuildCBOM(currFindings, "repo")
	if err != nil {
		t.Fatal(err)
	}

	report, err := DiffBytes(baseJSON, currJSON)
	if err != nil {
		t.Fatalf("DiffBytes failed: %v", err)
	}
	if report.BaselineTotal != 2 || report.CurrentTotal != 2 {
		t.Fatalf("unexpected totals: %+v", report)
	}
	if report.ResolvedCount != 1 || report.AddedCount != 1 || report.RemainingCount != 1 {
		t.Fatalf("unexpected diff counts: %+v", report)
	}
	if report.Resolved[0].Location != "nginx.conf" {
		t.Fatalf("expected nginx.conf resolved, got %+v", report.Resolved)
	}
	if report.Added[0].Location != "billing.py" {
		t.Fatalf("expected billing.py added, got %+v", report.Added)
	}

	text := FormatDiffText(report)
	if !strings.Contains(text, "Resolved: 1 | Added: 1 | Remaining: 1") {
		t.Fatalf("unexpected formatted text:\n%s", text)
	}
}
