package validate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func createValidFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, rel := range requiredFiles {
		if err := os.WriteFile(filepath.Join(root, rel), []byte("ok\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	skillDir := filepath.Join(root, "skills", "pqc-inventory")
	if err := os.MkdirAll(skillDir, 0o755); err != nil {
		t.Fatal(err)
	}
	skillContent := "---\nname: pqc-inventory\ndescription: >\n  Inventory cryptography across repositories.\n---\n\n# Body\n"
	if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte(skillContent), 0o644); err != nil {
		t.Fatal(err)
	}
	goDir := filepath.Join(root, "internal", "sample")
	if err := os.MkdirAll(goDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(goDir, "sample.go"), []byte("package sample\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestRunValidFixture(t *testing.T) {
	root := createValidFixture(t)
	if errs := Run(root); len(errs) != 0 {
		t.Fatalf("expected 0 validation errors, got %v", errs)
	}
}

func TestRunDetectsMissingDocsBadSkillAndOversizedGo(t *testing.T) {
	root := createValidFixture(t)
	_ = os.Remove(filepath.Join(root, "action.yml"))

	badSkill := filepath.Join(root, "skills", "pqc-inventory", "SKILL.md")
	if err := os.WriteFile(badSkill, []byte("---\nname: wrong-name\ndescription: ok\n---\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	bigGo := strings.Repeat("// line\n", 301)
	if err := os.WriteFile(filepath.Join(root, "internal", "sample", "sample.go"), []byte(bigGo), 0o644); err != nil {
		t.Fatal(err)
	}

	errs := Run(root)
	joined := strings.Join(errs, "\n")
	for _, want := range []string{"action.yml", "wrong-name", "301 lines > limit 300"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected error containing %q, got:\n%s", want, joined)
		}
	}
}
