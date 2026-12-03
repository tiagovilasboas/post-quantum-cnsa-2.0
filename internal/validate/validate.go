// Package validate verifies repository documentation, Agent Skills frontmatter,
// and Go source file-size constraints.
package validate

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	maxGoLines   = 300
	maxDescChars = 1024
)

var frontmatterRe = regexp.MustCompile(`(?s)\A---\s*\r?\n(.*?)\r?\n---\s*\r?\n`)

var requiredFiles = []string{
	"README.md",
	"README.pt-BR.md",
	"AGENTS.md",
	"LICENSE",
	"SECURITY.md",
	"action.yml",
	"llms.txt",
}

// Run checks required docs, skills frontmatter, and Go file-size limits under repoRoot.
func Run(repoRoot string) []string {
	var errors []string
	errors = append(errors, validateRequiredFiles(repoRoot)...)
	errors = append(errors, validateSkills(repoRoot)...)
	errors = append(errors, validateGoLineLimits(repoRoot)...)
	return errors
}

func validateRequiredFiles(repoRoot string) []string {
	var errors []string
	for _, rel := range requiredFiles {
		info, err := os.Stat(filepath.Join(repoRoot, rel))
		if err != nil || info.IsDir() {
			errors = append(errors, fmt.Sprintf("Missing required file: %s", rel))
		}
	}
	return errors
}

func validateSkills(repoRoot string) []string {
	skillsDir := filepath.Join(repoRoot, "skills")
	entries, err := os.ReadDir(skillsDir)
	if err != nil {
		return []string{"Missing skills/ directory"}
	}
	var errors []string
	foundDir := false
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		foundDir = true
		skillFile := filepath.Join(skillsDir, entry.Name(), "SKILL.md")
		rel := filepath.ToSlash(filepath.Join("skills", entry.Name(), "SKILL.md"))
		raw, err := os.ReadFile(skillFile)
		if err != nil {
			errors = append(errors, fmt.Sprintf("Missing %s", rel))
			continue
		}
		name, desc := parseFrontmatter(string(raw))
		if name != entry.Name() {
			errors = append(errors, fmt.Sprintf("%s: frontmatter name %q != folder %q", rel, name, entry.Name()))
		}
		descLen := utf8.RuneCountInString(desc)
		if descLen == 0 {
			errors = append(errors, fmt.Sprintf("%s: missing description", rel))
		} else if descLen > maxDescChars {
			errors = append(errors, fmt.Sprintf("%s: description exceeds %d chars (%d)", rel, maxDescChars, descLen))
		}
	}
	if !foundDir {
		return []string{"No skill folders found under skills/"}
	}
	return errors
}

func parseFrontmatter(text string) (string, string) {
	m := frontmatterRe.FindStringSubmatch(text)
	if len(m) < 2 {
		return "", ""
	}
	var name string
	var descParts []string
	inDesc := false
	for _, line := range strings.Split(strings.ReplaceAll(m[1], "\r\n", "\n"), "\n") {
		switch {
		case strings.HasPrefix(line, "name:"):
			inDesc = false
			val := strings.TrimSpace(strings.TrimPrefix(line, "name:"))
			name = strings.Trim(val, `"'`)
		case strings.HasPrefix(line, "description:"):
			raw := strings.TrimSpace(strings.TrimPrefix(line, "description:"))
			inDesc = raw == ">" || raw == "|" || raw == ">-" || raw == "|-"
			if !inDesc {
				descParts = append(descParts, strings.Trim(raw, `"'`))
			}
		case inDesc && (strings.HasPrefix(line, "  ") || strings.TrimSpace(line) == ""):
			if trimmed := strings.TrimSpace(line); trimmed != "" {
				descParts = append(descParts, trimmed)
			}
		default:
			inDesc = false
		}
	}
	return name, strings.TrimSpace(strings.Join(descParts, " "))
}

func validateGoLineLimits(repoRoot string) []string {
	var errors []string
	for _, folder := range []string{"cmd", "internal"} {
		base := filepath.Join(repoRoot, folder)
		if _, err := os.Stat(base); err != nil {
			continue
		}
		_ = filepath.WalkDir(base, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil || d.IsDir() || !strings.HasSuffix(d.Name(), ".go") {
				return nil
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return nil
			}
			trimmed := strings.TrimRight(string(raw), "\r\n")
			lines := 0
			if trimmed != "" {
				lines = strings.Count(trimmed, "\n") + 1
			}
			if lines > maxGoLines {
				rel, _ := filepath.Rel(repoRoot, path)
				errors = append(errors, fmt.Sprintf("%s: %d lines > limit %d", filepath.ToSlash(rel), lines, maxGoLines))
			}
			return nil
		})
	}
	return errors
}
