package rules

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const selfModulePath = "github.com/tiagovilasboas/post-quantum-cnsa-2.0"

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true,
	".venv": true, "venv": true, "__pycache__": true,
	"dist": true, "build": true, "bin": true, "art": true,
}

var docExts = map[string]bool{".md": true, ".txt": true, ".rst": true}

var severityRank = map[string]int{
	"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4,
}

// ScanTarget walks a file or directory and returns all deterministic findings.
func ScanTarget(target string, includeDocs bool) ([]Finding, error) {
	info, err := os.Stat(target)
	if err != nil {
		return nil, err
	}
	loadedRules := BuildRules()
	if !info.IsDir() {
		return ScanFile(target, filepath.Base(target), loadedRules)
	}
	files, err := collectFiles(target, includeDocs)
	if err != nil {
		return nil, err
	}
	var findings []Finding
	for _, path := range files {
		rel, err := filepath.Rel(target, path)
		if err != nil {
			rel = path
		}
		found, err := ScanFile(path, filepath.ToSlash(rel), loadedRules)
		if err != nil {
			continue
		}
		findings = append(findings, found...)
	}
	return findings, nil
}

// ScanFile scans a single text file line by line and returns matching findings.
func ScanFile(path, displayPath string, rules []Rule) ([]Finding, error) {
	if isBinaryFile(path) {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	ext := strings.ToLower(filepath.Ext(path))
	var findings []Finding
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		findings = append(findings, ScanLine(scanner.Text(), lineNum, displayPath, ext, rules)...)
	}
	return findings, scanner.Err()
}

// ShouldFail reports whether any finding meets or exceeds the failOn threshold.
func ShouldFail(findings []Finding, failOn string) bool {
	threshold := severityRank[strings.ToLower(failOn)]
	if threshold == 0 {
		return false
	}
	for _, f := range findings {
		if severityRank[strings.ToLower(f.Severity)] >= threshold {
			return true
		}
	}
	return false
}

// FormatText renders findings into a human-readable report.
func FormatText(findings []Finding, target string) string {
	if len(findings) == 0 {
		return fmt.Sprintf("PASS: 0 quantum-vulnerable patterns found in %s\n", target)
	}
	counts := map[string]int{}
	for _, f := range findings {
		counts[f.Severity]++
	}
	var summary []string
	for _, sev := range []string{"critical", "high", "medium", "low"} {
		if counts[sev] > 0 {
			summary = append(summary, fmt.Sprintf("%s=%d", sev, counts[sev]))
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "PQC/CNSA 2.0 Scan: %d finding(s) in %s\n", len(findings), target)
	fmt.Fprintf(&b, "Summary: %s\n\n", strings.Join(summary, ", "))
	for _, item := range findings {
		fmt.Fprintf(&b, "[%s] %s %s:%d (%s) -> %s\n",
			strings.ToUpper(item.Severity), item.RuleID, item.FilePath, item.Line, item.Algorithm, item.CNSA20Target)
		fmt.Fprintf(&b, "  code: %s\n", item.Snippet)
	}
	return b.String()
}

func collectFiles(root string, includeDocs bool) ([]string, error) {
	inSelfRepo := isSelfRepoRoot(root)
	ignore := LoadIgnoreFile(root)
	var files []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		rel, relErr := filepath.Rel(root, path)
		relSlash := filepath.ToSlash(rel)
		if d.IsDir() {
			if path != root && (skipDirs[d.Name()] || (relErr == nil && ignore.Match(relSlash, true))) {
				return filepath.SkipDir
			}
			return nil
		}
		if relErr == nil && ignore.Match(relSlash, false) {
			return nil
		}
		if !includeDocs && docExts[strings.ToLower(filepath.Ext(d.Name()))] {
			return nil
		}
		if inSelfRepo && isSelfSensorPath(path) {
			return nil
		}
		files = append(files, path)
		return nil
	})
	return files, err
}

func isBinaryFile(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return true
	}
	defer f.Close()
	buf := make([]byte, 8192)
	n, err := f.Read(buf)
	if err != nil && err != io.EOF {
		return true
	}
	return bytes.IndexByte(buf[:n], 0) >= 0
}

func isSelfRepoRoot(root string) bool {
	abs, err := filepath.Abs(root)
	if err != nil {
		return false
	}
	for dir := abs; ; dir = filepath.Dir(dir) {
		data, err := os.ReadFile(filepath.Join(dir, "go.mod"))
		if err == nil {
			return strings.Contains(string(data), selfModulePath)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false
		}
	}
}

func isSelfSensorPath(path string) bool {
	slash := filepath.ToSlash(path)
	if strings.HasSuffix(slash, "_test.go") {
		return true
	}
	for _, seg := range []string{"/internal/rules/", "/internal/cbom/", "/internal/probe/", "/internal/validate/",
		"internal/rules/", "internal/cbom/", "internal/probe/", "internal/validate/"} {
		if strings.Contains(slash, seg) {
			return true
		}
	}
	return false
}
