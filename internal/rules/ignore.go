package rules

import (
	"bufio"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// IgnoreMatcher evaluates gitignore-style patterns loaded from a .pqcignore file.
type IgnoreMatcher struct {
	patterns []ignorePattern
}

type ignorePattern struct {
	raw     string
	dirOnly bool
	hasPath bool
}

// LoadIgnoreFile reads .pqcignore from root if present. Missing files return an empty matcher.
func LoadIgnoreFile(root string) *IgnoreMatcher {
	f, err := os.Open(filepath.Join(root, ".pqcignore"))
	if err != nil {
		return &IgnoreMatcher{}
	}
	defer f.Close()

	var patterns []ignorePattern
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		dirOnly := strings.HasSuffix(line, "/")
		clean := strings.TrimPrefix(strings.TrimSuffix(line, "/"), "/")
		if clean == "" {
			continue
		}
		patterns = append(patterns, ignorePattern{
			raw:     clean,
			dirOnly: dirOnly,
			hasPath: strings.Contains(clean, "/"),
		})
	}
	return &IgnoreMatcher{patterns: patterns}
}

// Match reports whether a slash-separated path relative to the scan root should be ignored.
func (m *IgnoreMatcher) Match(relSlash string, isDir bool) bool {
	if m == nil || len(m.patterns) == 0 {
		return false
	}
	relSlash = strings.TrimPrefix(relSlash, "./")
	if relSlash == "" || relSlash == "." {
		return false
	}
	base := path.Base(relSlash)
	for _, p := range m.patterns {
		if p.dirOnly && !isDir {
			if relSlash == p.raw || strings.HasPrefix(relSlash, p.raw+"/") {
				return true
			}
			continue
		}
		if p.hasPath {
			if matched, _ := path.Match(p.raw, relSlash); matched {
				return true
			}
			if strings.HasPrefix(relSlash, p.raw+"/") {
				return true
			}
			continue
		}
		if matched, _ := path.Match(p.raw, base); matched {
			return true
		}
		if matched, _ := path.Match(p.raw, relSlash); matched {
			return true
		}
	}
	return false
}
