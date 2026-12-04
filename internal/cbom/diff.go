package cbom

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

// OccurrenceRef uniquely identifies one cryptographic occurrence inside a CBOM.
type OccurrenceRef struct {
	Algorithm string `json:"algorithm"`
	Location  string `json:"location"`
	Line      int    `json:"line"`
}

// DiffReport summarizes migration progress between a baseline CBOM and a current CBOM.
type DiffReport struct {
	BaselinePath   string          `json:"baseline_path"`
	CurrentPath    string          `json:"current_path"`
	BaselineTotal  int             `json:"baseline_total"`
	CurrentTotal   int             `json:"current_total"`
	ResolvedCount  int             `json:"resolved_count"`
	AddedCount     int             `json:"added_count"`
	RemainingCount int             `json:"remaining_count"`
	Resolved       []OccurrenceRef `json:"resolved"`
	Added          []OccurrenceRef `json:"added"`
}

// DiffFiles loads two CycloneDX 1.6 CBOM JSON files and computes migration progress.
func DiffFiles(baselinePath, currentPath string) (DiffReport, error) {
	baseRaw, err := os.ReadFile(baselinePath)
	if err != nil {
		return DiffReport{}, fmt.Errorf("read baseline %s: %w", baselinePath, err)
	}
	currRaw, err := os.ReadFile(currentPath)
	if err != nil {
		return DiffReport{}, fmt.Errorf("read current %s: %w", currentPath, err)
	}
	report, err := DiffBytes(baseRaw, currRaw)
	if err != nil {
		return DiffReport{}, err
	}
	report.BaselinePath = baselinePath
	report.CurrentPath = currentPath
	return report, nil
}

// DiffBytes compares two CycloneDX CBOM JSON payloads.
func DiffBytes(baselineJSON, currentJSON []byte) (DiffReport, error) {
	baseRefs, err := extractRefs(baselineJSON)
	if err != nil {
		return DiffReport{}, fmt.Errorf("parse baseline CBOM: %w", err)
	}
	currRefs, err := extractRefs(currentJSON)
	if err != nil {
		return DiffReport{}, fmt.Errorf("parse current CBOM: %w", err)
	}

	resolved := []OccurrenceRef{}
	for k, ref := range baseRefs {
		if _, exists := currRefs[k]; !exists {
			resolved = append(resolved, ref)
		}
	}
	added := []OccurrenceRef{}
	remaining := 0
	for k, ref := range currRefs {
		if _, exists := baseRefs[k]; !exists {
			added = append(added, ref)
		} else {
			remaining++
		}
	}
	sortRefs(resolved)
	sortRefs(added)

	return DiffReport{
		BaselineTotal:  len(baseRefs),
		CurrentTotal:   len(currRefs),
		ResolvedCount:  len(resolved),
		AddedCount:     len(added),
		RemainingCount: remaining,
		Resolved:       resolved,
		Added:          added,
	}, nil
}

// FormatDiffText renders a migration-oriented summary for terminal output.
func FormatDiffText(r DiffReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "PQC CBOM Migration Diff: %s -> %s\n", r.BaselinePath, r.CurrentPath)
	fmt.Fprintf(&b, "Baseline: %d | Current: %d | Resolved: %d | Added: %d | Remaining: %d\n",
		r.BaselineTotal, r.CurrentTotal, r.ResolvedCount, r.AddedCount, r.RemainingCount)
	if len(r.Resolved) > 0 {
		b.WriteString("\nResolved (migrated):\n")
		for _, item := range r.Resolved {
			fmt.Fprintf(&b, "  - [%s] %s:%d\n", item.Algorithm, item.Location, item.Line)
		}
	}
	if len(r.Added) > 0 {
		b.WriteString("\nAdded (regressions):\n")
		for _, item := range r.Added {
			fmt.Fprintf(&b, "  + [%s] %s:%d\n", item.Algorithm, item.Location, item.Line)
		}
	}
	if len(r.Resolved) == 0 && len(r.Added) == 0 {
		b.WriteString("\nNo changes between baseline and current CBOM.\n")
	}
	return b.String()
}

func extractRefs(raw []byte) (map[string]OccurrenceRef, error) {
	var doc cbomDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	refs := make(map[string]OccurrenceRef)
	for _, comp := range doc.Components {
		for _, occ := range comp.Evidence.Occurrences {
			key := fmt.Sprintf("%s|%s|%d", comp.Name, occ.Location, occ.Line)
			refs[key] = OccurrenceRef{
				Algorithm: comp.Name,
				Location:  occ.Location,
				Line:      occ.Line,
			}
		}
	}
	return refs, nil
}

func sortRefs(items []OccurrenceRef) {
	sort.Slice(items, func(i, j int) bool {
		if items[i].Location != items[j].Location {
			return items[i].Location < items[j].Location
		}
		if items[i].Line != items[j].Line {
			return items[i].Line < items[j].Line
		}
		return items[i].Algorithm < items[j].Algorithm
	})
}
