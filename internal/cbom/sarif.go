package cbom

import (
	"encoding/json"
	"fmt"

	"github.com/tiagovilasboas/post-quantum-cnsa-2.0/internal/rules"
)

type sarifDoc struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name    string      `json:"name"`
	Version string      `json:"version"`
	Rules   []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string            `json:"id"`
	Name                 string            `json:"name"`
	ShortDescription     sarifText         `json:"shortDescription"`
	FullDescription      sarifText         `json:"fullDescription"`
	DefaultConfiguration sarifDefaultCfg   `json:"defaultConfiguration"`
	Properties           sarifRuleProperty `json:"properties"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifDefaultCfg struct {
	Level string `json:"level"`
}

type sarifRuleProperty struct {
	Tags []string `json:"tags"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifText       `json:"message"`
	Locations []sarifLocation `json:"locations"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           sarifRegion           `json:"region"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

// BuildSARIF generates a SARIF 2.1.0 JSON payload suitable for GitHub Code Scanning.
func BuildSARIF(findings []rules.Finding) ([]byte, error) {
	seen := map[string]bool{}
	ruleList := make([]sarifRule, 0)
	results := make([]sarifResult, 0, len(findings))

	for _, item := range findings {
		level := sarifLevel(item.Severity)
		if !seen[item.RuleID] {
			seen[item.RuleID] = true
			ruleList = append(ruleList, sarifRule{
				ID:                   item.RuleID,
				Name:                 item.Algorithm,
				ShortDescription:     sarifText{Text: item.Title},
				FullDescription:      sarifText{Text: fmt.Sprintf("%s Target: %s", item.Remediation, item.CNSA20Target)},
				DefaultConfiguration: sarifDefaultCfg{Level: level},
				Properties: sarifRuleProperty{
					Tags: []string{"security", "post-quantum", "cnsa-2.0", item.CWE},
				},
			})
		}
		results = append(results, sarifResult{
			RuleID:  item.RuleID,
			Level:   level,
			Message: sarifText{Text: fmt.Sprintf("%s (%s). Target: %s", item.Title, item.Algorithm, item.CNSA20Target)},
			Locations: []sarifLocation{
				{
					PhysicalLocation: sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{URI: item.FilePath},
						Region:           sarifRegion{StartLine: item.Line},
					},
				},
			},
		})
	}

	doc := sarifDoc{
		Schema:  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:    "post-quantum-cnsa-2.0",
						Version: "2.0.0",
						Rules:   ruleList,
					},
				},
				Results: results,
			},
		},
	}
	return json.MarshalIndent(doc, "", "  ")
}

func sarifLevel(severity string) string {
	switch severity {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	case "low":
		return "note"
	default:
		return "warning"
	}
}
