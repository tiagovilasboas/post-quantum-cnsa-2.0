// Command pqc scans repositories for quantum-vulnerable cryptography,
// probes live TLS endpoints for ML-KEM hybrid key exchange, and validates repo hygiene.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/tiagovilasboas/post-quantum-cnsa-2.0/internal/cbom"
	"github.com/tiagovilasboas/post-quantum-cnsa-2.0/internal/probe"
	"github.com/tiagovilasboas/post-quantum-cnsa-2.0/internal/rules"
	"github.com/tiagovilasboas/post-quantum-cnsa-2.0/internal/validate"
)

const version = "2.1.0"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "scan":
		os.Exit(runScan(os.Args[2:]))
	case "diff":
		os.Exit(runDiff(os.Args[2:]))
	case "probe":
		os.Exit(runProbe(os.Args[2:]))
	case "validate":
		os.Exit(runValidate(os.Args[2:]))
	case "version", "-v", "--version":
		fmt.Printf("pqc version %s\n", version)
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n\n", os.Args[1])
		printUsage()
		os.Exit(2)
	}
}

func runScan(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	format := fs.String("format", "text", "Output format: text|json|cbom|sarif")
	outPath := fs.String("out", "", "Write output to file instead of stdout")
	failOn := fs.String("fail-on", "none", "Fail threshold: none|low|medium|high|critical")
	includeDocs := fs.Bool("include-docs", false, "Include .md/.txt/.rst files")

	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return 2
	}
	if !slices.Contains([]string{"text", "json", "cbom", "sarif"}, *format) {
		fmt.Fprintf(os.Stderr, "Error: invalid --format %q (expected text|json|cbom|sarif)\n", *format)
		return 2
	}
	if !slices.Contains([]string{"none", "low", "medium", "high", "critical"}, strings.ToLower(*failOn)) {
		fmt.Fprintf(os.Stderr, "Error: invalid --fail-on %q (expected none|low|medium|high|critical)\n", *failOn)
		return 2
	}
	target := "."
	if len(pos) > 0 {
		target = pos[0]
	}
	findings, err := rules.ScanTarget(target, *includeDocs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 2
	}
	if findings == nil {
		findings = []rules.Finding{}
	}
	output, err := renderScanOutput(findings, target, *format)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error rendering output: %v\n", err)
		return 2
	}
	if *outPath != "" {
		if err := os.WriteFile(*outPath, []byte(output), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "Error writing %s: %v\n", *outPath, err)
			return 2
		}
	} else {
		fmt.Print(output)
	}
	if rules.ShouldFail(findings, *failOn) {
		return 1
	}
	return 0
}

func renderScanOutput(findings []rules.Finding, target, format string) (string, error) {
	switch format {
	case "json":
		data, err := json.MarshalIndent(findings, "", "  ")
		return string(data) + "\n", err
	case "cbom":
		data, err := cbom.BuildCBOM(findings, filepath.Base(target))
		return string(data) + "\n", err
	case "sarif":
		data, err := cbom.BuildSARIF(findings)
		return string(data) + "\n", err
	default:
		return rules.FormatText(findings, target), nil
	}
}

func runProbe(args []string) int {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	timeoutSec := fs.Int("timeout", 10, "Connection timeout in seconds")
	asJSON := fs.Bool("json", false, "Output JSON")

	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return 2
	}
	if len(pos) == 0 {
		fmt.Fprintln(os.Stderr, "Error: probe requires <host[:port]>")
		return 2
	}
	res := probe.Probe(pos[0], time.Duration(*timeoutSec)*time.Second)
	if *asJSON {
		data, err := json.MarshalIndent(res, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			return 2
		}
		fmt.Println(string(data))
	} else {
		fmt.Print(probe.FormatText(res))
	}
	if res.Error != "" {
		return 2
	}
	if res.PQCKexNegotiated {
		return 0
	}
	return 1
}

func runDiff(args []string) int {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "Output JSON")
	failOnRegression := fs.Bool("fail-on-regression", false, "Exit 1 if new vulnerable occurrences were added")

	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return 2
	}
	if len(pos) != 2 {
		fmt.Fprintln(os.Stderr, "Error: diff requires <baseline-cbom.json> <current-cbom.json>")
		return 2
	}
	report, err := cbom.DiffFiles(pos[0], pos[1])
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 2
	}
	if *asJSON {
		data, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			return 2
		}
		fmt.Println(string(data))
	} else {
		fmt.Print(cbom.FormatDiffText(report))
	}
	if *failOnRegression && report.AddedCount > 0 {
		return 1
	}
	return 0
}

func runValidate(args []string) int {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return 2
	}
	root := "."
	if len(pos) > 0 {
		root = pos[0]
	}
	errs := validate.Run(root)
	if len(errs) > 0 {
		for _, e := range errs {
			fmt.Fprintf(os.Stderr, "FAIL: %s\n", e)
		}
		return 1
	}
	fmt.Println("PASS: skills frontmatter, required docs, and Go line limits validated.")
	return 0
}

func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for len(args) > 0 {
		if args[0] == "--" {
			pos = append(pos, args[1:]...)
			break
		}
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			break
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
	return pos, nil
}

func printUsage() {
	fmt.Print(`pqc - Post-Quantum & CNSA 2.0 readiness CLI

Usage:
  pqc scan [--format text|json|cbom|sarif] [--out path] [--fail-on none|low|medium|high|critical] [--include-docs] [target]
  pqc diff [--json] [--fail-on-regression] <baseline-cbom.json> <current-cbom.json>
  pqc probe [--timeout 10] [--json] <host[:port]>
  pqc validate [repo-root]
  pqc version
  pqc help
`)
}
