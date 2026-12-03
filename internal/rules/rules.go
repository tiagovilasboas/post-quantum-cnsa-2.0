// Package rules defines deterministic discovery rules for quantum-vulnerable
// and non-CNSA-2.0 cryptographic primitives and configurations.
package rules

import (
	"regexp"
	"slices"
	"strings"
)

// Finding represents a single rule match in a scanned file.
type Finding struct {
	RuleID       string `json:"rule_id"`
	CWE          string `json:"cwe"`
	Title        string `json:"title"`
	Severity     string `json:"severity"`
	Algorithm    string `json:"algorithm"`
	FilePath     string `json:"file_path"`
	Line         int    `json:"line"`
	Snippet      string `json:"snippet"`
	CNSA20Target string `json:"cnsa_2_0_target"`
	HNDLImpact   string `json:"hndl_impact"`
	Remediation  string `json:"remediation"`
}

// Rule describes a single deterministic cryptographic discovery pattern.
type Rule struct {
	ID             string
	CWE            string
	Title          string
	Severity       string
	Algorithm      string
	Pattern        *regexp.Regexp
	ExtraPattern   *regexp.Regexp
	ExcludeSubstr  string
	FileExtensions []string
	CNSA20Target   string
	HNDLImpact     string
	Remediation    string
}

var codeExts = []string{
	".py", ".go", ".js", ".ts", ".tsx", ".jsx", ".java", ".kt",
	".rs", ".rb", ".php", ".cs", ".c", ".cpp", ".h", ".hpp",
	".conf", ".nginx", ".tf", ".tfvars", ".yml", ".yaml",
	".json", ".toml", ".env", ".sh", ".pem", ".key", ".csr",
	".md", ".txt", ".rst",
}

var tlsConfigExts = []string{
	".tf", ".tfvars", ".conf", ".nginx", ".yml", ".yaml",
	".json", ".toml", ".go", ".py", ".js", ".ts", ".java", ".rs",
	".md", ".txt", ".rst",
}

// BuildRules returns the built-in CNSA 2.0 and NIST PQC discovery rules.
func BuildRules() []Rule {
	return []Rule{
		{
			ID:        "PQC-RSA-001",
			CWE:       "CWE-327",
			Title:     "Quantum-vulnerable RSA key or signature usage",
			Severity:  "high",
			Algorithm: "RSA",
			Pattern: regexp.MustCompile(
				`(?:\brsa\.GenerateKey\b|\bgenerate_private_key\b|\bRSA(?:1024|2048|3072|4096)?\b|` +
					`generateKeyPairSync\s*\(\s*['"]rsa['"]|['"]RS(?:256|384|512)['"]|\bPKCS1v15\b|['"]RSA['"])`,
			),
			FileExtensions: codeExts,
			CNSA20Target:   "ML-KEM-1024 (FIPS 203) for key exchange; ML-DSA-87 (FIPS 204) for signatures",
			HNDLImpact:     "high - encrypted traffic or tokens can be decrypted retroactively",
			Remediation:    "Replace RSA key exchange with X25519MLKEM768/ML-KEM-1024 and RSA signatures with ML-DSA-87 via a crypto-agile registry.",
		},
		{
			ID:        "PQC-ECC-001",
			CWE:       "CWE-327",
			Title:     "Classical ECC/ECDSA/X25519-only asymmetric cryptography",
			Severity:  "high",
			Algorithm: "ECDSA/ECDH",
			Pattern: regexp.MustCompile(
				`(?:\becdsa\.GenerateKey\b|\belliptic\.P(?:224|256|384|521)\b|\bSECP(?:256R1|384R1|521R1)\b|` +
					`['"]ES(?:256|384|512)['"]|\bEd25519\b|\bsecp256r1\b|\bprime256v1\b)`,
			),
			ExtraPattern:   regexp.MustCompile(`ssl_ecdh_curve\s+\S*X25519\b`),
			ExcludeSubstr:  "MLKEM",
			FileExtensions: codeExts,
			CNSA20Target:   "X25519MLKEM768 (hybrid TLS) / ML-KEM-1024 / ML-DSA-87",
			HNDLImpact:     "high - classical ECC key agreement is vulnerable to Shor's algorithm",
			Remediation:    "Use hybrid X25519MLKEM768 for TLS 1.3 and plan ML-DSA-87 migration for certificates and token signing.",
		},
		{
			ID:             "PQC-DH-001",
			CWE:            "CWE-327",
			Title:          "Classical Diffie-Hellman or DSA usage",
			Severity:       "high",
			Algorithm:      "DH/DSA",
			Pattern:        regexp.MustCompile(`(?:\bssl_dhparam\b|\bDiffieHellman\b|\bdhparam\b|\bDSA_generate_key\b|\bDSS1\b)`),
			FileExtensions: codeExts,
			CNSA20Target:   "ML-KEM-1024 (FIPS 203) / ML-DSA-87 (FIPS 204)",
			HNDLImpact:     "high - finite-field DH and DSA are broken by quantum computers",
			Remediation:    "Remove static DH parameters and migrate key exchange to TLS 1.3 with X25519MLKEM768.",
		},
		{
			ID:        "PQC-TLS-001",
			CWE:       "CWE-757",
			Title:     "Legacy TLS protocol (< TLS 1.3)",
			Severity:  "critical",
			Algorithm: "TLS-1.2-or-older",
			Pattern: regexp.MustCompile(
				`(?:ssl_protocols\s+[^;]*\bTLSv1(?:\.[012])?(?:$|[^.\d])|VersionTLS1[012]\b|` +
					`PROTOCOL_TLSv1(?:_[12])?\b|min_protocol_version\s*=\s*['"]?TLSv1(?:\.[012])?(?:$|[^.\d])|` +
					`\bELBSecurityPolicy-2016-08\b|\bELBSecurityPolicy-TLS-1-[012](?:-[0-9-]+)?\b|` +
					`min_tls_version['"]?\s*[:=]\s*['"]1\.[012]['"])`,
			),
			FileExtensions: tlsConfigExts,
			CNSA20Target:   "TLS 1.3 with X25519MLKEM768 or SecP384r1MLKEM1024",
			HNDLImpact:     "critical - TLS 1.2 and older cannot negotiate ML-KEM hybrid groups",
			Remediation:    "Enforce TLS 1.3 minimum and enable hybrid PQ key exchange groups on edge proxies and servers.",
		},
		{
			ID:        "PQC-HASH-001",
			CWE:       "CWE-328",
			Title:     "Weak or non-CNSA-2.0 hash primitive (MD5 / SHA-1)",
			Severity:  "high",
			Algorithm: "SHA-1/MD5",
			Pattern: regexp.MustCompile(
				`(?:\bhashlib\.(?:md5|sha1)\b|\bcrypto/(?:md5|sha1)\b|\bsha1\.New\b|\bmd5\.New\b|` +
					`createHash\s*\(\s*['"](?:md5|sha1)['"]|MessageDigest\.getInstance\s*\(\s*['"](?:MD5|SHA-1)['"])`,
			),
			FileExtensions: codeExts,
			CNSA20Target:   "SHA-384 or SHA-512 (CNSA 2.0)",
			HNDLImpact:     "medium - classical collision weaknesses violate CNSA 2.0 baseline",
			Remediation:    "Replace MD5 and SHA-1 digests with SHA-384 or SHA-512.",
		},
		{
			ID:             "PQC-SYM-001",
			CWE:            "CWE-326",
			Title:          "Sub-256-bit symmetric cipher (AES-128 / 3DES / RC4)",
			Severity:       "medium",
			Algorithm:      "AES-128",
			Pattern:        regexp.MustCompile(`(?:\bAES[-_]?128(?:[-_](?:GCM|CBC|CTR))?\b|\baes-128-(?:gcm|cbc|ctr)\b|\b3DES\b|\bDES-CBC\b|\bRC4\b)`),
			FileExtensions: codeExts,
			CNSA20Target:   "AES-256-GCM (CNSA 2.0)",
			HNDLImpact:     "medium - Grover's algorithm reduces effective symmetric security margin",
			Remediation:    "Upgrade symmetric encryption to AES-256-GCM for CNSA 2.0 compliance.",
		},
		{
			ID:             "PQC-PEM-001",
			CWE:            "CWE-798",
			Title:          "Embedded classical private key PEM header",
			Severity:       "high",
			Algorithm:      "PEM-Private-Key",
			Pattern:        regexp.MustCompile(`BEGIN (?:RSA|EC|DSA) PRIVATE KEY`),
			FileExtensions: codeExts,
			CNSA20Target:   "Managed KMS/HSM keys with ML-DSA-87 roadmap",
			HNDLImpact:     "high - hardcoded classical key material risks long-term exposure",
			Remediation:    "Move keys out of source control into a KMS/HSM supporting crypto-agility and PQC migration.",
		},
	}
}

// ScanLine checks one source line against matching rules and returns all matches.
func ScanLine(line string, lineNum int, filePath, ext string, rules []Rule) []Finding {
	if line == "" || strings.Contains(line, "pqc-scan: ignore") {
		return nil
	}
	if isCommentOnly(line) && !strings.Contains(line, "BEGIN ") {
		return nil
	}
	snippet := strings.TrimSpace(line)
	if len(snippet) > 160 {
		snippet = snippet[:160]
	}
	var matches []Finding
	for _, r := range rules {
		if matchesRule(r, line, ext) {
			matches = append(matches, Finding{
				RuleID:       r.ID,
				CWE:          r.CWE,
				Title:        r.Title,
				Severity:     r.Severity,
				Algorithm:    r.Algorithm,
				FilePath:     filePath,
				Line:         lineNum,
				Snippet:      snippet,
				CNSA20Target: r.CNSA20Target,
				HNDLImpact:   r.HNDLImpact,
				Remediation:  r.Remediation,
			})
		}
	}
	return matches
}

func matchesRule(r Rule, line, ext string) bool {
	if ext != "" && !slices.Contains(r.FileExtensions, ext) {
		return false
	}
	if r.Pattern.MatchString(line) {
		return true
	}
	if r.ExtraPattern != nil && r.ExtraPattern.MatchString(line) {
		return r.ExcludeSubstr == "" || !strings.Contains(line, r.ExcludeSubstr)
	}
	return false
}

func isCommentOnly(line string) bool {
	trimmed := strings.TrimSpace(line)
	for _, prefix := range []string{"#", "//", "/*", "*", "--"} {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}
