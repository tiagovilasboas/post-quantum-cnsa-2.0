// Package cbom renders cryptographic findings as CycloneDX 1.6 CBOM and SARIF 2.1.0 documents.
package cbom

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/tiagovilasboas/post-quantum-cnsa-2.0/internal/rules"
)

type algorithmMeta struct {
	Primitive              string
	ClassicalSecurityLevel int
	QuantumStatus          string
}

type cbomDoc struct {
	Schema       string          `json:"$schema"`
	BOMFormat    string          `json:"bomFormat"`
	SpecVersion  string          `json:"specVersion"`
	SerialNumber string          `json:"serialNumber"`
	Version      int             `json:"version"`
	Metadata     cbomMetadata    `json:"metadata"`
	Components   []cbomComponent `json:"components"`
}

type cbomMetadata struct {
	Timestamp string        `json:"timestamp"`
	Tools     cbomTools     `json:"tools"`
	Component cbomNamedType `json:"component"`
}

type cbomTools struct {
	Components []cbomToolComponent `json:"components"`
}

type cbomToolComponent struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type cbomNamedType struct {
	Type string `json:"type"`
	Name string `json:"name"`
}

type cbomComponent struct {
	Type             string           `json:"type"`
	BOMRef           string           `json:"bom-ref"`
	Name             string           `json:"name"`
	Evidence         cbomEvidence     `json:"evidence"`
	CryptoProperties cbomCryptoProps  `json:"cryptoProperties"`
	Properties       []cbomKVProperty `json:"properties"`
}

type cbomEvidence struct {
	Occurrences []cbomOccurrence `json:"occurrences"`
}

type cbomOccurrence struct {
	Location string `json:"location"`
	Line     int    `json:"line"`
}

type cbomCryptoProps struct {
	AssetType           string        `json:"assetType"`
	AlgorithmProperties cbomAlgoProps `json:"algorithmProperties"`
}

type cbomAlgoProps struct {
	Primitive                string `json:"primitive"`
	ClassicalSecurityLevel   int    `json:"classicalSecurityLevel"`
	NISTQuantumSecurityLevel int    `json:"nistQuantumSecurityLevel"`
}

type cbomKVProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// BuildCBOM generates a CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) JSON payload.
func BuildCBOM(findings []rules.Finding, targetName string) ([]byte, error) {
	grouped := map[string][]rules.Finding{}
	for _, f := range findings {
		grouped[f.Algorithm] = append(grouped[f.Algorithm], f)
	}
	algorithms := make([]string, 0, len(grouped))
	for alg := range grouped {
		algorithms = append(algorithms, alg)
	}
	sort.Strings(algorithms)

	components := make([]cbomComponent, 0, len(algorithms))
	for _, alg := range algorithms {
		items := grouped[alg]
		meta := lookupAlgorithmMeta(alg)
		occurrences := make([]cbomOccurrence, 0, len(items))
		for _, item := range items {
			occurrences = append(occurrences, cbomOccurrence{
				Location: item.FilePath,
				Line:     item.Line,
			})
		}
		ref := "crypto-" + strings.ToLower(strings.ReplaceAll(alg, "/", "-"))
		components = append(components, cbomComponent{
			Type:     "cryptographic-asset",
			BOMRef:   ref,
			Name:     alg,
			Evidence: cbomEvidence{Occurrences: occurrences},
			CryptoProperties: cbomCryptoProps{
				AssetType: "algorithm",
				AlgorithmProperties: cbomAlgoProps{
					Primitive:                meta.Primitive,
					ClassicalSecurityLevel:   meta.ClassicalSecurityLevel,
					NISTQuantumSecurityLevel: 0,
				},
			},
			Properties: []cbomKVProperty{
				{Name: "pqc:cnsa_2_0_target", Value: items[0].CNSA20Target},
				{Name: "pqc:hndl_impact", Value: items[0].HNDLImpact},
				{Name: "pqc:quantum_status", Value: meta.QuantumStatus},
			},
		})
	}

	doc := cbomDoc{
		Schema:       "http://cyclonedx.org/schema/bom-1.6.schema.json",
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.6",
		SerialNumber: "urn:uuid:" + newUUIDv4(),
		Version:      1,
		Metadata: cbomMetadata{
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Tools: cbomTools{
				Components: []cbomToolComponent{
					{Type: "application", Name: "post-quantum-cnsa-2.0", Version: "2.1.0"},
				},
			},
			Component: cbomNamedType{Type: "application", Name: targetName},
		},
		Components: components,
	}
	return json.MarshalIndent(doc, "", "  ")
}

func lookupAlgorithmMeta(algorithm string) algorithmMeta {
	switch algorithm {
	case "RSA":
		return algorithmMeta{"pke", 2048, "shor-vulnerable"}
	case "ECDSA/ECDH":
		return algorithmMeta{"signature", 256, "shor-vulnerable"}
	case "DH/DSA":
		return algorithmMeta{"key-agree", 2048, "shor-vulnerable"}
	case "TLS-1.2-or-older":
		return algorithmMeta{"protocol", 128, "no-pqc-hybrid-kex"}
	case "SHA-1/MD5":
		return algorithmMeta{"hash", 160, "classical-collision-weak"}
	case "AES-128":
		return algorithmMeta{"ae", 128, "below-cnsa-2.0-256-bit"}
	case "PEM-Private-Key":
		return algorithmMeta{"key-material", 2048, "hardcoded-classical-key"}
	default:
		return algorithmMeta{"other", 0, "review-required"}
	}
}

func newUUIDv4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
