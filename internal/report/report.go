// Package report implements Module 14 (Reporting & Research Analytics):
// safe Markdown reports (escaping target-controlled strings), SARIF v2.1.0 export,
// and SHA-256 ReproducibilityManifest generation.
package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"sort"
	"strings"
	"time"

	"oas-di/internal/risk"
	"oas-di/internal/verify"
)

// Bundle combines a verified finding with its deterministic risk assessment.
type Bundle struct {
	Finding verify.Finding  `json:"finding"`
	Risk    risk.Assessment `json:"risk"`
}

// ReproducibilityManifest records hashes and versions required to audit/reproduce a report.
type ReproducibilityManifest struct {
	AssessmentID  string    `json:"assessment_id"`
	GeneratedAt   time.Time `json:"generated_at_utc"`
	RubricVersion string    `json:"rubric_version"`
	ReportSHA256  string    `json:"report_sha256"`
	FindingIDs    []string  `json:"finding_ids"`
}

// SanitizeMarkdown neutralizes HTML/script injection and Markdown heading/control breaks
// in target-controlled strings.
func SanitizeMarkdown(s string) string {
	esc := html.EscapeString(s)
	esc = strings.ReplaceAll(esc, "\r", " ")
	esc = strings.ReplaceAll(esc, "\n", " ")
	esc = strings.ReplaceAll(esc, "|", "\\|")
	esc = strings.ReplaceAll(esc, "`", "\\`")
	return strings.TrimSpace(esc)
}

// RenderMarkdown produces a safe, evidence-linked Markdown report plus its manifest.
func RenderMarkdown(assessmentID string, items []Bundle, now time.Time) (string, ReproducibilityManifest) {
	var b strings.Builder
	fmt.Fprintf(&b, "# OAS-DI Security Assessment Report — %s\n\n", SanitizeMarkdown(assessmentID))
	fmt.Fprintf(&b, "- **Generated (UTC):** `%s`\n", now.UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "- **Risk Rubric:** `%s`\n", risk.RubricVersion)
	fmt.Fprintf(&b, "- **Total Findings:** `%d`\n\n", len(items))

	b.WriteString("| Finding ID | Status | Severity | Score | Asset | Category | Evidence Hashes |\n")
	b.WriteString("| :--- | :--- | :--- | :---: | :--- | :--- | :--- |\n")

	ids := make([]string, 0, len(items))
	for _, it := range items {
		ids = append(ids, it.Finding.FindingID)
		var hashes []string
		for _, ev := range it.Finding.Evidence {
			short := ev.SHA256
			if len(short) > 12 {
				short = short[:12] + "…"
			}
			hashes = append(hashes, short)
		}
		fmt.Fprintf(&b, "| `%s` | %s | %s | %.2f | %s | %s | `%s` |\n",
			SanitizeMarkdown(it.Finding.FindingID),
			SanitizeMarkdown(string(it.Finding.Status)),
			SanitizeMarkdown(it.Risk.SeverityBand),
			it.Risk.CompositeScore,
			SanitizeMarkdown(it.Finding.AssetID),
			SanitizeMarkdown(it.Finding.Category),
			SanitizeMarkdown(strings.Join(hashes, ", ")),
		)
	}
	b.WriteString("\n## Finding Details\n\n")
	for _, it := range items {
		fmt.Fprintf(&b, "### %s (%s — %s)\n\n",
			SanitizeMarkdown(it.Finding.FindingID),
			SanitizeMarkdown(string(it.Finding.Status)),
			SanitizeMarkdown(it.Risk.SeverityBand),
		)
		fmt.Fprintf(&b, "- **Asset:** %s\n", SanitizeMarkdown(it.Finding.AssetID))
		fmt.Fprintf(&b, "- **Location:** %s\n", SanitizeMarkdown(it.Finding.Location))
		fmt.Fprintf(&b, "- **Description:** %s\n", SanitizeMarkdown(it.Finding.Description))
		fmt.Fprintf(&b, "- **Confidence:** %.2f\n\n", it.Finding.Confidence)
	}

	out := b.String()
	sum := sha256.Sum256([]byte(out))
	sort.Strings(ids)
	return out, ReproducibilityManifest{
		AssessmentID:  assessmentID,
		GeneratedAt:   now.UTC(),
		RubricVersion: risk.RubricVersion,
		ReportSHA256:  hex.EncodeToString(sum[:]),
		FindingIDs:    ids,
	}
}

// SARIF types (minimal valid SARIF v2.1.0 subset).
type sarifLog struct {
	Version string     `json:"version"`
	Schema  string     `json:"$schema"`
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
	Name    string `json:"name"`
	Version string `json:"version"`
}

type sarifResult struct {
	RuleID     string          `json:"ruleId"`
	Level      string          `json:"level"`
	Message    sarifMessage    `json:"message"`
	Locations  []sarifLocation `json:"locations,omitempty"`
	Properties map[string]any  `json:"properties,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

func sarifLevel(band string) string {
	switch band {
	case "Critical", "High":
		return "error"
	case "Medium":
		return "warning"
	default:
		return "note"
	}
}

// RenderSARIF exports findings in SARIF v2.1.0 JSON format.
func RenderSARIF(items []Bundle) ([]byte, error) {
	results := make([]sarifResult, 0, len(items))
	for _, it := range items {
		evHashes := make([]string, 0, len(it.Finding.Evidence))
		for _, ev := range it.Finding.Evidence {
			evHashes = append(evHashes, ev.SHA256)
		}
		results = append(results, sarifResult{
			RuleID:  it.Finding.Category,
			Level:   sarifLevel(it.Risk.SeverityBand),
			Message: sarifMessage{Text: fmt.Sprintf("[%s] %s", it.Finding.Status, it.Finding.Description)},
			Locations: []sarifLocation{
				{PhysicalLocation: sarifPhysicalLocation{ArtifactLocation: sarifArtifactLocation{URI: it.Finding.AssetID + it.Finding.Location}}},
			},
			Properties: map[string]any{
				"finding_id":          it.Finding.FindingID,
				"verification_status": it.Finding.Status,
				"composite_score":     it.Risk.CompositeScore,
				"evidence_sha256":     evHashes,
				"rubric_version":      it.Risk.RubricVersion,
			},
		})
	}
	doc := sarifLog{
		Version: "2.1.0",
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Runs: []sarifRun{
			{
				Tool:    sarifTool{Driver: sarifDriver{Name: "OAS-DI", Version: "0.4.0-alpha"}},
				Results: results,
			},
		},
	}
	return json.MarshalIndent(doc, "", "  ")
}
