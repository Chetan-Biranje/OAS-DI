package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"oas-di/internal/risk"
	"oas-di/internal/verify"
)

func TestRenderMarkdownSanitizesInjection(t *testing.T) {
	items := []Bundle{
		{
			Finding: verify.Finding{
				FindingID:   "f-1",
				AssetID:     "app.example.org",
				Category:    "CWE-79",
				Location:    "/search",
				Description: "<script>alert(1)</script>\n# Fake Heading | col",
				Status:      verify.StatusVerified,
				Confidence:  0.91,
				Evidence:    []verify.EvidenceRef{{SHA256: strings.Repeat("a", 64), ByteLength: 42}},
			},
			Risk: risk.Assessment{
				FindingID:      "f-1",
				Status:         verify.StatusVerified,
				RubricVersion:  risk.RubricVersion,
				SeverityBand:   "High",
				CompositeScore: 76.5,
				IsVerifiedRisk: true,
			},
		},
	}
	now := time.Date(2026, 12, 29, 16, 40, 0, 0, time.UTC)
	md, manifest := RenderMarkdown("asmt-1", items, now)

	if strings.Contains(md, "<script>") {
		t.Fatalf("markdown report failed to escape HTML script tag")
	}
	if strings.Contains(md, "\n# Fake Heading") {
		t.Fatalf("markdown report allowed newline heading injection")
	}
	if len(manifest.ReportSHA256) != 64 || len(manifest.FindingIDs) != 1 {
		t.Fatalf("unexpected manifest: %+v", manifest)
	}
}

func TestRenderSARIFValidStructure(t *testing.T) {
	items := []Bundle{
		{
			Finding: verify.Finding{
				FindingID:   "f-1",
				AssetID:     "app.example.org",
				Category:    "CWE-89",
				Location:    "/items",
				Description: "parameterized query missing",
				Status:      verify.StatusVerified,
				Evidence:    []verify.EvidenceRef{{SHA256: strings.Repeat("b", 64), ByteLength: 100}},
			},
			Risk: risk.Assessment{
				FindingID:      "f-1",
				SeverityBand:   "Critical",
				CompositeScore: 88.0,
				RubricVersion:  risk.RubricVersion,
			},
		},
	}
	b, err := RenderSARIF(items)
	if err != nil {
		t.Fatalf("RenderSARIF: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(b, &parsed); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if parsed["version"] != "2.1.0" {
		t.Fatalf("unexpected SARIF version: %v", parsed["version"])
	}
}
