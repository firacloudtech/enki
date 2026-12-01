package sarif

import (
	"testing"
	"time"

	"github.com/firacloudtech/enki/internal/finding"
	"github.com/firacloudtech/enki/internal/report"
)

// SARIF consumers deduplicate across scans with partialFingerprints, so two
// advisories reported against one manifest must not share a fingerprint.
func TestSBOMFindingsKeepDistinctFingerprints(t *testing.T) {
	loc := finding.Location{Path: "requirements.txt"}
	rep := &report.Report{
		Tool: report.Tool{Name: "enki", Version: "test"},
		Scan: report.Scan{StartedAt: time.Now()},
		Findings: []finding.Finding{
			finding.NewWithIdentity("SBOM-001", "sbom", "torch 2.0.1 is affected by GHSA-1", "d",
				finding.SeverityHigh, finding.ConfidenceHigh, loc, "PyPI", "torch", "2.0.1", "CVE-2024-1"),
			finding.NewWithIdentity("SBOM-001", "sbom", "langchain 1.0.0 is affected by GHSA-2", "d",
				finding.SeverityHigh, finding.ConfidenceHigh, loc, "PyPI", "langchain", "1.0.0", "CVE-2024-2"),
		},
	}
	doc := Build(rep)
	if len(doc.Runs) != 1 || len(doc.Runs[0].Results) != 2 {
		t.Fatalf("results = %+v", doc.Runs)
	}
	a := doc.Runs[0].Results[0].PartialFingerprints["enkiFinding/v1"]
	b := doc.Runs[0].Results[1].PartialFingerprints["enkiFinding/v1"]
	if a == "" || b == "" {
		t.Fatalf("fingerprints missing: %q / %q", a, b)
	}
	if a == b {
		t.Fatalf("advisory findings collapse to fingerprint %s", a)
	}
	if doc.Runs[0].Results[0].RuleID != "SBOM-001" || doc.Runs[0].Results[1].RuleID != "SBOM-001" {
		t.Fatal("rule id changed")
	}
}
