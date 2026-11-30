package ocsf

import (
	"testing"
	"time"

	"github.com/firacloudtech/enki/internal/finding"
	"github.com/firacloudtech/enki/internal/report"
)

// OCSF finding_info.uid is the correlation key downstream systems ingest, so
// each advisory on a shared manifest path needs its own UID.
func TestSBOMFindingsKeepDistinctUIDs(t *testing.T) {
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
	events := Build(rep)
	if len(events) != 2 {
		t.Fatalf("events = %d", len(events))
	}
	if events[0].FindingInfo.UID == "" || events[0].FindingInfo.UID == events[1].FindingInfo.UID {
		t.Fatalf("UIDs collide: %q / %q", events[0].FindingInfo.UID, events[1].FindingInfo.UID)
	}
}
