package ai

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/firacloudtech/enki/internal/finding"
	"github.com/firacloudtech/enki/internal/report"
)

// Triage maps model recommendations back to findings by ID. If two advisories on
// one manifest shared an ID, the second action would be dropped and the first
// could be applied to the wrong package.
func TestTriageKeepsPerAdvisoryFindingsSeparate(t *testing.T) {
	loc := finding.Location{Path: "requirements.txt"}
	torch := finding.NewWithIdentity("SBOM-001", "sbom", "torch 2.0.1 is affected by GHSA-1", "d",
		finding.SeverityHigh, finding.ConfidenceHigh, loc, "PyPI", "torch", "2.0.1", "CVE-2024-1")
	lang := finding.NewWithIdentity("SBOM-001", "sbom", "langchain 1.0.0 is affected by GHSA-2", "d",
		finding.SeverityCritical, finding.ConfidenceHigh, loc, "PyPI", "langchain", "1.0.0", "CVE-2024-2")
	if torch.ID == lang.ID {
		t.Fatalf("findings collide on ID %s", torch.ID)
	}

	rep := &report.Report{
		Summary:  report.Summary{Score: 30, Verdict: "AT RISK", Counts: map[string]int{"CRITICAL": 1, "HIGH": 1}},
		Findings: []finding.Finding{lang, torch},
	}
	payload := BuildPayload(rep, 10)
	if len(payload.Findings) != 2 {
		t.Fatalf("payload findings = %d: %+v", len(payload.Findings), payload.Findings)
	}
	ids := map[string]bool{}
	for _, pf := range payload.Findings {
		ids[pf.ID] = true
	}
	if len(ids) != 2 {
		t.Fatalf("payload lost an advisory through ID collision: %+v", payload.Findings)
	}

	top, err := json.Marshal(map[string]any{
		"summary": "two advisories",
		"top": []any{
			map[string]any{"finding_id": lang.ID, "rule_id": "SBOM-001", "priority": 1,
				"why": "upgrade langchain", "fix_steps": []string{"python3 -m pip install --upgrade langchain"},
				"recommended_action": "manual", "action_verified": true},
			map[string]any{"finding_id": torch.ID, "rule_id": "SBOM-001", "priority": 2,
				"why": "upgrade torch", "fix_steps": []string{"python3 -m pip install --upgrade torch"},
				"recommended_action": "manual", "action_verified": true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	provider := &fakeProvider{output: string(top)}
	res, err := TriagePayload(context.Background(), provider, "test-model", payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Top) != 2 {
		t.Fatalf("triage dropped an advisory action: %+v", res.Top)
	}
	byFinding := map[string]string{}
	for _, item := range res.Top {
		byFinding[item.FindingID] = item.Why
	}
	if byFinding[lang.ID] != "upgrade langchain" || byFinding[torch.ID] != "upgrade torch" {
		t.Fatalf("actions crossed between advisories: %+v", res.Top)
	}
}
