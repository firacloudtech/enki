package finding

import (
	"strings"
	"testing"
)

func TestSeverityOrder(t *testing.T) {
	order := []Severity{SeverityInfo, SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical}
	for i := 1; i < len(order); i++ {
		if order[i].Order() <= order[i-1].Order() {
			t.Fatalf("%s should rank above %s", order[i], order[i-1])
		}
	}
	if _, ok := ParseSeverity("bogus"); ok {
		t.Fatal("bogus severity accepted")
	}
	if s, ok := ParseSeverity("crit"); !ok || s != SeverityCritical {
		t.Fatalf("crit = %s, %v", s, ok)
	}
}

func TestRedactSecret(t *testing.T) {
	if got := RedactSecret("sk-proj-1234567890abcdef"); got != "sk-p…cdef" {
		t.Fatalf("redact = %q", got)
	}
	if got := RedactSecret("short"); got != "****" {
		t.Fatalf("short redact = %q", got)
	}
}

func TestSecretFingerprintStable(t *testing.T) {
	a := SecretFingerprint("same-value")
	b := SecretFingerprint("same-value")
	if a != b || len(a) != 8 {
		t.Fatalf("fingerprints = %q, %q", a, b)
	}
	if strings.Contains(a, "same") {
		t.Fatal("fingerprint leaks plaintext")
	}
}

func TestInstanceIDsAreUniqueAndStable(t *testing.T) {
	a := New("AEP-001", "m", "t", "d", SeverityHigh, ConfidenceHigh, Location{Addr: "1.2.3.4:1"})
	b := New("AEP-001", "m", "t", "d", SeverityHigh, ConfidenceHigh, Location{Addr: "1.2.3.4:1"})
	c := New("AEP-001", "m", "t", "d", SeverityHigh, ConfidenceHigh, Location{Addr: "1.2.3.4:2"})
	if a.ID != b.ID {
		t.Fatal("identical findings should share an ID")
	}
	if a.ID == c.ID {
		t.Fatal("different locations must produce different IDs")
	}
	d := New("SEC-001", "m", "t", "d", SeverityHigh, ConfidenceHigh, Location{Path: "/x", Line: 1})
	e := New("SEC-001", "m", "t", "d", SeverityHigh, ConfidenceHigh, Location{Path: "/x", Line: 2})
	if d.ID == e.ID {
		t.Fatal("same-rule findings on different lines must produce different IDs")
	}
}

// One dependency manifest yields many advisories at the same path, so identity
// components beyond the location have to reach the instance ID.
func TestIdentityComponentsSeparateSameLocationFindings(t *testing.T) {
	loc := Location{Path: "requirements.txt"}
	a := NewWithIdentity("SBOM-001", "sbom", "t", "d", SeverityHigh, ConfidenceHigh, loc, "PyPI", "torch", "2.0.1", "CVE-2024-1")
	b := NewWithIdentity("SBOM-001", "sbom", "t", "d", SeverityHigh, ConfidenceHigh, loc, "PyPI", "langchain", "1.0.0", "CVE-2024-2")
	c := NewWithIdentity("SBOM-001", "sbom", "t", "d", SeverityHigh, ConfidenceHigh, loc, "PyPI", "torch", "2.0.1", "CVE-2024-1")
	if a.ID == b.ID {
		t.Fatalf("distinct packages collide: %s", a.ID)
	}
	if a.ID != c.ID {
		t.Fatalf("identity must be stable: %s vs %s", a.ID, c.ID)
	}
	if !strings.HasPrefix(a.ID, "SBOM-001-") {
		t.Fatalf("ID should keep the rule prefix: %s", a.ID)
	}
	if len(a.ID) != len("SBOM-001-")+8 {
		t.Fatalf("unexpected ID length: %s", a.ID)
	}
	// No identity components means the historical ID, so existing modules are
	// unaffected.
	if got, want := NewWithIdentity("SEC-001", "m", "t", "d", SeverityHigh, ConfidenceHigh, Location{Path: "/x", Line: 3}),
		New("SEC-001", "m", "t", "d", SeverityHigh, ConfidenceHigh, Location{Path: "/x", Line: 3}); got.ID != want.ID {
		t.Fatalf("empty identity changed the ID: %s vs %s", got.ID, want.ID)
	}
}

func TestSortTiesOnInstanceID(t *testing.T) {
	loc := Location{Path: "requirements.txt"}
	fs := []Finding{
		NewWithIdentity("SBOM-001", "sbom", "b", "d", SeverityHigh, ConfidenceHigh, loc, "PyPI", "b", "1"),
		NewWithIdentity("SBOM-001", "sbom", "a", "d", SeverityHigh, ConfidenceHigh, loc, "PyPI", "a", "1"),
		NewWithIdentity("SBOM-001", "sbom", "c", "d", SeverityHigh, ConfidenceHigh, loc, "PyPI", "c", "1"),
	}
	Sort(fs)
	first := append([]Finding(nil), fs...)
	for i := 0; i < 50; i++ {
		Sort(fs)
	}
	for i := range fs {
		if fs[i].ID != first[i].ID {
			t.Fatalf("sort is not stable across equal keys: %s vs %s", fs[i].ID, first[i].ID)
		}
	}
	ids := map[string]bool{}
	for _, f := range fs {
		if ids[f.ID] {
			t.Fatalf("duplicate ID after sort: %+v", fs)
		}
		ids[f.ID] = true
	}
}

func TestSort(t *testing.T) {
	fs := []Finding{
		{RuleID: "B", Severity: SeverityLow},
		{RuleID: "A", Severity: SeverityCritical},
		{RuleID: "C", Severity: SeverityMedium},
	}
	Sort(fs)
	if fs[0].Severity != SeverityCritical || fs[2].Severity != SeverityLow {
		t.Fatalf("sort order = %+v", fs)
	}
}
