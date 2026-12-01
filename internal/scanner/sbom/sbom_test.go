package sbom

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/firacloudtech/enki/internal/finding"
	"github.com/firacloudtech/enki/internal/scanner"
)

func TestParseRequirements(t *testing.T) {
	data := []byte("torch==2.0.1\nlangchain>=1.0  # unpinned\n-r other.txt\nrequests==2.31.0\ntorch==2.0.1\n")
	got := parseRequirements(data, "requirements.txt")
	if len(got) != 2 {
		t.Fatalf("parsed %d packages, want 2: %+v", len(got), got)
	}
	if got[0].Name != "torch" || got[0].Version != "2.0.1" || got[0].Ecosystem != "PyPI" {
		t.Fatalf("first package = %+v", got[0])
	}
}

func TestParsePackageLock(t *testing.T) {
	data := []byte(`{
	  "packages": {
	    "": {"version": "1.0.0"},
	    "node_modules/openai": {"version": "4.1.0"},
	    "node_modules/a/node_modules/@anthropic-ai/sdk": {"version": "0.20.0"}
	  }
	}`)
	got, _, err := parseNpmLock(data, "")
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]string{}
	for _, p := range got {
		names[p.Name] = p.Version
	}
	if names["openai"] != "4.1.0" || names["@anthropic-ai/sdk"] != "0.20.0" {
		t.Fatalf("parsed = %+v", names)
	}
}

func TestParsePoetryLock(t *testing.T) {
	data := []byte(`[[package]]
name = "torch"
version = "2.1.0"
description = "x"

[[package]]
name = "requests"
version = "2.31.0"
`)
	got, _ := parseTOMLPackages(data, false)
	if len(got) != 2 || got[0].Name != "torch" {
		t.Fatalf("parsed = %+v", got)
	}
}

func TestAIPackageFilter(t *testing.T) {
	if !isAIPackage("PyPI", "torch") {
		t.Fatal("torch should be selected")
	}
	if !isAIPackage("PyPI", "Huggingface_Hub") {
		t.Fatal("normalization failed")
	}
	if !isAIPackage("npm", "@modelcontextprotocol/sdk") {
		t.Fatal("mcp sdk should be selected")
	}
	if isAIPackage("PyPI", "requests") {
		t.Fatal("requests should not be selected")
	}
}

type fakeClient struct {
	ids map[string][]string
	adv map[string]*Advisory
	err error
}

func (f *fakeClient) QueryBatch(_ context.Context, qs []Query) ([][]string, error) {
	if f.err != nil {
		return nil, f.err
	}
	out := make([][]string, len(qs))
	for i, q := range qs {
		out[i] = f.ids[q.Name+"@"+q.Version]
	}
	return out, nil
}

func (f *fakeClient) Advisory(_ context.Context, id string) (*Advisory, error) {
	if a, ok := f.adv[id]; ok {
		return a, nil
	}
	return nil, errors.New("missing advisory")
}

func (f *fakeClient) Enrich(context.Context, []*Advisory) {}

func TestModuleDedupesAdvisorySources(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("torch==2.0.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fake := &fakeClient{
		ids: map[string][]string{"torch@2.0.1": {"GHSA-1", "PYSEC-1"}},
		adv: map[string]*Advisory{
			"GHSA-1": {
				ID: "GHSA-1", Summary: "torch RCE", Aliases: []string{"CVE-2024-1111"},
				Severity: finding.SeverityHigh, Fixed: []string{"2.1.0"}, KEV: true,
			},
			"PYSEC-1": {
				ID: "PYSEC-1", Aliases: []string{"CVE-2024-1111"},
				Severity: finding.SeverityMedium, Fixed: []string{"deadbeefcafe"},
			},
		},
	}
	sc := &scanner.Context{Ctx: context.Background(), WorkingDir: dir}
	opts := DefaultOptions()
	opts.OSPackages = false
	fs, gaps, err := NewWithClient(opts, fake).Run(sc)
	if err != nil {
		t.Fatal(err)
	}
	if len(gaps) != 0 {
		t.Fatalf("gaps = %+v", gaps)
	}
	if len(fs) != 1 {
		t.Fatalf("expected 1 merged finding, got %d: %+v", len(fs), fs)
	}
	if fs[0].Severity != finding.SeverityHigh {
		t.Fatalf("severity = %s, want HIGH", fs[0].Severity)
	}
	if !strings.Contains(fs[0].Evidence, "CVE-2024-1111") {
		t.Fatalf("evidence missing CVE alias: %s", fs[0].Evidence)
	}
	if strings.Contains(fs[0].Evidence, "deadbeefcafe") {
		t.Fatalf("commit hash should be filtered from fixed versions: %s", fs[0].Evidence)
	}
}

func TestNetworkFailureIsGapNotClean(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("torch==2.0.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fake := &fakeClient{err: errors.New("network down")}
	sc := &scanner.Context{Ctx: context.Background(), WorkingDir: dir}
	opts := DefaultOptions()
	opts.OSPackages = false
	fs, gaps, err := NewWithClient(opts, fake).Run(sc)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Fatalf("unexpected findings: %+v", fs)
	}
	if len(gaps) == 0 || !strings.Contains(gaps[0].Reason, "unknown") {
		t.Fatalf("expected an unknown-status gap, got %+v", gaps)
	}
}

func TestNoAIPackagesSkipsNetwork(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("requests==2.31.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fake := &fakeClient{err: errors.New("must not be called")}
	sc := &scanner.Context{Ctx: context.Background(), WorkingDir: dir}
	opts := DefaultOptions()
	opts.OSPackages = false
	opts.Deps = "ai"
	fs, _, err := NewWithClient(opts, fake).Run(sc)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Fatalf("findings = %+v", fs)
	}
}

func TestAdvisoryFindingsKeepDistinctIDs(t *testing.T) {
	dir := t.TempDir()
	// Two packages in one manifest share a location, so location alone cannot
	// identify the finding.
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"),
		[]byte("torch==2.0.1\nlangchain==1.0.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fake := &fakeClient{
		ids: map[string][]string{
			"torch@2.0.1":     {"GHSA-1"},
			"langchain@1.0.0": {"GHSA-2"},
		},
		adv: map[string]*Advisory{
			"GHSA-1": {ID: "GHSA-1", Summary: "torch RCE", Severity: finding.SeverityHigh},
			"GHSA-2": {ID: "GHSA-2", Summary: "langchain SSRF", Severity: finding.SeverityHigh},
		},
	}
	sc := &scanner.Context{Ctx: context.Background(), WorkingDir: dir}
	opts := DefaultOptions()
	opts.OSPackages = false
	fs, _, err := NewWithClient(opts, fake).Run(sc)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 2 {
		t.Fatalf("findings = %d, want 2: %+v", len(fs), fs)
	}
	if fs[0].Location.Path != fs[1].Location.Path {
		t.Fatalf("test precondition failed: %+v / %+v", fs[0].Location, fs[1].Location)
	}
	if fs[0].ID == fs[1].ID {
		t.Fatalf("advisory findings collide on ID %s", fs[0].ID)
	}
	if fs[0].RuleID != "SBOM-001" || fs[1].RuleID != "SBOM-001" {
		t.Fatalf("rule IDs = %s / %s", fs[0].RuleID, fs[1].RuleID)
	}
}

func TestPackageSpellingVariantsShareOneFinding(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"),
		[]byte("Huggingface_Hub==0.20.0\nhuggingface-hub==0.20.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fake := &fakeClient{
		ids: map[string][]string{"huggingface-hub@0.20.0": {"GHSA-1"}},
		adv: map[string]*Advisory{"GHSA-1": {ID: "GHSA-1", Summary: "hub path traversal", Severity: finding.SeverityHigh}},
	}
	sc := &scanner.Context{Ctx: context.Background(), WorkingDir: dir}
	opts := DefaultOptions()
	opts.OSPackages = false
	fs, _, err := NewWithClient(opts, fake).Run(sc)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 {
		t.Fatalf("PEP 503 variants produced %d findings, want 1: %+v", len(fs), fs)
	}
}

func TestShortBatchResponseIsGapNotClean(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"),
		[]byte("torch==2.0.1\nlangchain==1.0.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Only the first query is answered. The unanswered package is unknown, not
	// clean.
	fake := &fakeClient{
		ids: map[string][]string{"torch@2.0.1": {"GHSA-1"}},
		adv: map[string]*Advisory{"GHSA-1": {ID: "GHSA-1", Severity: finding.SeverityHigh}},
	}
	sc := &scanner.Context{Ctx: context.Background(), WorkingDir: dir}
	opts := DefaultOptions()
	opts.OSPackages = false
	fs, gaps, err := NewWithClient(opts, fake).Run(sc)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 {
		t.Fatalf("findings = %+v", fs)
	}
	if len(gaps) == 0 || gaps[0].Kind != scanner.GapNetwork || !strings.Contains(gaps[0].Reason, "unanswered") {
		t.Fatalf("expected an unanswered-query gap, got %+v", gaps)
	}
}

func TestStaleCacheAdvisoryIsGap(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("torch==2.0.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fake := &fakeClient{
		ids: map[string][]string{"torch@2.0.1": {"GHSA-1"}},
		adv: map[string]*Advisory{"GHSA-1": {ID: "GHSA-1", Severity: finding.SeverityHigh, Stale: true}},
	}
	sc := &scanner.Context{Ctx: context.Background(), WorkingDir: dir}
	opts := DefaultOptions()
	opts.OSPackages = false
	fs, gaps, err := NewWithClient(opts, fake).Run(sc)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 {
		t.Fatalf("findings = %+v", fs)
	}
	found := false
	for _, g := range gaps {
		if g.Kind == scanner.GapNetwork && strings.Contains(g.Reason, "stale") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected a stale-cache gap, got %+v", gaps)
	}
}

func TestEmptyInventoryReportsNotApplicable(t *testing.T) {
	dir := t.TempDir()
	fake := &fakeClient{err: errors.New("must not be called")}
	sc := &scanner.Context{Ctx: context.Background(), WorkingDir: dir}
	opts := DefaultOptions()
	opts.OSPackages = false
	fs, gaps, err := NewWithClient(opts, fake).Run(sc)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Fatalf("findings = %+v", fs)
	}
	if len(gaps) == 0 || gaps[len(gaps)-1].Kind != scanner.GapNotApplicable {
		t.Fatalf("expected a not-applicable gap, got %+v", gaps)
	}
}

func TestGroupAdvisoriesIsDeterministic(t *testing.T) {
	// GHSA-1 and PYSEC-2 describe one CVE; OSV-3 links through the second CVE,
	// so all three must collapse into one group led by the smallest ID.
	build := func() map[string]*Advisory {
		return map[string]*Advisory{
			"OSV-3":   {ID: "OSV-3", Aliases: []string{"CVE-2024-8"}, Severity: finding.SeverityLow},
			"PYSEC-2": {ID: "PYSEC-2", Aliases: []string{"CVE-2024-9", "CVE-2024-8"}, Severity: finding.SeverityMedium},
			"GHSA-1":  {ID: "GHSA-1", Aliases: []string{"CVE-2024-9"}, Severity: finding.SeverityHigh},
		}
	}
	var wantKey, wantRep string
	var wantMap []string
	for run := 0; run < 200; run++ {
		byKey, idToKey := groupAdvisories(build(), nil)
		if len(byKey) != 1 {
			t.Fatalf("groups = %d, want 1: %+v", len(byKey), byKey)
		}
		for k, rep := range byKey {
			if rep.ID != "GHSA-1" {
				t.Fatalf("run %d: representative = %s, want GHSA-1", run, rep.ID)
			}
			if wantKey == "" {
				wantKey, wantRep = k, rep.ID
				for _, id := range []string{"GHSA-1", "PYSEC-2", "OSV-3"} {
					wantMap = append(wantMap, id+"="+idToKey[id])
				}
			} else if k != wantKey {
				t.Fatalf("run %d: key = %s, want %s", run, k, wantKey)
			}
		}
		got := []string{}
		for _, id := range []string{"GHSA-1", "PYSEC-2", "OSV-3"} {
			got = append(got, id+"="+idToKey[id])
		}
		if strings.Join(got, ",") != strings.Join(wantMap, ",") {
			t.Fatalf("run %d: idToKey = %v, want %v", run, got, wantMap)
		}
		if wantRep != "GHSA-1" {
			t.Fatalf("representative drift: %s", wantRep)
		}
	}
}

func TestLockfileSupersedesManifestDeclaration(t *testing.T) {
	dir := t.TempDir()
	manifest := []byte(`{"dependencies":{"openai":"1.0.0","lodash":"4.17.21"}}`)
	lock := []byte(`{"lockfileVersion":3,"packages":{"":{"version":"1.0.0"},"node_modules/openai":{"version":"1.2.0"}}}`)
	if err := os.WriteFile(filepath.Join(dir, "package.json"), manifest, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), lock, 0o644); err != nil {
		t.Fatal(err)
	}
	pkgs, gaps := Discover(context.Background(), Options{Deps: "all", Depth: 3, IncludeDev: true}, dir)
	byName := map[string]Pkg{}
	for _, p := range pkgs {
		if p.Ecosystem != "npm" {
			continue
		}
		if _, dup := byName[p.Name]; dup {
			t.Fatalf("npm %s appears twice in the inventory: %+v", p.Name, pkgs)
		}
		byName[p.Name] = p
	}
	if got := byName["openai"].Version; got != "1.2.0" {
		t.Fatalf("openai version = %s, want the locked 1.2.0: %+v", got, byName)
	}
	if !strings.HasSuffix(byName["openai"].Source, "package-lock.json") {
		t.Fatalf("openai source = %s, want the lockfile", byName["openai"].Source)
	}
	if !byName["openai"].Direct {
		t.Fatal("manifest declaration should keep direct attribution on the locked entry")
	}
	// A declaration the lock does not resolve stays visible.
	if got := byName["lodash"].Version; got != "4.17.21" {
		t.Fatalf("lodash = %+v, want the declared pin kept", byName["lodash"])
	}
	for _, g := range gaps {
		if strings.Contains(g.Reason, "package-lock.json") {
			t.Fatalf("unexpected gap for a resolved directory: %+v", gaps)
		}
	}
}

func TestUpgradeCandidateMustBeatInstalledVersion(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("torch==2.0.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fake := &fakeClient{
		ids: map[string][]string{"torch@2.0.1": {"GHSA-1"}},
		// The advisory's fixed event is below the installed release, so it cannot
		// be presented as the upgrade that resolves it.
		adv: map[string]*Advisory{"GHSA-1": {ID: "GHSA-1", Severity: finding.SeverityHigh, Fixed: []string{"1.9.0"}}},
	}
	sc := &scanner.Context{Ctx: context.Background(), WorkingDir: dir}
	opts := DefaultOptions()
	opts.OSPackages = false
	fs, _, err := NewWithClient(opts, fake).Run(sc)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 {
		t.Fatalf("findings = %+v", fs)
	}
	if fs[0].Remediation == nil {
		t.Fatal("missing remediation")
	}
	if fs[0].Remediation.Command != "" {
		t.Fatalf("bogus upgrade command offered: %s", fs[0].Remediation.Command)
	}
	if _, ok := fs[0].Remediation.Params["fixed"]; ok {
		t.Fatalf("remediation params advertise a non-fixing version: %+v", fs[0].Remediation.Params)
	}
	if !strings.Contains(fs[0].Evidence, "no fixed release above the installed version") {
		t.Fatalf("evidence hides the unusable candidate: %s", fs[0].Evidence)
	}
	if strings.Contains(fs[0].Evidence, "fixed: 1.9.0") {
		t.Fatalf("evidence presents the unusable candidate as a fix: %s", fs[0].Evidence)
	}
}

func TestUnreadableManifestInputsReportGaps(t *testing.T) {
	t.Run("symlink", func(t *testing.T) {
		real := t.TempDir()
		target := filepath.Join(real, "package.json")
		if err := os.WriteFile(target, []byte(`{"dependencies":{"openai":"1.2.0"}}`), 0o644); err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		if err := os.Symlink(target, filepath.Join(dir, "package.json")); err != nil {
			t.Fatal(err)
		}
		pkgs, gaps := Discover(context.Background(), Options{Deps: "all", Depth: 3}, dir)
		for _, p := range pkgs {
			if p.Name == "openai" {
				t.Fatalf("symlinked manifest was read: %+v", pkgs)
			}
		}
		if len(gaps) == 0 || !strings.Contains(gaps[0].Reason, "symlink") {
			t.Fatalf("expected a symlink gap, got %+v", gaps)
		}
	})

	t.Run("oversized", func(t *testing.T) {
		dir := t.TempDir()
		data := make([]byte, maxManifestBytes+1)
		for i := range data {
			data[i] = ' '
		}
		if err := os.WriteFile(filepath.Join(dir, "package.json"), data, 0o644); err != nil {
			t.Fatal(err)
		}
		pkgs, gaps := Discover(context.Background(), Options{Deps: "all", Depth: 3}, dir)
		if len(pkgs) != 0 {
			t.Fatalf("oversized manifest produced packages: %+v", pkgs)
		}
		if len(gaps) == 0 || !strings.Contains(gaps[0].Reason, "per-file read limit") {
			t.Fatalf("expected a size gap, got %+v", gaps)
		}
	})
}
