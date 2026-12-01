package review

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/firacloudtech/enki/internal/finding"
	"github.com/firacloudtech/enki/internal/scanner"
	"github.com/firacloudtech/enki/internal/scanner/sbom"
)

// fakeClient is an OSV stand-in that records the queries it received, so the
// deduplicated union is observable rather than assumed.
type fakeClient struct {
	ids           map[string][]string
	adv           map[string]*sbom.Advisory
	queries       []sbom.Query
	truncateBatch bool
}

func (f *fakeClient) QueryBatch(_ context.Context, qs []sbom.Query) ([][]string, error) {
	if f.truncateBatch && len(qs) > 1 {
		f.queries = append(f.queries, qs...)
		out := make([][]string, len(qs)-1)
		for i := range out {
			out[i] = f.ids[qs[i].Name+"@"+qs[i].Version]
		}
		return out, nil
	}
	f.queries = append(f.queries, qs...)
	out := make([][]string, len(qs))
	for i, q := range qs {
		// A package with no advisories is an answered query with an empty list;
		// a nil entry means OSV never answered, which is a coverage gap.
		if ids, ok := f.ids[q.Name+"@"+q.Version]; ok {
			out[i] = ids
		} else {
			out[i] = []string{}
		}
	}
	return out, nil
}

func (f *fakeClient) Advisory(_ context.Context, id string) (*sbom.Advisory, error) {
	if a, ok := f.adv[id]; ok {
		return a, nil
	}
	return nil, errors.New("missing advisory " + id)
}

func (f *fakeClient) Enrich(context.Context, []*sbom.Advisory) {}

func write(t *testing.T, root, rel, content string) {
	t.Helper()
	path := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func opts(base, head string, client sbom.Client) Options {
	return Options{BaseDir: base, HeadDir: head, Deps: "all", Depth: 3, IncludeDev: true, Client: client}
}

// lockfile builds a v3 npm lock whose packages map pins exact versions. npm
// writes range specifiers into package.json, so the lock is the only exact
// attribution, which is what a review compares.
func lockfile(pkgs map[string]string) string {
	var b strings.Builder
	b.WriteString(`{"lockfileVersion":3,"packages":{"":{"name":"app","version":"1.0.0","dependencies":{`)
	first := true
	for _, key := range sortedKeys(pkgs) {
		if strings.Contains(key, "node_modules/") || key == "" {
			continue
		}
		if !first {
			b.WriteString(",")
		}
		first = false
		b.WriteString(`"` + key + `":"1.0.0"`)
	}
	b.WriteString(`}},`)
	entries := []string{`"":{"name":"app","version":"1.0.0"}`}
	for _, key := range sortedKeys(pkgs) {
		entries = append(entries, `"`+key+`":{"version":"`+pkgs[key]+`"}`)
	}
	b.WriteString(strings.Join(entries, ","))
	b.WriteString("}}")
	return b.String()
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

func TestReviewClassifiesIntroducedExistingResolved(t *testing.T) {
	base := t.TempDir()
	head := t.TempDir()
	write(t, base, "package-lock.json", lockfile(map[string]string{
		"node_modules/openai": "1.0.0", "node_modules/lodash": "4.17.20", "node_modules/bad": "1.0.0",
	}))
	write(t, head, "package-lock.json", lockfile(map[string]string{
		"node_modules/openai": "1.1.0", "node_modules/lodash": "4.17.20", "node_modules/langchain": "0.1.0",
	}))

	fake := &fakeClient{
		ids: map[string][]string{
			"openai@1.0.0": {"GHSA-OPENAI"}, "openai@1.1.0": {"GHSA-OPENAI"},
			"langchain@0.1.0": {"GHSA-LC"}, "bad@1.0.0": {"GHSA-BAD"},
		},
		adv: map[string]*sbom.Advisory{
			"GHSA-OPENAI": {ID: "GHSA-OPENAI", Summary: "provider RCE", Severity: finding.SeverityHigh, Fixed: []string{"2.0.0"}},
			"GHSA-LC":     {ID: "GHSA-LC", Summary: "prompt injection", Severity: finding.SeverityCritical, KEV: true},
			"GHSA-BAD":    {ID: "GHSA-BAD", Summary: "path traversal", Severity: finding.SeverityMedium},
		},
	}
	res, err := Run(context.Background(), opts(base, head, fake))
	if err != nil {
		t.Fatal(err)
	}
	if res.Counts != (Counts{Introduced: 1, Existing: 1, Resolved: 1}) {
		t.Fatalf("counts = %+v, want 1/1/1: %+v", res.Counts, res.Items)
	}
	if !res.Complete {
		t.Fatalf("incomplete coverage for a resolvable comparison: %+v", res.Coverage)
	}
	if res.Verdict.Status != VerdictIntroduced || !res.Verdict.Pass {
		t.Fatalf("informational review verdict = %+v", res.Verdict)
	}
	byName := map[string]Item{}
	for _, it := range res.Items {
		byName[it.Name] = it
	}
	openai := byName["openai"]
	if openai.Status != Existing || !openai.VersionChanged {
		t.Fatalf("a vulnerable-to-vulnerable upgrade must stay existing: %+v", openai)
	}
	if openai.BaseVersion != "1.0.0" || openai.HeadVersion != "1.1.0" {
		t.Fatalf("affected versions lost: %+v", openai)
	}
	if openai.Manifest != "package-lock.json" || openai.Scope != "" {
		t.Fatalf("attribution = %+v", openai)
	}
	if !openai.Direct {
		t.Fatalf("openai is declared by the root package: %+v", openai)
	}
	if openai.Fixed != "2.0.0" {
		t.Fatalf("fixed candidate = %q", openai.Fixed)
	}
	lc := byName["langchain"]
	if lc.Status != Introduced || lc.Severity != finding.SeverityCritical || !lc.KEV {
		t.Fatalf("introduced item = %+v", lc)
	}
	bad := byName["bad"]
	if bad.Status != Resolved || bad.Resolution != ResolutionRemoved {
		t.Fatalf("resolved item = %+v", bad)
	}
	if bad.HeadVersion != "" || bad.BaseVersion != "1.0.0" {
		t.Fatalf("resolved item keeps base evidence only: %+v", bad)
	}
	if res.Items[0].Status != Introduced {
		t.Fatalf("items must lead with what the change introduced: %+v", res.Items)
	}
}

// TestNewAdvisoryIsNotIntroduced proves the single advisory view: one record
// published after the base snapshot applies to both sides, so it is existing
// debt rather than something the change introduced.
func TestNewAdvisoryIsNotIntroduced(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "base")
	head := filepath.Join(dir, "head")
	write(t, base, "requirements.txt", "torch==2.0.1\n")
	write(t, head, "requirements.txt", "torch==2.0.1\n")
	fake := &fakeClient{
		ids: map[string][]string{"torch@2.0.1": {"GHSA-T"}},
		adv: map[string]*sbom.Advisory{"GHSA-T": {ID: "GHSA-T", Severity: finding.SeverityHigh}},
	}
	res, err := Run(context.Background(), opts(base, head, fake))
	if err != nil {
		t.Fatal(err)
	}
	if res.Counts.Introduced != 0 || res.Counts.Existing != 1 {
		t.Fatalf("counts = %+v, want 0 introduced / 1 existing: %+v", res.Counts, res.Items)
	}
	if res.Verdict.Status != VerdictClear || !res.Verdict.Pass {
		t.Fatalf("verdict = %+v", res.Verdict)
	}
}

// TestUnionIsQueriedOnce proves the deduplicated package union: two spellings of
// one PyPI name are one identity, so OSV is asked once for it.
func TestUnionIsQueriedOnce(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "base")
	head := filepath.Join(dir, "head")
	write(t, base, "requirements.txt", "Huggingface_Hub==0.20.0\n")
	write(t, head, "requirements.txt", "huggingface-hub==0.20.0\n")
	fake := &fakeClient{
		ids: map[string][]string{"huggingface-hub@0.20.0": {"GHSA-H"}},
		adv: map[string]*sbom.Advisory{"GHSA-H": {ID: "GHSA-H", Severity: finding.SeverityHigh}},
	}
	res, err := Run(context.Background(), opts(base, head, fake))
	if err != nil {
		t.Fatal(err)
	}
	if len(fake.queries) != 1 {
		t.Fatalf("union queries = %d, want 1: %+v", len(fake.queries), fake.queries)
	}
	if res.Counts.Existing != 1 || res.Counts.Introduced != 0 {
		t.Fatalf("counts = %+v, want one existing attribution: %+v", res.Counts, res.Items)
	}
}

// TestSecondWorkspaceCopyIsIntroduced proves per-manifest attribution: the same
// affected package added to another workspace is a new exposure there.
func TestSecondWorkspaceCopyIsIntroduced(t *testing.T) {
	base := t.TempDir()
	head := t.TempDir()
	write(t, base, "package-lock.json", lockfile(map[string]string{"node_modules/kit": "2.0.0"}))
	write(t, head, "package-lock.json", lockfile(map[string]string{
		"node_modules/kit": "2.0.0", "packages/ui": "1.0.0", "packages/ui/node_modules/kit": "2.0.0",
	}))
	fake := &fakeClient{
		ids: map[string][]string{"kit@2.0.0": {"GHSA-KIT"}},
		adv: map[string]*sbom.Advisory{"GHSA-KIT": {ID: "GHSA-KIT", Severity: finding.SeverityHigh}},
	}
	res, err := Run(context.Background(), opts(base, head, fake))
	if err != nil {
		t.Fatal(err)
	}
	if res.Counts.Introduced != 1 || res.Counts.Existing != 1 {
		t.Fatalf("counts = %+v, want 1 introduced / 1 existing: %+v", res.Counts, res.Items)
	}
	var introduced, existing Item
	for _, it := range res.Items {
		if it.Status == Introduced {
			introduced = it
		} else {
			existing = it
		}
	}
	if introduced.Scope != "packages/ui" {
		t.Fatalf("introduced scope = %q, want the new workspace: %+v", introduced.Scope, introduced)
	}
	if existing.Scope != "" {
		t.Fatalf("existing scope = %q, want the repository root: %+v", existing.Scope, existing)
	}
}

// TestManifestRenameResolvesAsMoved documents the comparison limitation: a moved
// manifest reads as an introduction plus a resolution, never as a verified fix.
func TestManifestRenameResolvesAsMoved(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "base")
	head := filepath.Join(dir, "head")
	write(t, base, "svc-a/requirements.txt", "torch==2.0.1\n")
	write(t, head, "svc-b/requirements.txt", "torch==2.0.1\n")
	fake := &fakeClient{
		ids: map[string][]string{"torch@2.0.1": {"GHSA-T"}},
		adv: map[string]*sbom.Advisory{"GHSA-T": {ID: "GHSA-T", Severity: finding.SeverityHigh}},
	}
	res, err := Run(context.Background(), opts(base, head, fake))
	if err != nil {
		t.Fatal(err)
	}
	if res.Counts.Introduced != 1 || res.Counts.Resolved != 1 {
		t.Fatalf("counts = %+v: %+v", res.Counts, res.Items)
	}
	var resolved *Item
	for i, it := range res.Items {
		if it.Status == Resolved {
			resolved = &res.Items[i]
		}
	}
	if resolved == nil {
		t.Fatal("no resolved item reported the rename")
	}
	if resolved.Resolution != ResolutionMoved {
		t.Fatalf("resolution = %q, want %s: %+v", resolved.Resolution, ResolutionMoved, *resolved)
	}
}

// TestUpgradedResolution distinguishes an upgrade from a removal, which is how a
// reviewer tells a real fix from a dependency that simply disappeared.
func TestUpgradedResolution(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "base")
	head := filepath.Join(dir, "head")
	write(t, base, "requirements.txt", "torch==2.0.1\n")
	write(t, head, "requirements.txt", "torch==2.2.0\n")
	fake := &fakeClient{
		ids: map[string][]string{"torch@2.0.1": {"GHSA-T"}},
		adv: map[string]*sbom.Advisory{"GHSA-T": {ID: "GHSA-T", Severity: finding.SeverityHigh, Fixed: []string{"2.1.0"}}},
	}
	res, err := Run(context.Background(), opts(base, head, fake))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Items) != 1 || res.Items[0].Status != Resolved {
		t.Fatalf("items = %+v", res.Items)
	}
	if res.Items[0].Resolution != ResolutionUpgraded {
		t.Fatalf("resolution = %q, want %s", res.Items[0].Resolution, ResolutionUpgraded)
	}
}

func TestIncompleteCoverageIsNotAPass(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "base")
	head := filepath.Join(dir, "head")
	write(t, base, "requirements.txt", "torch==2.0.1\nlangchain==1.0.0\n")
	write(t, head, "requirements.txt", "torch==2.0.1\nlangchain==1.0.0\n")
	fake := &fakeClient{
		ids: map[string][]string{"torch@2.0.1": {"GHSA-T"}, "langchain@1.0.0": {"GHSA-LC"}},
		adv: map[string]*sbom.Advisory{
			"GHSA-T":  {ID: "GHSA-T", Severity: finding.SeverityHigh},
			"GHSA-LC": {ID: "GHSA-LC", Severity: finding.SeverityHigh},
		},
		truncateBatch: true,
	}
	res, err := Run(context.Background(), opts(base, head, fake))
	if err != nil {
		t.Fatal(err)
	}
	if res.Complete {
		t.Fatalf("an unanswered query was treated as clean: %+v", res.Coverage)
	}
	if res.Verdict.Status != VerdictIncomplete || res.Verdict.Pass {
		t.Fatalf("verdict = %+v, want an incomplete not-passing review", res.Verdict)
	}
	var attributed bool
	for _, g := range res.Coverage {
		if strings.Contains(g.Reason, "unanswered") && g.Side == "advisory" {
			attributed = true
		}
	}
	if !attributed {
		t.Fatalf("advisory gap not attributed to its source: %+v", res.Coverage)
	}
}

// TestOnlyBlockingGapsCountAgainstTheVerdict keeps a declared non-applicability from
// inflating an incomplete verdict: a reviewer needs to know which gaps blocked the
// comparison, not how many notes the scanner made.
func TestOnlyBlockingGapsCountAgainstTheVerdict(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "base")
	head := filepath.Join(dir, "head")
	write(t, base, "requirements.txt", "requests==2.31.0\n")
	write(t, head, "package-lock.json", "{")
	o := opts(base, head, &fakeClient{})
	o.Deps = "ai"
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	blocking := 0
	for _, g := range res.Coverage {
		if g.Kind != scanner.GapNotApplicable {
			blocking++
		}
	}
	if blocking == 0 || blocking == len(res.Coverage) {
		t.Fatalf("fixture must produce both blocking and informational gaps: %+v", res.Coverage)
	}
	want := fmt.Sprintf("%d coverage gap(s) affect this comparison", blocking)
	if !strings.Contains(res.Verdict.Reason, want) {
		t.Fatalf("verdict reason = %q, want %q", res.Verdict.Reason, want)
	}
	out := mustRender(t, res)
	if !strings.Contains(out, "blocks the verdict") || !strings.Contains(out, "informational") {
		t.Fatalf("summary does not separate gap kinds:\n%s", out)
	}
}

func TestStaleAdvisoryFallbackIsSurfaced(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "base")
	head := filepath.Join(dir, "head")
	write(t, base, "requirements.txt", "torch==2.0.1\n")
	write(t, head, "requirements.txt", "torch==2.0.1\n")
	fake := &fakeClient{
		ids: map[string][]string{"torch@2.0.1": {"GHSA-T"}},
		adv: map[string]*sbom.Advisory{"GHSA-T": {ID: "GHSA-T", Severity: finding.SeverityHigh, Stale: true}},
	}
	res, err := Run(context.Background(), opts(base, head, fake))
	if err != nil {
		t.Fatal(err)
	}
	var stale bool
	for _, g := range res.Coverage {
		if strings.Contains(g.Reason, "stale") {
			stale = true
		}
	}
	if !stale {
		t.Fatalf("stale fallback hidden: %+v", res.Coverage)
	}
	if res.Complete || res.Verdict.Pass {
		t.Fatalf("stale advisory data reported as a complete review: %+v", res.Verdict)
	}
}

func TestMissingSnapshotIsAnError(t *testing.T) {
	dir := t.TempDir()
	_, err := Run(context.Background(), opts(filepath.Join(dir, "absent"), dir, &fakeClient{}))
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
	_, err = Run(context.Background(), opts(dir, filepath.Join(dir, "absent"), &fakeClient{}))
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("head err = %v, want ErrNotFound", err)
	}
}

func TestNoSupportedInputsIsDistinctFromClean(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "base")
	head := filepath.Join(dir, "head")
	write(t, base, "README.md", "# nothing here")
	write(t, head, "README.md", "# nothing here")
	fake := &fakeClient{}
	res, err := Run(context.Background(), opts(base, head, fake))
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict.Status != VerdictNotApplicable {
		t.Fatalf("verdict = %+v, want not-applicable", res.Verdict)
	}
	if !strings.Contains(res.Verdict.Reason, "not a claim of clean dependencies") {
		t.Fatalf("reason conflates no inputs with a clean result: %q", res.Verdict.Reason)
	}
	if len(fake.queries) != 0 {
		t.Fatalf("no queryable packages but %d queries were made", len(fake.queries))
	}
}

// TestSnapshotScopeExcludesMachineState proves the review inventory is the
// repository alone: an installed tree is not a declaration, and no package
// manager runs during a review.
func TestSnapshotScopeExcludesMachineState(t *testing.T) {
	base := t.TempDir()
	head := t.TempDir()
	write(t, base, "node_modules/lodash/package.json", `{"name":"lodash","version":"4.17.20"}`)
	write(t, head, "node_modules/lodash/package.json", `{"name":"lodash","version":"4.17.20"}`)
	fake := &fakeClient{}
	res, err := Run(context.Background(), opts(base, head, fake))
	if err != nil {
		t.Fatal(err)
	}
	if res.Base.Packages != 0 || res.Head.Packages != 0 {
		t.Fatalf("inventories = %+v / %+v, want the machine state excluded", res.Base, res.Head)
	}
	for _, it := range res.Items {
		if it.Ecosystem == "OS" {
			t.Fatalf("OS inventory entered a snapshot comparison: %+v", it)
		}
	}
}

func TestFailOnGatesIntroducedFindings(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "base")
	head := filepath.Join(dir, "head")
	write(t, base, "requirements.txt", "torch==2.0.1\n")
	write(t, head, "requirements.txt", "torch==2.0.1\nlangchain==1.0.0\n")
	fake := func() *fakeClient {
		return &fakeClient{
			ids: map[string][]string{"torch@2.0.1": {"GHSA-T"}, "langchain@1.0.0": {"GHSA-LC"}},
			adv: map[string]*sbom.Advisory{
				"GHSA-T":  {ID: "GHSA-T", Severity: finding.SeverityHigh},
				"GHSA-LC": {ID: "GHSA-LC", Severity: finding.SeverityMedium},
			},
		}
	}
	medium := finding.SeverityMedium
	o := opts(base, head, fake())
	o.FailOn = &medium
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Verdict.Tripped || res.Verdict.Pass {
		t.Fatalf("verdict = %+v, want a tripped gate", res.Verdict)
	}
	if res.Verdict.FailOn != "MEDIUM" {
		t.Fatalf("fail-on echoed as %q", res.Verdict.FailOn)
	}
	high := finding.SeverityHigh
	o = opts(base, head, fake())
	o.FailOn = &high
	res, err = Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict.Tripped || !res.Verdict.Pass {
		t.Fatalf("a medium introduction must not trip a high gate: %+v", res.Verdict)
	}
}

func TestItemBoundTruncatesWithoutLosingCounts(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "base")
	head := filepath.Join(dir, "head")
	write(t, base, "requirements.txt", "torch==2.0.1\n")
	names := []string{"langchain", "transformers", "tokenizers", "safetensors", "peft"}
	var headLines strings.Builder
	for _, n := range names {
		headLines.WriteString(n + "==1.0.0\n")
	}
	write(t, head, "requirements.txt", headLines.String())
	ids := map[string][]string{}
	advs := map[string]*sbom.Advisory{}
	for i, n := range names {
		id := "GHSA-" + string(rune('A'+i))
		ids[n+"@1.0.0"] = []string{id}
		advs[id] = &sbom.Advisory{ID: id, Severity: finding.SeverityHigh}
	}
	fake := &fakeClient{ids: ids, adv: advs}
	o := opts(base, head, fake)
	o.MaxItems = 2
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Items) != 2 || !res.Truncated {
		t.Fatalf("items = %d (truncated %v), want 2 bounded items", len(res.Items), res.Truncated)
	}
	if res.Counts.Introduced != len(names) {
		t.Fatalf("counts = %+v, want the full %d introduced before the bound", res.Counts, len(names))
	}
	if !strings.Contains(mustRender(t, res), "truncated") {
		t.Fatal("rendered summary hides the bound")
	}
}

func TestComparisonIsDeterministic(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "base")
	head := filepath.Join(dir, "head")
	write(t, base, "package-lock.json", lockfile(map[string]string{
		"node_modules/openai": "1.0.0", "node_modules/util": "1.0.0", "node_modules/bad": "1.0.0",
		"packages/ui": "1.0.0", "packages/ui/node_modules/kit": "2.0.0",
	}))
	write(t, head, "package-lock.json", lockfile(map[string]string{
		"node_modules/openai": "1.1.0", "node_modules/util": "1.0.0", "node_modules/langchain": "0.1.0",
		"packages/ui": "1.0.0", "packages/ui/node_modules/kit": "2.0.0",
	}))
	fake := &fakeClient{
		ids: map[string][]string{
			"openai@1.0.0": {"GHSA-A"}, "openai@1.1.0": {"GHSA-A"}, "util@1.0.0": {"GHSA-E"},
			"bad@1.0.0": {"GHSA-B"}, "langchain@0.1.0": {"GHSA-C"}, "kit@2.0.0": {"GHSA-D"},
		},
		adv: map[string]*sbom.Advisory{
			"GHSA-A": {ID: "GHSA-A", Severity: finding.SeverityHigh},
			"GHSA-B": {ID: "GHSA-B", Severity: finding.SeverityCritical},
			"GHSA-C": {ID: "GHSA-C", Severity: finding.SeverityMedium},
			"GHSA-D": {ID: "GHSA-D", Severity: finding.SeverityLow},
			"GHSA-E": {ID: "GHSA-E", Severity: finding.SeverityHigh},
		},
	}
	var want []byte
	for run := 0; run < 30; run++ {
		res, err := Run(context.Background(), opts(base, head, &fakeClient{ids: fake.ids, adv: fake.adv}))
		if err != nil {
			t.Fatal(err)
		}
		if run == 0 {
			if res.Counts != (Counts{Introduced: 1, Existing: 3, Resolved: 1}) {
				t.Fatalf("counts = %+v, want 1/2/1: %+v", res.Counts, res.Items)
			}
			if res.Items[0].Name != "langchain" || res.Items[1].Name != "openai" {
				t.Fatalf("order = %+v, want introduced first then severity then name", res.Items)
			}
		}
		var buf bytes.Buffer
		if err := res.WriteJSON(&buf); err != nil {
			t.Fatal(err)
		}
		if want == nil {
			want = buf.Bytes()
			continue
		}
		if !bytes.Equal(want, buf.Bytes()) {
			t.Fatalf("run %d produced a different result:\n%s\n%s", run, want, buf.Bytes())
		}
	}
}

// TestRenderedSummaryNeutralizesInjectedFields covers the CI summary contract:
// package names and upstream text arrive from a repository and an advisory
// service, and must not add lines or terminal escapes to rendered output.
func TestRenderedSummaryNeutralizesInjectedFields(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "base")
	head := filepath.Join(dir, "head")
	write(t, base, "README.md", "# clean base")
	// JSON decodes these escapes back into a newline and a pipe, so the decoded
	// package name is the hostile value the renderer must neutralize.
	write(t, head, "package-lock.json", `{"lockfileVersion":3,"packages":{`+
		`"":{"name":"app","version":"1.0.0"},`+
		`"node_modules/ev\nil|x[click](https://evil.example)":{"version":"1.0.0"}}}`)
	hostileName := "ev\nil|x[click](https://evil.example)"
	hostileID := "GHSA-X\x1b[31m"
	fake := &fakeClient{
		ids: map[string][]string{hostileName + "@1.0.0": {hostileID}},
		adv: map[string]*sbom.Advisory{hostileID: {ID: hostileID, Severity: finding.SeverityCritical,
			Summary: "injected | [link](https://evil.example) \x1b[31mred\x1b[0m"}},
	}
	res, err := Run(context.Background(), opts(base, head, fake))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Items) != 1 || res.Items[0].Status != Introduced {
		t.Fatalf("items = %+v (coverage %+v)", res.Items, res.Coverage)
	}
	out := mustRender(t, res)
	if strings.Contains(out, "\x1b") {
		t.Fatalf("rendered summary carries a terminal escape: %q", out)
	}
	if strings.Contains(out, "[click](") || strings.Contains(out, "[link](") {
		t.Fatalf("rendered summary carries markdown link syntax: %q", out)
	}
	if !strings.Contains(out, "\\|") {
		t.Fatalf("rendered summary did not escape a cell separator: %q", out)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.ContainsAny(line, "\x00\r") {
			t.Fatalf("injected control character survived: %q", line)
		}
	}
	if lines := len(strings.Split(strings.TrimRight(out, "\n"), "\n")); lines > 12 {
		t.Fatalf("rendered summary grew past its bound: %d lines\n%s", lines, out)
	}
	// JSON keeps the advisory text intact for machine consumers, bounded.
	var buf bytes.Buffer
	if err := res.WriteJSON(&buf); err != nil {
		t.Fatal(err)
	}
	var decoded Result
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Schema != Schema {
		t.Fatalf("schema = %q, want %q", decoded.Schema, Schema)
	}
	if !strings.Contains(decoded.Items[0].Summary, "\x1b[31m") {
		t.Fatalf("machine output stripped text it should only bound: %q", decoded.Items[0].Summary)
	}
}

func mustRender(t *testing.T, res *Result) string {
	t.Helper()
	var buf bytes.Buffer
	if err := res.Write(&buf); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

// TestRunRecordsComparedRevisions covers the published review contract: the record
// has to name the commits a change touched, not only the temporary directories an
// orchestrator happened to check them out into.
func TestRunRecordsComparedRevisions(t *testing.T) {
	base, head := t.TempDir(), t.TempDir()
	write(t, base, "requirements.txt", "torch==2.0.1\n")
	write(t, head, "requirements.txt", "torch==2.0.1\n")

	fake := &fakeClient{}
	o := opts(base, head, fake)
	o.BaseCommit = "AbCdEf1234567890ABCD"
	o.HeadCommit = "1234567890abcdef1234567890ABCDEF"
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if res.Base.Commit != "abcdef1234567890abcd" || res.Head.Commit != "1234567890abcdef1234567890abcdef" {
		t.Fatalf("commits = %q / %q, want lowercased inputs", res.Base.Commit, res.Head.Commit)
	}
	out := mustRender(t, res)
	if !strings.Contains(out, "revisions: base abcdef1234567890abcd · head 1234567890abcdef1234567890abcdef") {
		t.Fatalf("summary does not name the compared revisions:\n%s", out)
	}

	var buf bytes.Buffer
	if err := res.WriteJSON(&buf); err != nil {
		t.Fatal(err)
	}
	var decoded Result
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Base.Commit != res.Base.Commit || decoded.Head.Commit != res.Head.Commit {
		t.Fatalf("JSON commits = %q / %q, want %q / %q",
			decoded.Base.Commit, decoded.Head.Commit, res.Base.Commit, res.Head.Commit)
	}
}

// TestRunOmitsRevisionsWhenNotSupplied keeps an unattributed comparison honest: the
// summary must not imply a commit was compared.
func TestRunOmitsRevisionsWhenNotSupplied(t *testing.T) {
	base, head := t.TempDir(), t.TempDir()
	write(t, base, "requirements.txt", "torch==2.0.1\n")
	write(t, head, "requirements.txt", "torch==2.0.1\n")
	res, err := Run(context.Background(), opts(base, head, &fakeClient{}))
	if err != nil {
		t.Fatal(err)
	}
	if res.Base.Commit != "" || res.Head.Commit != "" {
		t.Fatalf("unsupplied commits were recorded: %q / %q", res.Base.Commit, res.Head.Commit)
	}
	if out := mustRender(t, res); strings.Contains(out, "revisions:") {
		t.Fatalf("summary claims revisions it does not have:\n%s", out)
	}
}

func TestRunRejectsUnusableCommitLabels(t *testing.T) {
	base, head := t.TempDir(), t.TempDir()
	write(t, base, "requirements.txt", "torch==2.0.1\n")
	write(t, head, "requirements.txt", "torch==2.0.1\n")

	for _, tc := range []struct{ name, sha string }{
		{"ref", "main"},
		{"short", "deadbe"},
		{"nonhex", "deadbeeg"},
		{"long", strings.Repeat("a", 65)},
		{"separator", "deadbeef;rm -rf"},
		{"path", "deadbeef/../"},
	} {
		for _, side := range []string{"base", "head"} {
			fake := &fakeClient{}
			o := opts(base, head, fake)
			if side == "base" {
				o.BaseCommit = tc.sha
			} else {
				o.HeadCommit = tc.sha
			}
			res, err := Run(context.Background(), o)
			if err == nil || res != nil {
				t.Fatalf("%s %s %q: err = %v, want rejection", side, tc.name, tc.sha, err)
			}
			if !strings.Contains(err.Error(), "invalid --"+side+"-commit") {
				t.Fatalf("%s %s %q: err = %v, want the flag named", side, tc.name, tc.sha, err)
			}
			// Unusable input must fail before any advisory work, not after it.
			if len(fake.queries) != 0 {
				t.Fatalf("%s %s %q queried OSV anyway: %d queries", side, tc.name, tc.sha, len(fake.queries))
			}
		}
	}
}
