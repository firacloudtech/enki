// Package review compares two dependency snapshots of the same repository and
// reports what the change introduced, kept, or resolved.
//
// The comparison never reuses rendered findings or their IDs: a dependency
// finding is identified by manifest location in reports whose identity does not
// distinguish two advisories in one manifest. Review therefore compares the
// repository-relative attribution, the ecosystem-normalized package name, and
// the canonical advisory identity, and keeps affected versions as evidence.
package review

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/firacloudtech/enki/internal/finding"
	"github.com/firacloudtech/enki/internal/scanner"
	"github.com/firacloudtech/enki/internal/scanner/sbom"
)

// Schema versions the emitted review result. Consumers switch on it rather than
// inferring the shape from field presence.
const Schema = "enki-review/1"

// DefaultMaxItems bounds the items carried by a result so one broad upgrade
// cannot produce an unbounded report or CI summary.
const DefaultMaxItems = 300

const maxFieldRunes = 400

// maxRenderedRows bounds one rendered summary. The JSON result keeps every
// attribution the comparison found.
const maxRenderedRows = 40

// ErrNotFound reports a snapshot directory that is missing or not a directory.
// A review over a missing snapshot establishes nothing, so it is an error rather
// than a comparison against an empty tree.
var ErrNotFound = errors.New("snapshot directory is missing or not a directory")

// Status classifies one affected attribution against a comparison.
type Status string

const (
	// Introduced is affected in the head snapshot only.
	Introduced Status = "introduced"
	// Existing is affected in both snapshots.
	Existing Status = "existing"
	// Resolved is affected in the base snapshot only.
	Resolved Status = "resolved"
)

// Resolution explains why a base-side affected attribution no longer applies.
const (
	// ResolutionUpgraded means the same manifest and scope still requires the
	// package, at a version the shared advisory view does not flag.
	ResolutionUpgraded = "upgraded"
	// ResolutionRemoved means no snapshot-side attribution requires it any more.
	ResolutionRemoved = "removed"
	// ResolutionMoved means the attribution changed shape, for example a manifest
	// rename or a different spelling, so removal is not evidence of a fix.
	ResolutionMoved = "moved"
)

// VerdictStatus is the overall outcome of a comparison.
type VerdictStatus string

const (
	// VerdictClear means required coverage completed and nothing was introduced.
	VerdictClear VerdictStatus = "clear"
	// VerdictIntroduced means the change introduced affected attributions.
	VerdictIntroduced VerdictStatus = "introduced"
	// VerdictIncomplete means required coverage failed, so the comparison is not
	// a statement that the project is clean.
	VerdictIncomplete VerdictStatus = "incomplete"
	// VerdictNotApplicable means neither snapshot contained a supported dependency
	// input, which is not the same as a clean result.
	VerdictNotApplicable VerdictStatus = "not-applicable"
)

// Options bounds one review operation.
type Options struct {
	BaseDir string
	HeadDir string
	// BaseCommit and HeadCommit name the revisions the directories hold. They are
	// supplied by whoever created the snapshots, because a review is read-only and
	// never runs git in the tree under review: a repository can influence the
	// configuration of a git command run inside it.
	BaseCommit string
	HeadCommit string
	// Deps is the dependency scope, "all" or "ai".
	Deps string
	// Depth bounds the directory walk of each snapshot.
	Depth int
	// IncludeDev keeps development-only dependencies in the inventory.
	IncludeDev bool
	// FailOn gates the result on introduced findings. Nil reports informationally.
	FailOn *finding.Severity
	// MaxItems bounds the emitted items. Zero uses DefaultMaxItems.
	MaxItems int
	// Client overrides the advisory source, used by tests.
	Client sbom.Client
}

// Snapshot describes one side of the comparison.
type Snapshot struct {
	Side     string `json:"side"`
	Path     string `json:"path"`
	Commit   string `json:"commit,omitempty"`
	Packages int    `json:"packages"`
	Affected int    `json:"affectedAttributions"`
}

// Item is one affected attribution with its comparison outcome.
type Item struct {
	Status         Status           `json:"status"`
	Ecosystem      string           `json:"ecosystem"`
	Name           string           `json:"name"`
	Advisory       string           `json:"advisory"`
	Severity       finding.Severity `json:"severity"`
	Manifest       string           `json:"manifest"`
	Scope          string           `json:"scope,omitempty"`
	Summary        string           `json:"summary,omitempty"`
	BaseVersion    string           `json:"baseVersion,omitempty"`
	HeadVersion    string           `json:"headVersion,omitempty"`
	VersionChanged bool             `json:"versionChanged,omitempty"`
	Resolution     string           `json:"resolution,omitempty"`
	Direct         bool             `json:"direct,omitempty"`
	Dev            bool             `json:"dev,omitempty"`
	Runtime        bool             `json:"runtime,omitempty"`
	DevUnknown     bool             `json:"devUnknown,omitempty"`
	RequiredBy     []string         `json:"requiredBy,omitempty"`
	Fixed          string           `json:"fixedCandidate,omitempty"`
	KEV            bool             `json:"kev,omitempty"`
	EPSS           float64          `json:"epss,omitempty"`
}

// Gap is a coverage gap tagged with the side that produced it.
type Gap struct {
	Side   string `json:"side"`
	Module string `json:"module"`
	Kind   string `json:"kind"`
	Reason string `json:"reason"`
}

// Counts totals the full comparison, including items a bound removed.
type Counts struct {
	Introduced int `json:"introduced"`
	Existing   int `json:"existing"`
	Resolved   int `json:"resolved"`
}

// Verdict is the gate-facing outcome of a comparison.
type Verdict struct {
	Status  VerdictStatus `json:"status"`
	Pass    bool          `json:"pass"`
	Tripped bool          `json:"tripped"`
	FailOn  string        `json:"failOn,omitempty"`
	Reason  string        `json:"reason"`
}

// Result is a versioned change-aware review outcome.
type Result struct {
	Schema    string   `json:"schema"`
	Base      Snapshot `json:"base"`
	Head      Snapshot `json:"head"`
	Counts    Counts   `json:"counts"`
	Items     []Item   `json:"items"`
	Coverage  []Gap    `json:"coverage,omitempty"`
	Complete  bool     `json:"complete"`
	Truncated bool     `json:"truncated,omitempty"`
	Verdict   Verdict  `json:"verdict"`
}

// affectedKey identifies one attribution for comparison. The version is absent
// on purpose: an upgrade that stays inside the same advisory is existing debt,
// not a newly introduced finding.
type affectedKey struct {
	manifest string
	scope    string
	name     string
	advisory string
}

// evidence carries the per-side facts an item reports.
type evidence struct {
	ecosystem  string
	display    string
	versions   []string
	summary    string
	severity   finding.Severity
	direct     bool
	dev        bool
	runtime    bool
	devUnknown bool
	requiredBy []string
	fixed      string
	kev        bool
	epss       float64
}

type side struct {
	dir      string
	pkgs     []sbom.Pkg
	affected map[affectedKey]*evidence
	gaps     []Gap
}

// Run discovers both snapshots, resolves advisories once over their deduplicated
// union, and compares the two affected views.
func Run(ctx context.Context, opts Options) (*Result, error) {
	if st, err := os.Stat(opts.BaseDir); err != nil || !st.IsDir() {
		return nil, fmt.Errorf("%w: base %s", ErrNotFound, opts.BaseDir)
	}
	if st, err := os.Stat(opts.HeadDir); err != nil || !st.IsDir() {
		return nil, fmt.Errorf("%w: head %s", ErrNotFound, opts.HeadDir)
	}
	for _, c := range []struct{ side, sha string }{{"base", opts.BaseCommit}, {"head", opts.HeadCommit}} {
		if !validCommit(c.sha) {
			return nil, fmt.Errorf("invalid --%s-commit %q: expected a 7-64 character hex SHA", c.side, c.sha)
		}
	}
	client := opts.Client
	if client == nil {
		client = sbom.NewClient()
	}

	base, err := discoverSide(ctx, opts, "base", opts.BaseDir)
	if err != nil {
		return nil, err
	}
	head, err := discoverSide(ctx, opts, "head", opts.HeadDir)
	if err != nil {
		return nil, err
	}

	// One advisory view serves both sides: a record published after the base
	// snapshot was taken affects both, so it is existing debt rather than
	// something this change introduced.
	view, advGaps := advisoryView(ctx, client, base, head)
	annotate(base, view)
	annotate(head, view)

	return assemble(opts, base, head, advGaps), nil
}

func discoverSide(ctx context.Context, opts Options, label, dir string) (*side, error) {
	if opts.Deps != "all" && opts.Deps != "ai" {
		return nil, fmt.Errorf("invalid dependency scope %q (use all or ai)", opts.Deps)
	}
	disc := sbom.Options{
		Deps:       opts.Deps,
		Roots:      []string{dir},
		Depth:      opts.Depth,
		IncludeDev: opts.IncludeDev,
		// A snapshot review compares the repository, so machine-wide state stays
		// out of both sides and no package manager is invoked.
		IncludeGlobal:   false,
		ScanNodeModules: false,
		OSPackages:      false,
	}
	pkgs, gaps := sbom.Discover(ctx, disc, dir)
	s := &side{dir: dir, pkgs: inScope(pkgs, opts.Deps), affected: map[affectedKey]*evidence{}}
	for _, g := range gaps {
		s.gaps = append(s.gaps, Gap{Side: label, Module: g.Module,
			Kind: string(g.Kind), Reason: clip(g.Reason)})
	}
	return s, nil
}

// inScope applies the declared dependency scope to a discovered inventory.
func inScope(pkgs []sbom.Pkg, deps string) []sbom.Pkg {
	if deps != "ai" {
		return pkgs
	}
	out := make([]sbom.Pkg, 0, len(pkgs))
	for _, p := range pkgs {
		if sbom.IsAIPackage(p.Ecosystem, p.Name) {
			out = append(out, p)
		}
	}
	return out
}

// advisoryView queries the deduplicated union of both inventories once and keys
// the result by normalized package identity.
func advisoryView(ctx context.Context, client sbom.Client, sides ...*side) (map[string][]*sbom.Advisory, []Gap) {
	union := map[string]sbom.Pkg{}
	refs := map[string]string{}
	for _, s := range sides {
		for _, p := range s.pkgs {
			id := sbom.IdentityKey(p)
			if _, ok := union[id]; ok {
				continue
			}
			union[id] = p
			refs[sbom.PkgRef(p)] = id
		}
	}
	pkgs := make([]sbom.Pkg, 0, len(union))
	for _, p := range union {
		pkgs = append(pkgs, p)
	}
	sort.Slice(pkgs, func(i, j int) bool {
		if pkgs[i].Ecosystem != pkgs[j].Ecosystem {
			return pkgs[i].Ecosystem < pkgs[j].Ecosystem
		}
		if pkgs[i].Name != pkgs[j].Name {
			return pkgs[i].Name < pkgs[j].Name
		}
		return pkgs[i].Version < pkgs[j].Version
	})

	byRef, gaps := sbom.LookupAdvisories(ctx, client, pkgs)
	view := make(map[string][]*sbom.Advisory, len(byRef))
	for ref, advs := range byRef {
		if id, ok := refs[ref]; ok {
			view[id] = advs
		}
	}
	out := make([]Gap, 0, len(gaps))
	for _, g := range gaps {
		out = append(out, Gap{Side: "advisory", Module: g.Module,
			Kind: string(g.Kind), Reason: clip(g.Reason)})
	}
	return view, out
}

// annotate records every affected attribution for one side with the manifest and
// scope that attribute it.
func annotate(s *side, view map[string][]*sbom.Advisory) {
	for _, p := range s.pkgs {
		advs := view[sbom.IdentityKey(p)]
		if len(advs) == 0 {
			continue
		}
		for _, a := range advs {
			for _, o := range occurrencesOf(p) {
				key := affectedKey{manifest: o.Manifest, scope: o.Scope,
					name: sbom.NameKey(p), advisory: a.ID}
				ev := s.affected[key]
				if ev == nil {
					ev = &evidence{ecosystem: p.Ecosystem, display: p.Name,
						summary: clip(a.Summary)}
					s.affected[key] = ev
				}
				ev.addVersion(p.Version)
				ev.direct = ev.direct || o.Direct
				ev.dev = ev.dev || o.Dev
				ev.runtime = ev.runtime || (o.Runtime && !o.DevUnknown)
				ev.devUnknown = ev.devUnknown || o.DevUnknown
				ev.requiredBy = appendUnique(ev.requiredBy, o.RequiredBy)
				if c := sbom.FixedCandidate(p, a); c != "" &&
					(ev.fixed == "" || sbom.CompareVersions(c, ev.fixed) > 0) {
					ev.fixed = c
				}
				if sev := sbom.AdvisorySeverity(a); ev.severity == "" || sev.Order() > ev.severity.Order() {
					ev.severity = sev
				}
				ev.kev = ev.kev || a.KEV
				if a.EPSS > ev.epss {
					ev.epss = a.EPSS
				}
			}
		}
	}
}

// occurrencesOf returns the per-manifest attribution of a package, falling back
// to the file that produced it when a parser reported none.
func occurrencesOf(p sbom.Pkg) []sbom.Occurrence {
	if len(p.Occurrences) > 0 {
		return p.Occurrences
	}
	return []sbom.Occurrence{{Manifest: filepath.Base(p.Source), Direct: p.Direct,
		Dev: p.Dev, Runtime: !p.Dev && !p.Optional, Optional: p.Optional,
		DevUnknown: !p.Dev && !p.Optional}}
}

func (e *evidence) addVersion(v string) {
	if v == "" {
		return
	}
	for _, existing := range e.versions {
		if existing == v {
			return
		}
	}
	e.versions = append(e.versions, v)
	sort.Strings(e.versions)
}

// validCommit accepts an empty value or a 7-64 character hex SHA. The bound is the
// one a published review summary has to survive on the service side, so checking
// it here turns a typo into a clear local error instead of a rejected upload.
func validCommit(sha string) bool {
	if sha == "" {
		return true
	}
	if len(sha) < 7 || len(sha) > 64 {
		return false
	}
	return strings.IndexFunc(sha, func(r rune) bool {
		return !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F'))
	}) < 0
}

func assemble(opts Options, base, head *side, advGaps []Gap) *Result {
	maxItems := opts.MaxItems
	if maxItems <= 0 {
		maxItems = DefaultMaxItems
	}
	res := &Result{Schema: Schema}
	res.Base = Snapshot{Side: "base", Path: base.dir, Commit: strings.ToLower(opts.BaseCommit), Packages: len(base.pkgs), Affected: len(base.affected)}
	res.Head = Snapshot{Side: "head", Path: head.dir, Commit: strings.ToLower(opts.HeadCommit), Packages: len(head.pkgs), Affected: len(head.affected)}
	res.Coverage = dedupeGaps(append(append(append([]Gap{}, base.gaps...), head.gaps...), advGaps...))
	res.Complete = coverageComplete(res.Coverage)

	for key, hev := range head.affected {
		if bev, ok := base.affected[key]; ok {
			res.addItem(existingItem(key, bev, hev))
			continue
		}
		res.addItem(introducedItem(key, hev))
	}
	for key, bev := range base.affected {
		if _, ok := head.affected[key]; ok {
			continue
		}
		res.addItem(resolvedItem(key, bev, head))
	}

	sort.SliceStable(res.Items, func(i, j int) bool { return lessItem(res.Items[i], res.Items[j]) })
	if len(res.Items) > maxItems {
		res.Truncated = true
		res.Items = res.Items[:maxItems]
	}
	res.Verdict = res.judge(opts.FailOn, base, head)
	return res
}

func (r *Result) addItem(it Item) {
	switch it.Status {
	case Introduced:
		r.Counts.Introduced++
	case Existing:
		r.Counts.Existing++
	case Resolved:
		r.Counts.Resolved++
	}
	r.Items = append(r.Items, it)
}

func newItem(key affectedKey, ev *evidence) Item {
	return Item{
		Ecosystem: ev.ecosystem, Name: ev.display, Advisory: key.advisory,
		Severity: ev.severity, Manifest: key.manifest, Scope: key.scope,
		Summary: ev.summary, Direct: ev.direct, Dev: ev.dev, Runtime: ev.runtime,
		DevUnknown: ev.devUnknown, RequiredBy: ev.requiredBy, Fixed: ev.fixed,
		KEV: ev.kev, EPSS: ev.epss,
		HeadVersion: strings.Join(ev.versions, ", "),
	}
}

func existingItem(key affectedKey, base, head *evidence) Item {
	it := newItem(key, head)
	it.Status = Existing
	it.BaseVersion = strings.Join(base.versions, ", ")
	it.VersionChanged = !sameVersions(base.versions, head.versions)
	return it
}

func introducedItem(key affectedKey, head *evidence) Item {
	it := newItem(key, head)
	it.Status = Introduced
	return it
}

// resolvedItem reports the base side only: the head snapshot does not carry the
// attribution, so its version belongs to the base evidence.
func resolvedItem(key affectedKey, base *evidence, head *side) Item {
	it := newItem(key, base)
	it.Status = Resolved
	it.BaseVersion = it.HeadVersion
	it.HeadVersion = ""
	it.Fixed = ""
	it.Resolution = resolution(key, head)
	return it
}

// resolution distinguishes an upgrade from a removal. A renamed manifest or a
// re-spelled dependency resolves to "moved", which the summary reports as an
// attribution change rather than as a verified fix.
func resolution(key affectedKey, head *side) string {
	seenName := false
	for _, p := range head.pkgs {
		if sbom.NameKey(p) != key.name {
			continue
		}
		seenName = true
		for _, o := range occurrencesOf(p) {
			if o.Manifest == key.manifest && o.Scope == key.scope {
				return ResolutionUpgraded
			}
		}
	}
	if seenName {
		return ResolutionMoved
	}
	return ResolutionRemoved
}

func (r *Result) judge(threshold *finding.Severity, base, head *side) Verdict {
	v := Verdict{Status: VerdictClear, Pass: true}
	if blocking := blockingGaps(r.Coverage); len(blocking) > 0 {
		v.Status = VerdictIncomplete
		v.Pass = false
		v.Reason = fmt.Sprintf("%d coverage gap(s) affect this comparison; an incomplete review is not a pass", len(blocking))
		return v
	}
	if len(base.pkgs) == 0 && len(head.pkgs) == 0 {
		v.Status = VerdictNotApplicable
		v.Reason = "no supported dependency manifests were discovered in either snapshot; this is not a claim of clean dependencies"
		return v
	}
	if threshold != nil {
		v.FailOn = string(*threshold)
	}
	if r.Counts.Introduced > 0 {
		v.Status = VerdictIntroduced
		v.Reason = fmt.Sprintf("%d affected dependency attribution(s) introduced by this change", r.Counts.Introduced)
		if threshold != nil && r.hasIntroducedAtOrAbove(*threshold) {
			v.Pass = false
			v.Tripped = true
			v.Reason += fmt.Sprintf(" at or above --fail-on %s", *threshold)
		}
		return v
	}
	v.Reason = fmt.Sprintf("no new affected dependencies · %d existing · %d resolved",
		r.Counts.Existing, r.Counts.Resolved)
	return v
}

func (r *Result) hasIntroducedAtOrAbove(threshold finding.Severity) bool {
	for _, it := range r.Items {
		if it.Status == Introduced && it.Severity.Order() >= threshold.Order() {
			return true
		}
	}
	return false
}

// blockingGaps are the gaps that leave the outcome unknown. Permission,
// unsupported, truncated, network and error gaps mean the comparison could not be
// made; a declared non-applicability is a complete answer to a question that was
// asked, so it does not block a verdict.
func blockingGaps(gaps []Gap) []Gap {
	out := make([]Gap, 0, len(gaps))
	for _, g := range gaps {
		if g.Kind != scanner.GapNotApplicable {
			out = append(out, g)
		}
	}
	return out
}

func coverageComplete(gaps []Gap) bool {
	return len(blockingGaps(gaps)) == 0
}

func dedupeGaps(gaps []Gap) []Gap {
	seen := map[Gap]bool{}
	out := make([]Gap, 0, len(gaps))
	for _, g := range gaps {
		if seen[g] {
			continue
		}
		seen[g] = true
		out = append(out, g)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Side != out[j].Side {
			return out[i].Side < out[j].Side
		}
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Reason < out[j].Reason
	})
	return out
}

var statusOrder = map[Status]int{Introduced: 0, Existing: 1, Resolved: 2}

func lessItem(a, b Item) bool {
	if statusOrder[a.Status] != statusOrder[b.Status] {
		return statusOrder[a.Status] < statusOrder[b.Status]
	}
	if a.Severity.Order() != b.Severity.Order() {
		return a.Severity.Order() > b.Severity.Order()
	}
	if a.Ecosystem != b.Ecosystem {
		return a.Ecosystem < b.Ecosystem
	}
	if n := strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)); n != 0 {
		return n < 0
	}
	if a.Manifest != b.Manifest {
		return a.Manifest < b.Manifest
	}
	if a.Scope != b.Scope {
		return a.Scope < b.Scope
	}
	return a.Advisory < b.Advisory
}

func sameVersions(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func appendUnique(list []string, extra []string) []string {
	for _, v := range extra {
		if v == "" {
			continue
		}
		found := false
		for _, existing := range list {
			if existing == v {
				found = true
				break
			}
		}
		if !found {
			list = append(list, v)
		}
	}
	sort.Strings(list)
	return list
}

// clip bounds one free-text field so advisory text cannot make a report grow
// without limit.
func clip(s string) string {
	r := []rune(s)
	if len(r) <= maxFieldRunes {
		return s
	}
	return string(r[:maxFieldRunes]) + "…"
}

// safe neutralizes the characters that would let a package name, path, or
// advisory title break out of the line or table cell it is rendered into. The
// summary is written to job logs and markdown summaries, so a repository or an
// upstream record must not be able to add lines, links, or terminal sequences.
func safe(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\x1b':
			b.WriteString("<esc>")
		case unicode.IsControl(r):
			b.WriteRune(' ')
		case r == '|':
			b.WriteString("\\|")
		case r == '`':
			b.WriteString("'")
		case r == '[':
			b.WriteRune('(')
		case r == ']':
			b.WriteRune(')')
		case r == '<' || r == '>':
			b.WriteRune(' ')
		case r == '\\':
			b.WriteRune('/')
		default:
			b.WriteRune(r)
		}
	}
	return clip(b.String())
}

// commitLabel renders one revision bound, naming the case where the caller did
// not say which commit a directory holds.
func commitLabel(sha string) string {
	if sha == "" {
		return "not supplied"
	}
	return safe(sha)
}

// WriteJSON emits the versioned result.
func (r *Result) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// Write renders a bounded, escaped summary for a terminal or a CI job summary.
func (r *Result) Write(w io.Writer) error {
	var b strings.Builder
	fmt.Fprintf(&b, "enki dependency review · %s\n", Schema)
	fmt.Fprintf(&b, "compared: %s (base) -> %s (head)\n", safe(r.Base.Path), safe(r.Head.Path))
	if r.Base.Commit != "" || r.Head.Commit != "" {
		fmt.Fprintf(&b, "revisions: base %s · head %s\n", commitLabel(r.Base.Commit), commitLabel(r.Head.Commit))
	}
	fmt.Fprintf(&b, "verdict: %s · %s\n", r.Verdict.Status, safe(r.Verdict.Reason))
	fmt.Fprintf(&b, "introduced %d · existing %d · resolved %s\n",
		r.Counts.Introduced, r.Counts.Existing, r.qualifiedCount())
	fmt.Fprintf(&b, "base: %d packages · %d affected attributions\n", r.Base.Packages, r.Base.Affected)
	fmt.Fprintf(&b, "head: %d packages · %d affected attributions\n", r.Head.Packages, r.Head.Affected)
	if !r.Complete {
		b.WriteString("\nincomplete coverage: this comparison does not establish a clean result\n")
	}
	if len(r.Items) == 0 {
		b.WriteString("\nno affected dependency attributions to report\n")
	} else {
		fmt.Fprintf(&b, "\n%s\n", sections(r.Items))
	}
	if len(r.Coverage) > 0 {
		b.WriteString("\ncoverage gaps:\n")
		for i, g := range r.Coverage {
			if i == maxRenderedRows {
				fmt.Fprintf(&b, "  ... %d further gap(s) are in the JSON result only\n", len(r.Coverage)-i)
				break
			}
			note := " · blocks the verdict"
			if g.Kind == scanner.GapNotApplicable {
				note = " · informational"
			}
			fmt.Fprintf(&b, "  [%s/%s] %s%s\n", safe(g.Side), safe(g.Kind), safe(g.Reason), note)
		}
	}
	if r.Truncated {
		b.WriteString("\nitem list truncated to the reporting bound\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// qualifiedCount keeps a classification from reading like a confirmed outcome when
// the comparison could not complete: an unreadable side makes every introduction
// and resolution unverified, not a fix.
func (r *Result) qualifiedCount() string {
	out := strconv.Itoa(r.Counts.Resolved)
	if !r.Complete {
		return out + " (unconfirmed: coverage is incomplete)"
	}
	return out
}

// sections groups items by outcome and manifest. One line per advisory keeps the
// advisory identity visible, which is what a reviewer searches or files, while the
// grouping keeps a broad dependency bump from filling the summary.
func sections(items []Item) string {
	var b strings.Builder
	written := 0
	for _, status := range []Status{Introduced, Existing, Resolved} {
		grouped := map[[2]string][]Item{}
		var order [][2]string
		for _, it := range items {
			if it.Status != status {
				continue
			}
			k := [2]string{it.Manifest, it.Scope}
			if _, ok := grouped[k]; !ok {
				order = append(order, k)
			}
			grouped[k] = append(grouped[k], it)
		}
		if len(order) == 0 {
			continue
		}
		fmt.Fprintf(&b, "\n%s:\n", status)
		sort.SliceStable(order, func(i, j int) bool {
			if order[i][0] != order[j][0] {
				return order[i][0] < order[j][0]
			}
			return order[i][1] < order[j][1]
		})
		for _, k := range order {
			if written >= maxRenderedRows {
				break
			}
			fmt.Fprintf(&b, "  %s\n", safe(abbrev(locationOf(k[0], k[1]), 72)))
			list := grouped[k]
			for _, it := range list {
				if written >= maxRenderedRows {
					break
				}
				written++
				fmt.Fprintf(&b, "    %-8s %-30s %-46s %s\n",
					sevOrUnknown(it.Severity), safe(abbrev(versioned(it), 30)),
					safe(abbrev(it.Advisory, 46)), safe(action(it)))
			}
		}
	}
	if written < len(items) {
		fmt.Fprintf(&b, "\n… %d further attribution(s) are in the JSON result only\n", len(items)-written)
	}
	return strings.Trim(b.String(), "\n")
}

func locationOf(manifest, scope string) string {
	if scope != "" && scope != "." {
		return scope + " :: " + manifest
	}
	return manifest
}

func versioned(it Item) string {
	vers := it.HeadVersion
	switch {
	case it.Status == Resolved:
		vers = it.BaseVersion
	case it.VersionChanged:
		vers = it.BaseVersion + " -> " + it.HeadVersion
	}
	return it.Name + "@" + vers
}

// action is the next step the evidence supports, never a claim that a fix is
// verified.
func action(it Item) string {
	parts := []string{}
	if it.Resolution != "" {
		parts = append(parts, "resolution="+it.Resolution)
	}
	if it.Fixed != "" {
		parts = append(parts, "upgrade "+it.Fixed)
	} else if it.Status != Resolved {
		// A resolved attribution already states its outcome; asking for a release
		// candidate there would imply the fix is still outstanding.
		parts = append(parts, "no fixed release identified")
	}
	if it.KEV {
		parts = append(parts, "CISA KEV")
	}
	if len(it.RequiredBy) > 0 {
		parts = append(parts, "via "+strings.Join(shortList(it.RequiredBy, 3), ","))
	}
	if it.Direct {
		parts = append(parts, "direct")
	}
	return strings.Join(parts, " · ")
}

func shortList(list []string, n int) []string {
	if len(list) <= n {
		return list
	}
	return append(append([]string{}, list[:n]...), "+more")
}

func sevOrUnknown(s finding.Severity) string {
	if s == "" {
		return "unknown"
	}
	return string(s)
}

func abbrev(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	if n <= 1 {
		return "…"
	}
	return string(r[:n-1]) + "…"
}
