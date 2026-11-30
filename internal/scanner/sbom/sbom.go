// Package sbom discovers dependencies across package managers and checks them
// against OSV advisories, prioritized with CISA KEV and EPSS.
package sbom

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/firacloudtech/enki/internal/finding"
	"github.com/firacloudtech/enki/internal/scanner"
)

const moduleName = "sbom"

const (
	maxPackages   = 10000
	maxAdvisories = 1500
	fetchWorkers  = 12
)

type advisoryHit struct {
	pkg Pkg
	id  string
}

type Module struct {
	opts   Options
	client Client
}

func New(opts Options) *Module { return &Module{opts: opts.normalized(), client: newClient()} }

// NewWithClient builds a module with an injected client (tests).
func NewWithClient(opts Options, c Client) *Module {
	return &Module{opts: opts.normalized(), client: c}
}

func (m *Module) Name() string { return moduleName }

func (m *Module) Description() string {
	return "Checks pinned dependencies (npm, PyPI, Go, Cargo, NuGet, OS packages) against OSV advisories"
}

func (m *Module) Run(sc *scanner.Context) ([]finding.Finding, []scanner.CoverageGap, error) {
	pkgs, gaps := Discover(sc.Ctx, m.opts, sc.WorkingDir)

	selected := make([]Pkg, 0, len(pkgs))
	for _, p := range pkgs {
		if p.Ecosystem == "" || p.Ecosystem == "OS" {
			continue // inventory-only (unsupported distro)
		}
		if m.opts.Deps == "ai" && !isAIPackage(p.Ecosystem, p.Name) {
			continue
		}
		selected = append(selected, p)
	}
	if len(selected) == 0 {
		reason := fmt.Sprintf("%d discovered package(s) were outside the selected dependency scope; no advisory lookup ran", len(pkgs))
		if len(pkgs) == 0 {
			reason = "no supported dependency manifests or inventories were discovered; no advisory lookup ran"
		}
		gaps = append(gaps, scanner.CoverageGap{
			Module: moduleName,
			Kind:   scanner.GapNotApplicable,
			Reason: reason,
		})
		return nil, gaps, nil
	}
	if len(selected) > maxPackages {
		gaps = append(gaps, scanner.CoverageGap{
			Module: moduleName,
			Kind:   scanner.GapTruncated,
			Reason: fmt.Sprintf("%d packages omitted (limit %d per scan)", len(selected)-maxPackages, maxPackages),
		})
		selected = selected[:maxPackages]
	}

	sc.Emit(scanner.Progress{Module: moduleName, State: scanner.StateRunning, Detail: fmt.Sprintf("%d packages discovered", len(selected))})

	queries := make([]Query, len(selected))
	for i, p := range selected {
		queries[i] = Query{Name: osvName(p), Version: p.Version, Ecosystem: p.Ecosystem}
	}
	results, err := m.client.QueryBatch(sc.Ctx, queries)
	if err != nil {
		gaps = append(gaps, scanner.CoverageGap{
			Module: moduleName,
			Kind:   scanner.GapNetwork,
			Reason: "osv.dev unreachable; dependency vulnerability status is unknown (not clean): " + err.Error(),
		})
		return nil, gaps, nil
	}
	batchCoverage(&gaps, results, len(selected))

	var hits []advisoryHit
	for i, ids := range results {
		if i >= len(selected) {
			break
		}
		for _, id := range ids {
			hits = append(hits, advisoryHit{pkg: selected[i], id: id})
		}
	}
	if len(hits) == 0 {
		sc.Emit(scanner.Progress{Module: moduleName, State: scanner.StateRunning,
			Detail: fmt.Sprintf("%d packages · no advisories", len(selected))})
		return nil, gaps, nil
	}

	uniqueIDs, allowed := m.advisoryIDSet(hits, &gaps)
	advByID, failed := m.fetchAdvisories(sc.Ctx, uniqueIDs)
	if failed > 0 {
		gaps = append(gaps, scanner.CoverageGap{
			Module: moduleName,
			Kind:   scanner.GapNetwork,
			Reason: fmt.Sprintf("%d advisory detail request(s) failed; those CVEs are unreported", failed),
		})
	}
	byKey, idToKey := groupAdvisories(advByID, func(advs []*Advisory) { m.client.Enrich(sc.Ctx, advs) })
	staleCoverage(&gaps, byKey)

	var out []finding.Finding
	seen := map[string]bool{}
	pkgFixed := map[string]string{}
	for _, h := range hits {
		if !allowed[h.id] {
			continue
		}
		adv := byKey[idToKey[h.id]]
		if adv == nil {
			continue
		}
		if best := maxFixedVersion(adv.Fixed); best != "" {
			key := packageVersionKey(h.pkg)
			if compareVersions(best, pkgFixed[key]) > 0 {
				pkgFixed[key] = best
			}
		}
	}
	for _, h := range hits {
		if !allowed[h.id] {
			continue
		}
		adv := byKey[idToKey[h.id]]
		if adv == nil {
			continue
		}
		key := packageVersionKey(h.pkg) + "|" + idToKey[h.id]
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, advisoryFinding(h.pkg, adv, idToKey[h.id], pkgFixed[packageVersionKey(h.pkg)]))
	}
	sc.Emit(scanner.Progress{Module: moduleName, State: scanner.StateRunning,
		Detail: fmt.Sprintf("%d packages · %d advisories", len(selected), len(byKey))})

	finding.Sort(out)
	return out, gaps, nil
}

// advisoryIDSet deduplicates advisory IDs, applies the volume cap and reports
// truncation explicitly.
func (m *Module) advisoryIDSet(hits []advisoryHit, gaps *[]scanner.CoverageGap) ([]string, map[string]bool) {
	seen := map[string]bool{}
	var ids []string
	for _, h := range hits {
		if !seen[h.id] {
			seen[h.id] = true
			ids = append(ids, h.id)
		}
	}
	sort.Strings(ids)
	allowed := make(map[string]bool, len(ids))
	limit := len(ids)
	if limit > maxAdvisories {
		*gaps = append(*gaps, scanner.CoverageGap{
			Module: moduleName,
			Kind:   scanner.GapTruncated,
			Reason: fmt.Sprintf("%d advisories omitted (limit %d per scan)", len(ids)-maxAdvisories, maxAdvisories),
		})
		limit = maxAdvisories
	}
	for _, id := range ids[:limit] {
		allowed[id] = true
	}
	return ids[:limit], allowed
}

func (m *Module) fetchAdvisories(ctx context.Context, ids []string) (map[string]*Advisory, int) {
	out := make(map[string]*Advisory, len(ids))
	var mu sync.Mutex
	var wg sync.WaitGroup
	failed := 0

	sem := make(chan struct{}, fetchWorkers)
	for _, id := range ids {
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			adv, err := m.client.Advisory(ctx, id)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				failed++
				return
			}
			out[id] = adv
		}(id)
	}
	wg.Wait()
	return out, failed
}

// groupAdvisories merges advisories that describe the same vulnerability and
// returns the representative per canonical key plus each ID's key. Advisories
// are visited in ID order and merged into the smallest-ID member, so the result
// never depends on map iteration order.
func groupAdvisories(advByID map[string]*Advisory, enrich func([]*Advisory)) (map[string]*Advisory, map[string]string) {
	advList := make([]*Advisory, 0, len(advByID))
	for _, a := range advByID {
		advList = append(advList, a)
	}
	sort.Slice(advList, func(i, j int) bool { return advList[i].ID < advList[j].ID })
	if enrich != nil {
		enrich(advList)
	}

	// One vulnerability is published under several IDs (GHSA, PYSEC, CVE...) and
	// a record may claim a CVE that another record lists only as an alias, so
	// merge records sharing any CVE rather than matching on one alias alone.
	parent := map[string]string{}
	var find func(string) string
	find = func(x string) string {
		if _, ok := parent[x]; !ok {
			parent[x] = x
			return x
		}
		if parent[x] != x {
			parent[x] = find(parent[x])
		}
		return parent[x]
	}
	union := func(a, b string) {
		ra, rb := find(a), find(b)
		if ra == rb {
			return
		}
		if rb < ra {
			ra, rb = rb, ra
		}
		parent[rb] = ra
	}
	keyOf := make(map[string]string, len(advList))
	for _, a := range advList {
		k := groupKey(a)
		for _, c := range cveIdentity(a) {
			union(k, c)
		}
		keyOf[a.ID] = k
	}

	grouped := map[string][]*Advisory{}
	for _, a := range advList {
		root := find(keyOf[a.ID])
		grouped[root] = append(grouped[root], a)
	}

	byKey := make(map[string]*Advisory, len(grouped))
	idToKey := make(map[string]string, len(advList))
	for root, members := range grouped {
		rep := members[0]
		byKey[root] = rep
		for _, a := range members {
			idToKey[a.ID] = root
			if a == rep {
				continue
			}
			mergeAdvisory(rep, a)
		}
	}
	return byKey, idToKey
}

// groupKey is the canonical identity of one advisory: its lowest CVE when it has
// one, otherwise its own ID.
func groupKey(a *Advisory) string {
	if cves := cveIdentity(a); len(cves) > 0 {
		return cves[0]
	}
	return a.ID
}

// cveIdentity lists every CVE an advisory claims through its ID or aliases,
// sorted so the canonical key does not depend on alias array order.
func cveIdentity(a *Advisory) []string {
	var out []string
	seen := map[string]bool{}
	for _, v := range append([]string{a.ID}, a.Aliases...) {
		u := strings.ToUpper(strings.TrimSpace(v))
		if strings.HasPrefix(u, "CVE-") && !seen[u] {
			seen[u] = true
			out = append(out, u)
		}
	}
	sort.Strings(out)
	return out
}

// batchCoverage reports queries the OSV batch endpoint never answered. An
// answered query with no advisories is a clean result; an unanswered one is a
// blind spot and must not be reported as clean.
func batchCoverage(gaps *[]scanner.CoverageGap, results [][]string, total int) {
	missing := 0
	for i := 0; i < total; i++ {
		if i >= len(results) || results[i] == nil {
			missing++
		}
	}
	if missing > 0 {
		*gaps = append(*gaps, scanner.CoverageGap{
			Module: moduleName,
			Kind:   scanner.GapNetwork,
			Reason: fmt.Sprintf("%d of %d package queries went unanswered; those packages are unreported, not clean", missing, total),
		})
	}
}

func staleCoverage(gaps *[]scanner.CoverageGap, advisories map[string]*Advisory) {
	stale := 0
	for _, a := range advisories {
		if a.Stale {
			stale++
		}
	}
	if stale > 0 {
		*gaps = append(*gaps, scanner.CoverageGap{
			Module: moduleName,
			Kind:   scanner.GapNetwork,
			Reason: fmt.Sprintf("%d advisory detail(s) came from the stale local cache; fixed versions and severity may be out of date", stale),
		})
	}
}

func mergeAdvisory(dst, src *Advisory) {
	if src.Severity.Order() > dst.Severity.Order() {
		dst.Severity = src.Severity
	}
	dst.KEV = dst.KEV || src.KEV
	if src.EPSS > dst.EPSS {
		dst.EPSS = src.EPSS
	}
	if dst.Summary == "" {
		dst.Summary = src.Summary
	}
	dst.Aliases = appendUnique(dst.Aliases, src.ID)
	for _, alias := range src.Aliases {
		dst.Aliases = appendUnique(dst.Aliases, alias)
	}
	for _, f := range src.Fixed {
		dst.Fixed = appendUnique(dst.Fixed, f)
	}
	for _, r := range src.Refs {
		dst.Refs = appendUnique(dst.Refs, r)
	}
	dst.Stale = dst.Stale || src.Stale
}

func appendUnique(list []string, v string) []string {
	for _, existing := range list {
		if existing == v {
			return list
		}
	}
	return append(list, v)
}

// printableFixed keeps version-like fixed entries and drops commit hashes.
func printableFixed(fixed []string) []string {
	var out []string
	for _, f := range fixed {
		if f != "" && f[0] >= '0' && f[0] <= '9' {
			out = appendUnique(out, f)
		}
	}
	return out
}

func finalSeverity(a *Advisory) finding.Severity {
	sev := a.Severity
	if sev == "" {
		sev = finding.SeverityMedium
	}
	if a.KEV && sev.Order() < finding.SeverityHigh.Order() {
		sev = finding.SeverityHigh
	}
	if a.EPSS >= 0.5 {
		sev = bump(sev)
	}
	if a.KEV && a.EPSS >= 0.9 && sev.Order() < finding.SeverityCritical.Order() {
		sev = finding.SeverityCritical
	}
	return sev
}

func bump(s finding.Severity) finding.Severity {
	switch s {
	case finding.SeverityInfo:
		return finding.SeverityLow
	case finding.SeverityLow:
		return finding.SeverityMedium
	case finding.SeverityMedium:
		return finding.SeverityHigh
	case finding.SeverityHigh:
		return finding.SeverityCritical
	}
	return s
}

func advisoryFinding(pkg Pkg, a *Advisory, advKey, bestFixed string) finding.Finding {
	sev := finalSeverity(a)
	fixed := printableFixed(a.Fixed)
	// An upgrade candidate is only advice if it resolves the installed version.
	// A merged advisory can carry a fixed event from another affected range, so
	// a value at or below the installed release is reported as unavailable
	// rather than as a fix. OS packaging versions (epochs, distro suffixes) are
	// not comparable with the dotted helper and keep their published candidate.
	unresolved := bestFixed != "" && sortableVersions(pkg.Ecosystem) && compareVersions(bestFixed, pkg.Version) <= 0
	if unresolved {
		bestFixed = ""
	}
	title := fmt.Sprintf("%s %s is affected by %s", pkg.Name, pkg.Version, a.ID)
	desc := a.Summary
	if desc == "" {
		desc = truncate(a.Details, 300)
	}
	if desc == "" {
		desc = "A known vulnerability affects this dependency version."
	}
	// The manifest path alone is shared by every dependency in it, so the
	// package and advisory identity must be part of the instance ID.
	f := finding.NewWithIdentity("SBOM-001", moduleName, title, desc, sev, finding.ConfidenceHigh,
		finding.Location{Path: pkg.Source},
		pkg.Ecosystem, normalizeName(pkg.Ecosystem, pkg.Name), pkg.Version, advKey)

	ev := []string{fmt.Sprintf("%s %s (%s)", pkg.Name, pkg.Version, pkg.Ecosystem), "advisory: " + a.ID}
	if len(a.Aliases) > 0 {
		ev = append(ev, "aliases: "+strings.Join(a.Aliases, ", "))
	}
	if bestFixed != "" {
		ev = append(ev, "fixed: "+bestFixed)
	} else if unresolved {
		ev = append(ev, "no fixed release above the installed version")
	} else if len(fixed) > 0 {
		ev = append(ev, "fixed: "+strings.Join(fixed, ", "))
	}
	if a.KEV {
		ev = append(ev, "CISA KEV")
	}
	if a.CVSS > 0 {
		ev = append(ev, fmt.Sprintf("CVSS %.1f", a.CVSS))
	}
	if a.EPSS > 0 {
		ev = append(ev, fmt.Sprintf("EPSS %.2f", a.EPSS))
	}
	f.Evidence = strings.Join(ev, " · ")
	f.References = a.Refs

	rm := &finding.Remediation{
		Class:    finding.ActionRisky,
		Summary:  fmt.Sprintf("Upgrade %s to a fixed release", pkg.Name),
		Guidance: "Review the advisory and upgrade, or apply the documented mitigation. Re-run enki after upgrading.",
	}
	if bestFixed != "" {
		rm.Summary = fmt.Sprintf("Upgrade %s to %s or later", pkg.Name, bestFixed)
		rm.Params = map[string]string{
			"path": pkg.Source, "package": pkg.Name,
			"current": pkg.Version, "fixed": bestFixed,
		}
		if manager, command, ok := upgradeCommand(pkg, bestFixed); ok {
			rm.Params["manager"] = manager
			rm.Command = command
			rm.Guidance = "Run the command with the project's package manager, review lockfile changes, then re-run enki."
		} else {
			rm.Guidance = "Upgrade via the platform package manager, review the changelog, then re-run enki."
		}
	}
	f.Remediation = rm
	f.Tags = []string{"sbom", "cve", "pkg:" + pkg.Name + "@" + pkg.Version, "advisory:" + a.ID}
	if pkg.Dev {
		f.Tags = append(f.Tags, "dev")
	}
	if pkg.Optional {
		f.Tags = append(f.Tags, "optional")
	}
	if a.KEV {
		f.Tags = append(f.Tags, "kev")
	}
	return f
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
