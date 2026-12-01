package sbom

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/firacloudtech/enki/internal/finding"
	"github.com/firacloudtech/enki/internal/scanner"
)

// IdentityKey is the ecosystem-normalized (name, version) identity of a
// package. Two spellings of one package share it, so it is the key used to
// deduplicate advisory queries and to compare two snapshots.
func IdentityKey(p Pkg) string { return packageVersionKey(p) }

// NameKey is the ecosystem-normalized identity of a package without its
// version, which is how a change comparison follows one dependency across an
// upgrade.
func NameKey(p Pkg) string { return nameKey(p.Ecosystem, p.Name) }

// CompareVersions orders two dotted releases. It returns -1, 0, or 1 and is not
// meaningful for OS packaging versions, which sortableVersions reports.
func CompareVersions(a, b string) int { return compareVersions(a, b) }

// AdvisorySeverity is the severity a dependency finding is reported at, after
// KEV and EPSS uplift.
func AdvisorySeverity(a *Advisory) finding.Severity { return finalSeverity(a) }

// FixedCandidate is the highest release the advisory says fixes p. It is empty
// when no known release beats the installed version, because such a candidate
// would not resolve the finding.
func FixedCandidate(p Pkg, a *Advisory) string {
	best := maxFixedVersion(a.Fixed)
	if best == "" {
		return ""
	}
	if sortableVersions(p.Ecosystem) && compareVersions(best, p.Version) <= 0 {
		return ""
	}
	return best
}

// LookupAdvisories queries OSV for an inventory and returns merged advisories
// keyed by PkgRef. Used by `enki sbom --vulns`.
func LookupAdvisories(ctx context.Context, c Client, pkgs []Pkg) (map[string][]*Advisory, []scanner.CoverageGap) {
	var gaps []scanner.CoverageGap

	var selected []Pkg
	var queries []Query
	for _, p := range pkgs {
		if p.Ecosystem == "" || p.Ecosystem == "OS" {
			continue
		}
		selected = append(selected, p)
		queries = append(queries, Query{Name: osvName(p), Version: p.Version, Ecosystem: p.Ecosystem})
	}
	if len(queries) == 0 {
		gaps = append(gaps, scanner.CoverageGap{
			Module: moduleName,
			Kind:   scanner.GapNotApplicable,
			Reason: "no queryable packages in the inventory; the BOM carries no vulnerability status",
		})
		return nil, gaps
	}

	results, err := c.QueryBatch(ctx, queries)
	if err != nil {
		gaps = append(gaps, scanner.CoverageGap{
			Module: moduleName,
			Kind:   scanner.GapNetwork,
			Reason: "osv.dev unreachable; vulnerability status unknown: " + err.Error(),
		})
		return nil, gaps
	}
	batchCoverage(&gaps, results, len(queries))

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
		return nil, gaps
	}

	seen := map[string]bool{}
	var ids []string
	for _, h := range hits {
		if !seen[h.id] {
			seen[h.id] = true
			ids = append(ids, h.id)
		}
	}
	sort.Strings(ids)
	if len(ids) > maxAdvisories {
		gaps = append(gaps, scanner.CoverageGap{
			Module: moduleName,
			Kind:   scanner.GapTruncated,
			Reason: fmt.Sprintf("%d advisories omitted (limit %d per run)", len(ids)-maxAdvisories, maxAdvisories),
		})
		ids = ids[:maxAdvisories]
	}

	m := &Module{client: c, opts: DefaultOptions()}
	advByID, failed := m.fetchAdvisories(ctx, ids)
	if failed > 0 {
		gaps = append(gaps, scanner.CoverageGap{
			Module: moduleName,
			Kind:   scanner.GapNetwork,
			Reason: "some advisory detail requests failed; results are partial",
		})
	}
	byKey, idToKey := groupAdvisories(advByID, func(advs []*Advisory) { c.Enrich(ctx, advs) })
	staleCoverage(&gaps, byKey)

	out := map[string][]*Advisory{}
	seenPerPkg := map[string]map[string]bool{}
	for _, h := range hits {
		k := idToKey[h.id]
		adv := byKey[k]
		if adv == nil {
			continue
		}
		ref := PkgRef(h.pkg)
		if seenPerPkg[ref] == nil {
			seenPerPkg[ref] = map[string]bool{}
		}
		if seenPerPkg[ref][k] {
			continue
		}
		seenPerPkg[ref][k] = true
		out[ref] = append(out[ref], adv)
	}
	for ref := range out {
		sort.Slice(out[ref], func(i, j int) bool {
			return strings.ToUpper(out[ref][i].ID) < strings.ToUpper(out[ref][j].ID)
		})
	}
	return out, gaps
}
