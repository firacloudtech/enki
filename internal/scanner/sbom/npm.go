package sbom

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/firacloudtech/enki/internal/scanner"
)

var semverish = regexp.MustCompile(`^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-]+)?$`)

const maxNodeModulesPackages = 5000

type npmLockPkg struct {
	Version      string            `json:"version"`
	Name         string            `json:"name"`
	Dev          bool              `json:"dev"`
	Optional     bool              `json:"optional"`
	DevOptional  bool              `json:"devOptional"`
	Link         bool              `json:"link"`
	InBundle     bool              `json:"inBundle"`
	Dependencies map[string]string `json:"dependencies"`
}

type npmLockDep struct {
	Version      string                `json:"version"`
	Dev          bool                  `json:"dev"`
	Optional     bool                  `json:"optional"`
	Dependencies map[string]npmLockDep `json:"dependencies"`
}

// parseNpmLock handles package-lock.json v1 (recursive dependencies) and
// v2/v3 (packages map). Alias entries expose the real package in `name`.
//
// lockDir is the repository-relative directory holding the lockfile, empty for
// the repository root, so each occurrence is attributed to the workspace that
// actually requires it rather than to the installing package.
func parseNpmLock(data []byte, lockDir string) ([]Pkg, int, error) {
	var lock struct {
		LockfileVersion int                   `json:"lockfileVersion"`
		Packages        map[string]npmLockPkg `json:"packages"`
		Dependencies    map[string]npmLockDep `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, 0, err
	}

	var out []Pkg
	skipped := 0
	add := func(name, version string, occ Occurrence) {
		v := strings.TrimPrefix(strings.TrimSpace(version), "v")
		if name == "" || !semverish.MatchString(v) {
			skipped++
			return
		}
		out = append(out, Pkg{
			Name: name, Version: v, Ecosystem: "npm",
			Direct: occ.Direct, Dev: occ.Dev, Optional: occ.Optional,
			Occurrences: []Occurrence{occ},
		})
	}

	if len(lock.Packages) > 0 {
		graph := npmGraph(lock.Packages, lockDir)
		keys := make([]string, 0, len(graph))
		for key := range graph {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			entry := lock.Packages[key]
			name := entry.Name
			if name == "" {
				name = nameFromNodeModulesKey(key)
			}
			add(name, entry.Version, graph[key])
		}
	}
	if len(lock.Packages) == 0 {
		var walk func(deps map[string]npmLockDep, scope, parent string, top bool)
		walk = func(deps map[string]npmLockDep, scope, parent string, top bool) {
			for name, dep := range deps {
				add(name, dep.Version, Occurrence{
					Scope: scope, Direct: top, Dev: dep.Dev, Runtime: !dep.Dev,
					Optional: dep.Optional, RequiredBy: requirement(parent),
				})
				if len(dep.Dependencies) > 0 {
					walk(dep.Dependencies, scope, name, false)
				}
			}
		}
		walk(lock.Dependencies, npmScope(lockDir), "", true)
	}
	return out, skipped, nil
}

func requirement(parent string) []string {
	if parent == "" {
		return nil
	}
	return []string{parent}
}

// npmScope canonicalizes a repository-relative directory, using the empty string
// for the repository root.
func npmScope(dir string) string {
	dir = filepath.Clean(dir)
	if dir == "." || dir == "/" {
		return ""
	}
	return dir
}

// npmGraph derives per-package attribution from a v2/v3 packages map, whose keys
// are all relative to the lockfile directory.
//
// Directness comes from what a scope declares, not from where npm happened to
// install a directory: an entry under packages/<name> belongs to that workspace
// rather than to the repository root, and a nested copy belongs to the package
// that requires it. RequiredBy records those reverse edges so a transitive
// dependency can be traced to a dependency the repository controls.
func npmGraph(packages map[string]npmLockPkg, lockDir string) map[string]Occurrence {
	base := npmScope(lockDir)
	workspaces := make([]string, 0, 4)
	for key := range packages {
		if key == "" || strings.Contains(key, "node_modules/") {
			continue
		}
		workspaces = append(workspaces, key)
	}
	// Longest match first, so a nested workspace owns its own installs.
	sort.Slice(workspaces, func(i, j int) bool {
		if len(workspaces[i]) != len(workspaces[j]) {
			return len(workspaces[i]) > len(workspaces[j])
		}
		return workspaces[i] < workspaces[j]
	})
	owningScope := func(key string) string {
		for _, w := range workspaces {
			if key == w || strings.HasPrefix(key, w+"/node_modules/") {
				return w
			}
		}
		return ""
	}
	nameOf := func(key string) string {
		if e, ok := packages[key]; ok && e.Name != "" {
			return e.Name
		}
		return nameFromNodeModulesKey(key)
	}

	out := make(map[string]Occurrence, len(packages))
	for key, entry := range packages {
		if key == "" || entry.Link || entry.InBundle {
			continue
		}
		own := owningScope(key)
		rest := key
		if own != "" {
			rest = strings.TrimPrefix(key[len(own):], "/")
		}
		// Directness comes from what the scope declares. Only a copy sitting in the
		// scope's own node_modules can be declared by it, and a scoped name
		// contains a separator too, so the marker is counted rather than split.
		marker := "node_modules/"
		nested := strings.HasPrefix(rest, marker) && strings.Count(rest, marker) == 1
		scopeEntry := packages[own]
		direct := declares(scopeEntry.Dependencies, nameFromNodeModulesKey(key))
		if scopeEntry.Dependencies == nil && !(own != "" && scopeEntry.Link) {
			// Without a declaration table the install position is the only
			// evidence available, so it is used rather than claiming nothing is
			// direct. A linked workspace carries no table here, and its own
			// package.json supplies the declaration instead.
			direct = nested
		}
		out[key] = Occurrence{
			Scope:    joinRel(base, own),
			Direct:   direct,
			Dev:      entry.Dev || entry.DevOptional,
			Runtime:  !entry.Dev && !entry.DevOptional,
			Optional: entry.Optional || entry.DevOptional,
		}
	}

	for key := range out {
		for dep := range packages[key].Dependencies {
			target := resolveDep(packages, key, owningScope(key), dep)
			occ, ok := out[target]
			if target == "" || !ok {
				continue
			}
			occ.RequiredBy = appendUnique(occ.RequiredBy, nameOf(key))
			out[target] = occ
		}
	}
	for key, occ := range out {
		sort.Strings(occ.RequiredBy)
		out[key] = occ
	}
	return out
}

// joinRel joins two repository-relative paths without a leading, trailing, or
// doubled separator.
func joinRel(base, rel string) string {
	switch {
	case rel == "":
		return base
	case base == "":
		return rel
	default:
		return base + "/" + rel
	}
}

// declares reports whether a scope's own dependency table names the package.
func declares(deps map[string]string, name string) bool {
	if name == "" {
		return false
	}
	_, ok := deps[name]
	return ok
}

// resolveDep finds the entry npm selects for dep of the package installed at key:
// its own nested copy first, then each ancestor's, then the workspace root, then
// the lockfile root.
func resolveDep(packages map[string]npmLockPkg, key, scope, dep string) string {
	if dep == "" {
		return ""
	}
	tried := map[string]bool{}
	try := func(dir string) (string, bool) {
		if dir == "" || tried[dir] {
			return "", false
		}
		tried[dir] = true
		if _, ok := packages[dir+dep]; ok {
			return dir + dep, true
		}
		return "", false
	}
	for p := key; p != ""; p = parentPackage(p) {
		if found, ok := try(p + "/node_modules/"); ok {
			return found
		}
	}
	if scope != "" {
		if found, ok := try(scope + "/node_modules/"); ok {
			return found
		}
	}
	if found, ok := try("node_modules/"); ok {
		return found
	}
	return ""
}

// parentPackage returns the package that requires key, empty at the scope root.
func parentPackage(key string) string {
	if j := strings.LastIndex(key, "/node_modules/"); j >= 0 {
		return key[:j]
	}
	return ""
}

func nameFromNodeModulesKey(key string) string {
	if i := strings.LastIndex(key, "node_modules/"); i >= 0 {
		return key[i+len("node_modules/"):]
	}
	return key
}

type npmManifest struct {
	Dependencies    map[string]string `json:"dependencies"`
	DevDependencies map[string]string `json:"devDependencies"`
}

func parsePackageJSON(data []byte) []Pkg {
	var m npmManifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil
	}
	var out []Pkg
	add := func(deps map[string]string, dev bool) {
		for name, ver := range deps {
			v := strings.TrimPrefix(strings.TrimSpace(ver), "v")
			if !semverish.MatchString(v) {
				continue
			}
			out = append(out, Pkg{Name: name, Version: v, Ecosystem: "npm", Direct: true, Dev: dev})
		}
	}
	add(m.Dependencies, false)
	add(m.DevDependencies, true)
	return out
}

// parseYarnLock dispatches between classic (v1) and Berry lockfiles.
func parseYarnLock(data []byte) ([]Pkg, int, error) {
	if bytes.Contains(data, []byte("__metadata:")) {
		return parseYarnBerry(data)
	}
	return parseYarnV1(data)
}

// parseYarnV1 parses the classic flat text format. v1 has no dev markers.
func parseYarnV1(data []byte) ([]Pkg, int, error) {
	lines := strings.Split(string(data), "\n")
	var out []Pkg
	skipped := 0

	for i := 0; i < len(lines); i++ {
		line := lines[i]
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			continue
		}
		header := strings.TrimSpace(line)
		if !strings.HasSuffix(header, ":") {
			continue
		}
		name := descriptorName(firstDescriptor(strings.TrimSuffix(header, ":")))
		version := ""
		j := i + 1
		for ; j < len(lines); j++ {
			next := lines[j]
			if next != "" && !strings.HasPrefix(next, " ") && !strings.HasPrefix(next, "\t") {
				break
			}
			t := strings.TrimSpace(next)
			switch {
			case strings.HasPrefix(t, "version "):
				version = strings.Trim(strings.TrimPrefix(t, "version "), `"`)
			case strings.HasPrefix(t, "version:"):
				version = strings.Trim(strings.TrimPrefix(t, "version:"), `" `)
			}
		}
		i = j - 1

		v := strings.TrimPrefix(version, "v")
		if name == "" || !semverish.MatchString(v) {
			skipped++
			continue
		}
		out = append(out, Pkg{
			Name: name, Version: v, Ecosystem: "npm",
			Occurrences: []Occurrence{{DevUnknown: true}},
		})
	}
	return out, skipped, nil
}

func firstDescriptor(header string) string {
	var cur strings.Builder
	inQuote := false
	for _, r := range header {
		switch r {
		case '"':
			inQuote = !inQuote
		case ',':
			if inQuote {
				cur.WriteRune(r)
				continue
			}
			return strings.TrimSpace(cur.String())
		default:
			cur.WriteRune(r)
		}
	}
	return strings.TrimSpace(cur.String())
}

// descriptorName resolves yarn/npm descriptors, including aliases
// (foo@npm:bar@^1.0.0) and scoped names.
func descriptorName(d string) string {
	d = strings.TrimSpace(strings.Trim(d, `"`))
	if d == "" {
		return ""
	}
	if i := strings.Index(d, "@npm:"); i > 0 {
		return descriptorName(d[i+len("@npm:"):])
	}
	for _, prefix := range []string{"file:", "link:", "git:", "git+", "http:", "https:", "workspace:"} {
		if strings.HasPrefix(d, prefix) {
			return ""
		}
	}
	start := 0
	if strings.HasPrefix(d, "@") {
		start = 1
	}
	if i := strings.LastIndex(d[start:], "@"); i >= 0 {
		return d[:start+i]
	}
	return d
}

// parseYarnBerry parses the YAML-based Berry lockfile (v2+).
func parseYarnBerry(data []byte) ([]Pkg, int, error) {
	var doc map[string]any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, 0, err
	}
	var out []Pkg
	skipped := 0
	for key, raw := range doc {
		if key == "__metadata" {
			continue
		}
		entry, ok := raw.(map[string]any)
		if !ok {
			skipped++
			continue
		}
		if lt, _ := entry["linkType"].(string); lt == "soft" {
			continue
		}
		res, _ := entry["resolution"].(string)
		name, ver, ok := parseBerryResolution(res)
		if !ok {
			name = descriptorName(strings.Trim(key, `"`))
			if v, vok := entry["version"].(string); vok {
				v = strings.TrimPrefix(v, "v")
				ok = name != "" && semverish.MatchString(v)
				ver = v
			}
		}
		if !ok || name == "" {
			skipped++
			continue
		}
		// A Berry entry records no development versus runtime split.
		out = append(out, Pkg{
			Name: name, Version: ver, Ecosystem: "npm",
			Occurrences: []Occurrence{{DevUnknown: true}},
		})
	}
	return out, skipped, nil
}

func parseBerryResolution(res string) (string, string, bool) {
	res = strings.Trim(res, `"`)
	if res == "" || strings.Contains(res, "@workspace:") || strings.Contains(res, "@patch:") {
		return "", "", false
	}
	if i := strings.Index(res, "#npm:"); i > 0 { // virtual: name@virtual:<hash>#npm:<ver>
		ver := strings.TrimPrefix(res[i+len("#npm:"):], "v")
		name := res[:i]
		if j := strings.Index(name, "@virtual:"); j > 0 {
			name = name[:j]
		}
		if semverish.MatchString(ver) {
			return name, ver, true
		}
		return "", "", false
	}
	if i := strings.Index(res, "@npm:"); i > 0 {
		ver := strings.TrimPrefix(res[i+len("@npm:"):], "v")
		if semverish.MatchString(ver) {
			return res[:i], ver, true
		}
	}
	return "", "", false
}

// parsePnpmLock parses pnpm lockfiles across v5/v6/v9 key grammars and unions
// all YAML documents (pnpm >= 12 emits a boot document plus the project one).
func parsePnpmLock(data []byte) ([]Pkg, int, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	seen := map[string]bool{}
	var out []Pkg
	skipped := 0

	for {
		var doc map[string]any
		err := dec.Decode(&doc)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, 0, err
		}
		for _, section := range []string{"packages", "snapshots"} {
			entries, ok := doc[section].(map[string]any)
			if !ok {
				continue
			}
			for key, raw := range entries {
				name, ver, ok := parsePnpmKey(key)
				if !ok {
					skipped++
					continue
				}
				k := name + "@" + ver
				if seen[k] {
					continue
				}
				seen[k] = true
				dev, optional := false, false
				if entry, ok := raw.(map[string]any); ok {
					dev, _ = entry["dev"].(bool)
					optional, _ = entry["optional"].(bool)
				}
				out = append(out, Pkg{Name: name, Version: ver, Ecosystem: "npm", Dev: dev, Optional: optional})
			}
		}
	}
	return out, skipped, nil
}

func parsePnpmKey(key string) (string, string, bool) {
	k := strings.TrimPrefix(key, "/")
	if i := strings.Index(k, "("); i > 0 {
		k = k[:i]
	}
	if k == "" {
		return "", "", false
	}
	// v6/v9: name@version (name may be scoped, starting with @)
	for i := len(k) - 1; i > 0; i-- {
		if k[i] == '@' {
			name, ver := k[:i], strings.TrimPrefix(k[i+1:], "v")
			if semverish.MatchString(ver) {
				return name, ver, true
			}
			break
		}
	}
	// v5: /name/version
	if i := strings.LastIndex(k, "/"); i > 0 {
		name, ver := k[:i], strings.TrimPrefix(k[i+1:], "v")
		if semverish.MatchString(ver) {
			return name, ver, true
		}
	}
	return "", "", false
}

func parseNodeModules(root string) []Pkg {
	nm := filepath.Join(root, "node_modules")
	entries, err := os.ReadDir(nm)
	if err != nil {
		return nil
	}
	var out []Pkg
	addDir := func(dir string) {
		if len(out) >= maxNodeModulesPackages {
			return
		}
		data, err := os.ReadFile(filepath.Join(dir, "package.json"))
		if err != nil {
			return
		}
		var m struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		}
		if json.Unmarshal(data, &m) != nil {
			return
		}
		v := strings.TrimPrefix(m.Version, "v")
		if m.Name == "" || !semverish.MatchString(v) {
			return
		}
		out = append(out, Pkg{Name: m.Name, Version: v, Ecosystem: "npm"})
	}
	for _, e := range entries {
		if !e.IsDir() || e.Name() == ".bin" {
			continue
		}
		if strings.HasPrefix(e.Name(), "@") {
			subs, err := os.ReadDir(filepath.Join(nm, e.Name()))
			if err != nil {
				continue
			}
			for _, s := range subs {
				if s.IsDir() {
					addDir(filepath.Join(nm, e.Name(), s.Name()))
				}
			}
			continue
		}
		addDir(filepath.Join(nm, e.Name()))
	}
	return out
}

func globalNpm(ctx context.Context) ([]Pkg, []scanner.CoverageGap) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "npm", "ls", "-g", "--json", "--depth=0")
	out, err := cmd.Output()
	if err != nil {
		return nil, []scanner.CoverageGap{{
			Module: moduleName,
			Reason: "npm global inventory failed (npm missing or not configured): " + err.Error(),
		}}
	}
	var doc struct {
		Dependencies map[string]struct {
			Version string `json:"version"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, []scanner.CoverageGap{{Module: moduleName, Reason: "cannot parse npm global inventory"}}
	}
	var pkgs []Pkg
	for name, dep := range doc.Dependencies {
		v := strings.TrimPrefix(dep.Version, "v")
		if !semverish.MatchString(v) {
			continue
		}
		pkgs = append(pkgs, Pkg{Name: name, Version: v, Ecosystem: "npm", Direct: true})
	}
	return pkgs, nil
}
