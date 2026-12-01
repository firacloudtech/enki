package sbom

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/firacloudtech/enki/internal/scanner"
)

// Pkg is a dependency resolved to an exact version.
type Pkg struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Ecosystem string `json:"ecosystem"`
	Source    string `json:"source"`
	Direct    bool   `json:"direct,omitempty"`
	Dev       bool   `json:"dev,omitempty"`
	Optional  bool   `json:"optional,omitempty"`
}

// Options controls package discovery.
type Options struct {
	Deps            string   // "all" or "ai"
	Roots           []string // project roots; defaults to the working directory
	Depth           int      // directory walk depth
	IncludeDev      bool
	IncludeGlobal   bool
	ScanNodeModules bool
	OSPackages      bool
	NoProject       bool // skip project manifests (host-scoped scans)
}

// DefaultOptions scans everything under the working directory.
func DefaultOptions() Options {
	return Options{Deps: "all", Depth: 3, IncludeDev: true, OSPackages: true}
}

func (o Options) normalized() Options {
	if o.Deps == "" {
		o.Deps = "all"
	}
	if o.Depth <= 0 {
		o.Depth = 3
	}
	return o
}

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, ".venv": true, "venv": true, "env": true,
	"__pycache__": true, ".cache": true, "dist": true, "build": true,
	".next": true, "target": true, ".idea": true, ".vscode": true, "vendor": true,
}

const (
	maxWalkFiles = 200000
	// maxManifestBytes bounds a single dependency file. Lockfiles of real
	// projects stay far below it, so anything larger is treated as a hostile or
	// mistaken input rather than an inventory.
	maxManifestBytes = 16 << 20
)

// sourceKind classifies how authoritative a parsed file is about installed
// versions.
type sourceKind int

const (
	// kindLock pins resolved versions (lockfiles, requirements pins).
	kindLock sourceKind = iota
	// kindManifest declares versions and is subordinate to a lock in scope.
	kindManifest
)

// discoveredGroup is one file's parsed inventory.
type discoveredGroup struct {
	pkgs []Pkg
	path string
	kind sourceKind
}

var (
	errNotRegular = errors.New("refusing to read a symlink or special file")
	errTooLarge   = errors.New("file exceeds the per-file read limit")
)

// readManifest reads a dependency file with a size bound and without following
// a symlink or irregular node, so one crafted file cannot exhaust memory.
func readManifest(path string, d fs.DirEntry) ([]byte, error) {
	if d != nil && !d.Type().IsRegular() {
		return nil, errNotRegular
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, maxManifestBytes+1))
	closeErr := f.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if int64(len(data)) > maxManifestBytes {
		return nil, errTooLarge
	}
	return data, nil
}

// Discover parses every supported manifest/lockfile under the configured
// roots (plus optional global and OS package inventories) and returns a
// deduplicated package inventory. It never performs network calls.
func Discover(ctx context.Context, opts Options, defaultRoot string) ([]Pkg, []scanner.CoverageGap) {
	opts = opts.normalized()
	roots := opts.Roots
	if len(roots) == 0 {
		roots = []string{defaultRoot}
	}

	var gaps []scanner.CoverageGap
	set := newPackageSet()
	var groups []discoveredGroup
	manifestDirs := map[string]map[string]bool{} // ecosystem -> directories
	lockDirs := map[string]map[string]bool{}     // ecosystem -> directories
	truncatedRoots := []string{}
	files := 0

	// readFile reads a dependency file, recording why it could not be used.
	readFile := func(path string, d fs.DirEntry) ([]byte, bool) {
		data, err := readManifest(path, d)
		if err != nil {
			kind := scanner.GapError
			if errors.Is(err, errNotRegular) || errors.Is(err, errTooLarge) {
				kind = scanner.GapUnsupported
			}
			gaps = append(gaps, scanner.CoverageGap{Module: moduleName, Kind: kind, Reason: "cannot read " + path + ": " + err.Error()})
			return nil, false
		}
		return data, true
	}

	if !opts.NoProject {
		for _, root := range roots {
			root = filepath.Clean(root)
			err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
				if walkErr != nil {
					return nil
				}
				rel, relErr := filepath.Rel(root, path)
				if relErr != nil {
					return nil
				}
				depth := strings.Count(rel, string(os.PathSeparator))
				if d.IsDir() {
					if path != root && (skipDirs[d.Name()] || depth >= opts.Depth) {
						return filepath.SkipDir
					}
					return nil
				}
				files++
				if files > maxWalkFiles {
					truncatedRoots = append(truncatedRoots, root)
					return filepath.SkipAll
				}

				base := d.Name()
				dir := filepath.Dir(path)
				switch {
				case base == "package-lock.json" || base == "npm-shrinkwrap.json":
					data, ok := readFile(path, d)
					if !ok {
						return nil
					}
					ps, skipped, perr := parseNpmLock(data)
					if perr != nil {
						gaps = append(gaps, scanner.CoverageGap{Module: moduleName, Kind: scanner.GapError, Reason: "cannot parse " + path + ": " + perr.Error()})
						return nil
					}
					if skipped > 0 {
						gaps = append(gaps, scanner.CoverageGap{Module: moduleName, Kind: scanner.GapTruncated, Reason: fmt.Sprintf("%d non-registry npm dependencies skipped in %s", skipped, path)})
					}
					groups = append(groups, discoveredGroup{pkgs: ps, path: path, kind: kindLock})
					noteDir(lockDirs, "npm", dir)
				case base == "yarn.lock":
					data, ok := readFile(path, d)
					if !ok {
						return nil
					}
					ps, skipped, perr := parseYarnLock(data)
					if perr != nil {
						gaps = append(gaps, scanner.CoverageGap{Module: moduleName, Kind: scanner.GapError, Reason: "cannot parse " + path + ": " + perr.Error()})
						return nil
					}
					if skipped > 0 {
						gaps = append(gaps, scanner.CoverageGap{Module: moduleName, Kind: scanner.GapTruncated, Reason: fmt.Sprintf("%d yarn entries without registry versions skipped in %s", skipped, path)})
					}
					groups = append(groups, discoveredGroup{pkgs: ps, path: path, kind: kindLock})
					noteDir(lockDirs, "npm", dir)
				case base == "pnpm-lock.yaml":
					data, ok := readFile(path, d)
					if !ok {
						return nil
					}
					ps, skipped, perr := parsePnpmLock(data)
					if perr != nil {
						gaps = append(gaps, scanner.CoverageGap{Module: moduleName, Kind: scanner.GapError, Reason: "cannot parse " + path + ": " + perr.Error()})
						return nil
					}
					if skipped > 0 {
						gaps = append(gaps, scanner.CoverageGap{Module: moduleName, Kind: scanner.GapTruncated, Reason: fmt.Sprintf("%d pnpm entries without registry versions skipped in %s", skipped, path)})
					}
					groups = append(groups, discoveredGroup{pkgs: ps, path: path, kind: kindLock})
					noteDir(lockDirs, "npm", dir)
				case base == "bun.lock":
					data, ok := readFile(path, d)
					if !ok {
						return nil
					}
					ps, skipped, perr := parseBunLock(data)
					if perr != nil {
						gaps = append(gaps, scanner.CoverageGap{Module: moduleName, Kind: scanner.GapError, Reason: "cannot parse " + path + ": " + perr.Error()})
						return nil
					}
					if skipped > 0 {
						gaps = append(gaps, scanner.CoverageGap{Module: moduleName, Kind: scanner.GapTruncated, Reason: fmt.Sprintf("%d bun entries without a registry version skipped in %s", skipped, path)})
					}
					groups = append(groups, discoveredGroup{pkgs: ps, path: path, kind: kindLock})
					noteDir(lockDirs, "npm", dir)
				case base == "bun.lockb":
					// The legacy binary lockfile cannot be read without bun;
					// only note the blind spot when the text form is absent.
					// It does not supersede package.json declarations, because
					// nothing was resolved from it.
					if _, statErr := os.Stat(filepath.Join(dir, "bun.lock")); os.IsNotExist(statErr) {
						gaps = append(gaps, scanner.CoverageGap{Module: moduleName, Kind: scanner.GapUnsupported, Reason: "binary bun.lockb is not parsed; run `bun install` to regenerate bun.lock: " + path})
					}
				case base == "package.json":
					data, ok := readFile(path, d)
					if !ok {
						return nil
					}
					noteDir(manifestDirs, "npm", dir)
					groups = append(groups, discoveredGroup{pkgs: parsePackageJSON(data), path: path, kind: kindManifest})
				case strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt"):
					data, ok := readFile(path, d)
					if !ok {
						return nil
					}
					groups = append(groups, discoveredGroup{pkgs: parseRequirements(data), path: path, kind: kindLock})
					noteDir(lockDirs, "PyPI", dir)
				case base == "pyproject.toml":
					data, ok := readFile(path, d)
					if !ok {
						return nil
					}
					noteDir(manifestDirs, "PyPI", dir)
					groups = append(groups, discoveredGroup{pkgs: parsePyproject(data), path: path, kind: kindManifest})
				case base == "poetry.lock" || base == "pdm.lock":
					data, ok := readFile(path, d)
					if !ok {
						return nil
					}
					ps, skipped := parseTOMLPackages(data, false)
					if skipped > 0 {
						gaps = append(gaps, scanner.CoverageGap{Module: moduleName, Kind: scanner.GapTruncated, Reason: fmt.Sprintf("%d non-registry entries skipped in %s", skipped, path)})
					}
					groups = append(groups, discoveredGroup{pkgs: ps, path: path, kind: kindLock})
					noteDir(lockDirs, "PyPI", dir)
				case base == "uv.lock":
					data, ok := readFile(path, d)
					if !ok {
						return nil
					}
					ps, skipped := parseTOMLPackages(data, true)
					if skipped > 0 {
						gaps = append(gaps, scanner.CoverageGap{Module: moduleName, Kind: scanner.GapTruncated, Reason: fmt.Sprintf("%d editable/git/path packages skipped in %s", skipped, path)})
					}
					groups = append(groups, discoveredGroup{pkgs: ps, path: path, kind: kindLock})
					noteDir(lockDirs, "PyPI", dir)
				case base == "Pipfile.lock":
					data, ok := readFile(path, d)
					if !ok {
						return nil
					}
					ps, perr := parsePipfileLock(data)
					if perr != nil {
						gaps = append(gaps, scanner.CoverageGap{Module: moduleName, Kind: scanner.GapError, Reason: "cannot parse " + path + ": " + perr.Error()})
						return nil
					}
					groups = append(groups, discoveredGroup{pkgs: ps, path: path, kind: kindLock})
					noteDir(lockDirs, "PyPI", dir)
				case base == "go.mod":
					data, ok := readFile(path, d)
					if !ok {
						return nil
					}
					ps, skipped := parseGoMod(data)
					if skipped > 0 {
						gaps = append(gaps, scanner.CoverageGap{Module: moduleName, Kind: scanner.GapTruncated, Reason: fmt.Sprintf("%d local/unversioned Go replacements skipped in %s", skipped, path)})
					}
					groups = append(groups, discoveredGroup{pkgs: ps, path: path, kind: kindLock})
				case base == "go.sum":
					// go.sum cannot identify the selected version; only note the
					// blind spot when go.mod is absent.
					if _, statErr := os.Stat(filepath.Join(dir, "go.mod")); os.IsNotExist(statErr) {
						gaps = append(gaps, scanner.CoverageGap{Module: moduleName, Kind: scanner.GapUnsupported, Reason: "go.sum without go.mod cannot resolve selected module versions: " + path})
					}
				case base == "Cargo.lock":
					data, ok := readFile(path, d)
					if !ok {
						return nil
					}
					groups = append(groups, discoveredGroup{pkgs: parseCargoLock(data), path: path, kind: kindLock})
				case base == "packages.lock.json":
					data, ok := readFile(path, d)
					if !ok {
						return nil
					}
					ps, perr := parseNuGetLock(data)
					if perr != nil {
						gaps = append(gaps, scanner.CoverageGap{Module: moduleName, Kind: scanner.GapError, Reason: "cannot parse " + path + ": " + perr.Error()})
						return nil
					}
					groups = append(groups, discoveredGroup{pkgs: ps, path: path, kind: kindLock})
				case base == "project.assets.json" && filepath.Base(dir) == "obj":
					data, ok := readFile(path, d)
					if !ok {
						return nil
					}
					ps, perr := parseProjectAssets(data)
					if perr != nil {
						gaps = append(gaps, scanner.CoverageGap{Module: moduleName, Kind: scanner.GapError, Reason: "cannot parse " + path + ": " + perr.Error()})
						return nil
					}
					groups = append(groups, discoveredGroup{pkgs: ps, path: path, kind: kindLock})
				}
				return nil
			})
			if err != nil {
				gaps = append(gaps, scanner.CoverageGap{Module: moduleName, Kind: scanner.GapError, Reason: "walk failed for " + root + ": " + err.Error()})
			}
		}
	}

	for _, root := range truncatedRoots {
		gaps = append(gaps, scanner.CoverageGap{
			Module: moduleName,
			Kind:   scanner.GapTruncated,
			Reason: fmt.Sprintf("%s: directory walk stopped at the %d file limit; manifests below that point were not inspected", root, maxWalkFiles),
		})
	}

	// Lockfiles and pinned inventories are authoritative; a declaration that a
	// lock in scope already resolves is suppressed so the same dependency is not
	// reported at two versions.
	authoritative := map[string]bool{}
	for _, g := range groups {
		if g.kind != kindLock {
			continue
		}
		set.addAll(g.pkgs, g.path)
		for _, p := range g.pkgs {
			authoritative[nameKey(p.Ecosystem, p.Name)] = true
		}
	}
	for _, g := range groups {
		if g.kind != kindManifest {
			continue
		}
		dir := filepath.Dir(g.path)
		for _, p := range g.pkgs {
			if authoritative[nameKey(p.Ecosystem, p.Name)] && lockInScope(lockDirs[p.Ecosystem], dir) {
				set.markDirect(p.Ecosystem, p.Name)
				continue
			}
			set.addAll([]Pkg{p}, g.path)
		}
	}

	// Gaps are enumerated in sorted directory order, so a repeated scan of the
	// same tree reports the same blind spots.
	declared := make([]string, 0)
	for eco, dirs := range manifestDirs {
		for dir := range dirs {
			if lockInScope(lockDirs[eco], dir) {
				continue
			}
			declared = append(declared, dir)
		}
	}
	sort.Strings(declared)
	gapCount := 0
	for _, dir := range declared {
		if gapCount >= 10 {
			gaps = append(gaps, scanner.CoverageGap{Module: moduleName, Kind: scanner.GapUnsupported, Reason: "additional manifests without a resolving lockfile were not enumerated"})
			break
		}
		gapCount++
		gaps = append(gaps, scanner.CoverageGap{
			Module: moduleName,
			Kind:   scanner.GapUnsupported,
			Reason: "manifest without a resolving lockfile: version ranges are unresolved, coverage is incomplete in " + dir,
		})
	}

	if opts.ScanNodeModules && !opts.NoProject {
		for _, root := range roots {
			ps := parseNodeModules(filepath.Clean(root))
			set.addAll(ps, "node_modules")
		}
	}
	if opts.IncludeGlobal {
		ps, globalGaps := globalNpm(ctx)
		set.addAll(ps, "npm-global")
		gaps = append(gaps, globalGaps...)
	}
	if opts.OSPackages {
		ps, osGaps := inventoryOSPackages(ctx)
		set.addAll(ps, "os")
		gaps = append(gaps, osGaps...)
	}

	if !opts.IncludeDev {
		set.dropDev()
	}
	return set.list(), gaps
}

func noteDir(m map[string]map[string]bool, eco, dir string) {
	if m[eco] == nil {
		m[eco] = map[string]bool{}
	}
	m[eco][dir] = true
}

// lockInScope reports whether a lockfile covers dir itself or one of its
// parents, which is how npm workspaces and Python projects nest manifests.
func lockInScope(locks map[string]bool, dir string) bool {
	for locks != nil {
		if locks[dir] {
			return true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false
		}
		dir = parent
	}
	return false
}

// packageSet deduplicates name@version across sources and merges flags.
type packageSet struct {
	byKey  map[string]*Pkg
	byName map[string][]*Pkg
}

func newPackageSet() *packageSet {
	return &packageSet{byKey: map[string]*Pkg{}, byName: map[string][]*Pkg{}}
}

// nameKey is the ecosystem-normalized identity of a package, so spelling
// variants that the registry treats as one package (PEP 503 for PyPI) also
// collapse to one inventory entry, one advisory query, and one finding.
func nameKey(ecosystem, name string) string {
	return ecosystem + "|" + normalizeName(ecosystem, name)
}

func packageKey(ecosystem, name, version string) string {
	return nameKey(ecosystem, name) + "|" + version
}

// markDirect attributes an already-resolved package as a direct dependency,
// which is what a manifest declaration means even when the lockfile supplies the
// authoritative version.
func (s *packageSet) markDirect(ecosystem, name string) {
	for _, p := range s.byName[nameKey(ecosystem, name)] {
		p.Direct = true
	}
}

func (s *packageSet) addAll(ps []Pkg, source string) {
	for _, p := range ps {
		if p.Name == "" || p.Version == "" {
			continue
		}
		if p.Source == "" {
			p.Source = source
		}
		key := packageKey(p.Ecosystem, p.Name, p.Version)
		if existing, ok := s.byKey[key]; ok {
			existing.Dev = existing.Dev && p.Dev
			existing.Optional = existing.Optional || p.Optional
			existing.Direct = existing.Direct || p.Direct
			continue
		}
		cp := p
		s.byKey[key] = &cp
		s.byName[nameKey(p.Ecosystem, p.Name)] = append(s.byName[nameKey(p.Ecosystem, p.Name)], &cp)
	}
}

func (s *packageSet) dropDev() {
	for key, p := range s.byKey {
		if p.Dev {
			delete(s.byKey, key)
		}
	}
}

func (s *packageSet) list() []Pkg {
	out := make([]Pkg, 0, len(s.byKey))
	for _, p := range s.byKey {
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Ecosystem != out[j].Ecosystem {
			return out[i].Ecosystem < out[j].Ecosystem
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Version < out[j].Version
	})
	return out
}

// normalizeName canonicalizes package names for catalog matching.
func normalizeName(ecosystem, name string) string {
	n := strings.ToLower(name)
	if ecosystem == "PyPI" {
		n = strings.ReplaceAll(n, "_", "-")
		n = strings.ReplaceAll(n, ".", "-")
	}
	return n
}

// osvName is the package name sent to OSV. PyPI names are canonicalized per
// PEP 503 so spelling variants resolve to one registry identity; other
// ecosystems are queried with their name as written, because Go module paths
// and npm scopes are case-sensitive.
func osvName(p Pkg) string {
	if p.Ecosystem == "PyPI" {
		return normalizeName(p.Ecosystem, p.Name)
	}
	return p.Name
}

var aiCatalog = map[string]map[string]bool{
	"PyPI": setOf(
		"torch", "torchvision", "torchaudio", "tensorflow", "keras", "jax", "flax",
		"transformers", "tokenizers", "safetensors", "accelerate", "peft", "trl",
		"diffusers", "sentence-transformers", "langchain", "langchain-core",
		"langchain-community", "langchain-openai", "langchain-anthropic",
		"llama-index", "llama-index-core", "gradio", "vllm", "openai", "anthropic",
		"huggingface-hub", "datasets", "mcp", "fastmcp", "ollama", "litellm",
		"autogen-agentchat", "pyautogen", "crewai", "pydantic-ai", "instructor",
		"bitsandbytes", "xformers", "onnxruntime", "mlflow", "ray", "langgraph",
		"semantic-kernel", "google-generativeai", "google-genai", "cohere",
	),
	"npm": setOf(
		"openai", "@anthropic-ai/sdk", "@modelcontextprotocol/sdk", "langchain",
		"@langchain/core", "@langchain/openai", "@langchain/anthropic", "ai",
		"ollama", "llamaindex", "@huggingface/inference", "@xenova/transformers",
		"@google/generative-ai", "@google/genai", "cohere-ai", "groq-sdk",
		"mistralai", "@mistralai/mistralai", "@ai-sdk/openai", "@ai-sdk/anthropic",
	),
}

func setOf(items ...string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, it := range items {
		m[it] = true
	}
	return m
}

func isAIPackage(ecosystem, name string) bool {
	catalog, ok := aiCatalog[ecosystem]
	if !ok {
		return false
	}
	if ecosystem == "npm" {
		return catalog[strings.ToLower(name)]
	}
	return catalog[normalizeName(ecosystem, name)]
}

func sanitizeForID(name string) string {
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	return b.String()
}
