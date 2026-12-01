package sbom

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// occurrence finds the attribution recorded for one manifest and scope.
func occurrence(p Pkg, manifest, scope string) (Occurrence, bool) {
	for _, o := range p.Occurrences {
		if o.Manifest == manifest && o.Scope == scope {
			return o, true
		}
	}
	return Occurrence{}, false
}

// TestNpmLockRecordsDependencyEdges proves directness comes from declaration
// rather than install position, and that a transitive package is traced to the
// dependency that requires it.
func TestNpmLockRecordsDependencyEdges(t *testing.T) {
	data := []byte(`{"lockfileVersion":3,"packages":{
		"": {"name":"app","version":"1.0.0","dependencies":{"a":"^1.0.0","c":"^3.0.0"}},
		"node_modules/a": {"version":"1.0.0","dependencies":{"b":"^2.0.0"}},
		"node_modules/a/node_modules/b": {"version":"2.0.0"},
		"node_modules/b": {"version":"2.1.0"},
		"node_modules/c": {"version":"3.0.0","dependencies":{"b":"^2.1.0"}}
	}}`)
	ps, _, err := parseNpmLock(data, "")
	if err != nil {
		t.Fatal(err)
	}
	byVersion := map[string]Pkg{}
	for _, p := range ps {
		byVersion[p.Name+"@"+p.Version] = p
	}

	a := byVersion["a@1.0.0"]
	if !a.Direct {
		t.Fatalf("a is declared by the root entry: %+v", a)
	}
	// npm resolves a's copy of b to the nested install, so only c reaches the
	// hoisted one.
	nested := byVersion["b@2.0.0"]
	if got := strings.Join(nested.Occurrences[0].RequiredBy, ","); got != "a" {
		t.Fatalf("nested b requiredBy = %q, want a", got)
	}
	if nested.Direct {
		t.Fatalf("nested b must not be direct: %+v", nested.Occurrences[0])
	}
	hoisted := byVersion["b@2.1.0"]
	if len(hoisted.Occurrences) != 1 {
		t.Fatalf("hoisted b occurrences = %+v", hoisted.Occurrences)
	}
	if got := strings.Join(hoisted.Occurrences[0].RequiredBy, ","); got != "c" {
		t.Fatalf("hoisted b requiredBy = %q, want c", got)
	}
	if hoisted.Direct {
		t.Fatalf("b must not be direct because the root does not declare it: %+v", hoisted)
	}
}

// TestNpmLockWorkspaceScopeAttribution proves an install under a workspace
// belongs to that workspace, not to the repository root.
func TestNpmLockWorkspaceScopeAttribution(t *testing.T) {
	data := []byte(`{"lockfileVersion":3,"packages":{
		"": {"name":"app","version":"1.0.0","dependencies":{"ui":"file:packages/ui"}},
		"packages/ui": {"name":"ui","version":"0.0.0","link":true},
		"packages/ui/node_modules/kit": {"version":"1.0.0"},
		"node_modules/root-only": {"version":"2.0.0"}
	}}`)
	ps, _, err := parseNpmLock(data, "")
	if err != nil {
		t.Fatal(err)
	}
	var kit, rootOnly *Pkg
	for i := range ps {
		switch ps[i].Name {
		case "kit":
			kit = &ps[i]
		case "root-only":
			rootOnly = &ps[i]
		}
	}
	if kit == nil || rootOnly == nil {
		t.Fatalf("inventory = %+v", ps)
	}
	if kit.Occurrences[0].Scope != "packages/ui" {
		t.Fatalf("kit scope = %q, want packages/ui", kit.Occurrences[0].Scope)
	}
	// The linked workspace records no declaration table, so the lock cannot
	// claim kit is direct; its package.json does.
	if kit.Direct {
		t.Fatalf("kit directness must come from the workspace manifest: %+v", kit.Occurrences[0])
	}
	if rootOnly.Occurrences[0].Scope != "" {
		t.Fatalf("root-only scope = %q, want the repository root", rootOnly.Occurrences[0].Scope)
	}
}

// TestDiscoveryOccurrencesAreRepositoryRelative proves the attribution that
// change-aware review compares is stable across checkouts, while the existing
// source contract keeps the path consumers open.
func TestDiscoveryOccurrencesAreRepositoryRelative(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "packages", "ui"), 0o755); err != nil {
		t.Fatal(err)
	}
	lock := []byte(`{"lockfileVersion":3,"packages":{
		"": {"name":"app","version":"1.0.0","dependencies":{"ui":"file:packages/ui"}},
		"packages/ui": {"name":"ui","version":"0.0.0","link":true},
		"packages/ui/node_modules/kit": {"version":"1.0.0"}
	}}`)
	manifest := []byte(`{"name":"ui","version":"0.0.0","dependencies":{"kit":"1.0.0"}}`)
	for name, data := range map[string][]byte{
		"package-lock.json":        lock,
		"packages/ui/package.json": manifest,
	} {
		if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(name)), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	pkgs, _ := Discover(context.Background(), Options{Deps: "all", Depth: 3, IncludeDev: true}, dir)
	var kit *Pkg
	for i := range pkgs {
		if pkgs[i].Name == "kit" {
			kit = &pkgs[i]
		}
	}
	if kit == nil {
		t.Fatalf("kit missing from inventory: %+v", pkgs)
	}
	declared, ok := occurrence(*kit, "packages/ui/package.json", "packages/ui")
	if !ok || !declared.Direct {
		t.Fatalf("kit occurrences = %+v, want a direct workspace declaration", kit.Occurrences)
	}
	resolved, ok := occurrence(*kit, "package-lock.json", "packages/ui")
	if !ok {
		t.Fatalf("kit occurrences = %+v, want the resolving lockfile too", kit.Occurrences)
	}
	if !resolved.lock {
		t.Fatal("the lockfile occurrence must outrank the declaration")
	}
	for _, o := range kit.Occurrences {
		if filepath.IsAbs(o.Manifest) {
			t.Fatalf("occurrence manifest is absolute: %q", o.Manifest)
		}
	}
	if !filepath.IsAbs(kit.Source) {
		t.Fatalf("source = %q, want the path contract kept", kit.Source)
	}
}

// TestDiscoveryOccurrencesDeterministic proves attribution does not depend on
// directory walk or map iteration order.
func TestDiscoveryOccurrencesDeterministic(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "packages", "ui"), 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"package.json": []byte(`{"dependencies":{"kit":"1.0.0","left-pad":"1.3.0"}}`),
		"package-lock.json": []byte(`{"lockfileVersion":3,"packages":{
			"": {"name":"app","version":"1.0.0","dependencies":{"kit":"^1.0.0"}},
			"node_modules/kit": {"version":"1.0.0","dependencies":{"left-pad":"^1.0.0"}},
			"node_modules/left-pad": {"version":"1.3.0"}
		}}`),
		"packages/ui/package.json": []byte(`{"dependencies":{"kit":"1.0.0"}}`),
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(name)), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	var first string
	for run := 0; run < 5; run++ {
		pkgs, _ := Discover(context.Background(), Options{Deps: "all", Depth: 3, IncludeDev: true}, dir)
		encoded, err := json.Marshal(pkgs)
		if err != nil {
			t.Fatal(err)
		}
		if run == 0 {
			first = string(encoded)
			continue
		}
		if string(encoded) != first {
			t.Fatalf("run %d differs:\n%s\n%s", run, first, encoded)
		}
	}
}

// TestRequirementsFileNameMarksDevelopment proves the development classification
// survives into the occurrence instead of being assumed runtime.
func TestRequirementsFileNameMarksDevelopment(t *testing.T) {
	data := []byte("torch==2.0.0\n")
	dev := parseRequirements(data, "requirements-dev.txt")
	runtime := parseRequirements(data, "requirements.txt")
	if len(dev) != 1 || len(runtime) != 1 {
		t.Fatalf("counts = %d/%d", len(dev), len(runtime))
	}
	if !dev[0].Dev || !dev[0].Occurrences[0].Dev || dev[0].Occurrences[0].Runtime {
		t.Fatalf("requirements-dev.txt = %+v, want development", dev[0])
	}
	if runtime[0].Dev || !runtime[0].Occurrences[0].Runtime {
		t.Fatalf("requirements.txt = %+v, want runtime", runtime[0])
	}
}

// TestParsersMarkUnknownClassification proves a format with no development split
// is recorded as unknown rather than defaulting to runtime.
func TestParsersMarkUnknownClassification(t *testing.T) {
	yarn, _, err := parseYarnV1([]byte("lodash@^4.0.0:\n  version 4.17.20\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(yarn) != 1 || !yarn[0].Occurrences[0].DevUnknown {
		t.Fatalf("yarn v1 occurrences = %+v, want unknown classification", yarn)
	}
	if yarn[0].RuntimeExposure() {
		t.Fatal("an unknown classification must not read as runtime")
	}
	cargo := parseCargoLock([]byte("[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\n" +
		"source = \"registry+https://github.com/rust-lang/crates.io-index\"\n"))
	if len(cargo) != 1 || !cargo[0].Occurrences[0].DevUnknown {
		t.Fatalf("cargo occurrences = %+v, want unknown classification", cargo)
	}
}
