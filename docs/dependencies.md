# Dependency coverage

enki inventories dependencies from lockfiles (preferred), manifests, optional
fallbacks, and the Linux package database, then queries OSV per exact
version. Unknown status (network failure, unsupported distro, lockfile-less
ranges) is reported as a coverage gap, never as "clean".

## Parsed lockfiles and manifests

| Ecosystem | Files | Notes |
|---|---|---|
| npm | `package-lock.json`, `npm-shrinkwrap.json` | v1 recursive tree and v2/v3 `packages` map |
| npm | `yarn.lock` | classic v1 and Berry (v2+) |
| npm | `pnpm-lock.yaml` | v5/v6/v9 key grammars, multi-document (pnpm >= 12) |
| npm | `bun.lock` | lockfileVersion 1 and 2; registry hosts keep their package identity (including tarball and mirror URLs); workspace links and git, file, or other non-registry sources are gaps. The legacy binary `bun.lockb` is not parsed. |
| npm | `package.json` | declarations are reported when no same-directory or ancestor npm lock resolves that package; lockfile versions take precedence |
| PyPI | `requirements*.txt`, `pyproject.toml`, `poetry.lock`, `pdm.lock`, `uv.lock`, `Pipfile.lock` | pinned requirements and lockfiles resolve versions; a same-directory or ancestor lock takes precedence over matching `pyproject.toml` declarations; editable/git/path sources are gaps |
| Go | `go.mod` | a lone `go.sum` cannot identify the selected version and is a gap |
| crates.io | `Cargo.lock` | |
| NuGet | `packages.lock.json`, `obj/project.assets.json` | |
| Linux OS | `dpkg-query`, `rpm -qa`, `/lib/apk/db/installed` | with `--os-packages` |

## Flags

`enki scan` defaults to the AI catalog so a routine configuration scan does
not turn into a noisy CVE sweep.

| Flag | Default | Purpose |
|---|---|---|
| `--deps ai\|all` | `ai` | `ai` limits scanning to the AI package catalog; `all` checks every resolved package |
| `--paths` | cwd | additional project roots (repeatable) |
| `--depth` | 3 | manifest discovery walk depth |
| `--include-dev` | true | include dev dependencies (tagged otherwise) |
| `--include-global` | false | `npm ls -g --depth=0` inventory |
| `--scan-node-modules` | false | lockfile-less fallback |
| `--os-packages` | false | Linux distro package inventory (opt-in) |

`enki sbom [flags] [-o file] [--vulns]` is the explicit inventory command and
defaults to `--deps all --os-packages`; `--vulns` adds OSV advisories (network
required).

## Reviewing a change

`enki scan` answers what a machine contains. `enki review` answers what a change
adds, which is the question a pull request gate has to ask:

```sh
git worktree add /tmp/base <base-sha>
enki review --base-dir /tmp/base --head-dir . \
  --base-commit <base-sha> --head-commit <head-sha> \
  --deps all --fail-on high
```

Both directories are read-only inputs. The review discovers manifests in each
snapshot, queries OSV once for the deduplicated union of packages, and applies
that same advisory view to both sides, so an advisory published between the two
scans cannot appear as an introduction. Classification keys on
(manifest, package name, advisory) rather than version, so a vulnerable-to-
vulnerable upgrade stays `existing` and only genuinely new exposure is
`introduced`. Each attribution keeps its manifest path, workspace scope, and
direct/dev/runtime classification, so a finding says which lockfile pulled it in.

`--base-commit` and `--head-commit` record which revisions the directories hold.
They are optional, and enki never derives them itself: a review does not run git
inside the tree under review, because a repository can influence the configuration
of a git command run inside it. Whoever created the snapshots knows the SHAs, so
whoever creates them supplies them.

| Flag | Default | Purpose |
|---|---|---|
| `--base-dir`, `--head-dir` | required | the two snapshot roots |
| `--base-commit`, `--head-commit` | – | 7-64 character hex SHA each directory holds |
| `--deps ai\|all` | `all` | AI catalog only, or every resolved package |
| `--depth` | 3 | manifest walk depth per snapshot |
| `--include-dev` | true | include dev dependencies |
| `--fail-on` | `none` | exit 1 when the change introduces a finding at or above this severity |
| `--json` | false | versioned `enki-review/1` document on stdout |
| `--report FILE` | – | also write the human summary to a file (use with `--json`) |
| `--upload` | false | store the count-only summary in hosted review history (needs `--consent`) |
| `--consent` | false | confirm the summary may be uploaded |

Exit codes: `0` the review passed, `1` introduced findings at or above
`--fail-on`, `2` incomplete coverage or unusable input. An unreadable or
malformed lockfile, a permission denial, a truncated walk, or an unanswered OSV
query makes the verdict `incomplete`, never `clear`: a comparison that could not
be made is not evidence of safety. Repositories with no supported manifest report
`not-applicable`, which is distinct from a clean dependency tree.

Machine-wide state is excluded on both sides (global npm packages, the OS package
inventory, installed `node_modules`), so the review describes repository content
and never runs `npm ls -g`, installs a dependency, or executes contributed code.
Renaming a manifest resolves its attributions as `moved` rather than
introduced-plus-resolved; a rename that also changes the dependency set will
report both.

### Uploading the summary

`--upload --consent` sends the review outcome to hosted review history
(`ENKI_CLOUD_URL`, `ENKI_CLOUD_TOKEN`), where it becomes one row in a
per-repository trend. The upload is a counts-only summary: introduced, existing,
and resolved totals, the severity split of the introduced items, the coverage gap
count, the verdict, the dependency scope, the scanner version, the compared
commit SHAs, and the CI context read from `GITHUB_*`. It never carries source,
lockfiles, the package inventory, manifest paths, advisory titles, or local paths.

It is separate from every other agreement in enki:

- Running a review authorizes nothing. `--upload` and `--consent` are what
  authorize one stored summary, and consent to send a triage payload does not
  imply it.
- It costs nothing. An upload charges no triage credit and consumes no scan
  authorization; it records the result of a review that already ran locally.
- It cannot change the verdict. An upload failure is a warning on stderr, so a
  blocked review stays blocked and a clean one stays clean. History is a record
  of the local result, never a gate on it.

Re-uploading the same outcome under the same id is idempotent, which is why a
GitHub Actions run uses its run id and attempt as the id. Re-using an id for a
different outcome is refused, because silently keeping one of two conflicting
results would make the trend unreadable. See
[hosted review history](premium.md#review-history).

## When to use another scanner

enki is not a full software-composition analysis replacement. It focuses on
AI-adjacent packages and on connecting dependency findings to the
configuration and host context around them.

| Tool | Better for |
|---|---|
| Trivy | Container images, broad OS/application CVE coverage, IaC scanning |
| Grype | Image and filesystem CVE matching with SBOM input |
| OSV-Scanner | Broad OSV coverage across ecosystems and lockfiles |

Use `enki sbom -o bom.json` when you want a CycloneDX inventory that another
tool can consume. There is intentionally no Trivy/Grype JSON import mode yet:
maintaining a second resolver is more work than value until users ask for it.
If you need broad CVE coverage in CI today, run Trivy or Grype alongside enki.

## Ecosystem mapping (Linux)

| Distro | OSV ecosystem | Source of truth |
|---|---|---|
| Debian | `Debian:<major>` | `dpkg-query` source package + source version (epoch preserved) |
| Ubuntu | `Ubuntu:<version>[:LTS]` | same |
| Alpine | `Alpine:v<major.minor>` | `/lib/apk/db/installed` origin field |
| Rocky Linux | `Rocky Linux:<major>` | `rpm -qa` NAME + EVR |
| AlmaLinux | `AlmaLinux:<major>` | same |
| RHEL | — (deferred; stream-scoped ecosystems) | inventory-only + gap |
| Fedora / Arch / CentOS Stream | unsupported by OSV | inventory-only + gap |

## Severity

1. CVSS v3.0/3.1 base score computed from the advisory vector.
2. GHSA qualitative rating (`database_specific.severity`).
3. Medium when neither exists (common for distro advisories).

CISA KEV forces at least HIGH; EPSS ≥ 0.5 raises one level; KEV plus
EPSS ≥ 0.9 becomes CRITICAL.

## Remediation

SBOM findings are `GUIDANCE`/RISKY actions: enki reports the highest fixed
version from the advisory and (where the ecosystem allows it) a package-manager
command, but never runs it.

| Ecosystem | Command shape |
|---|---|
| PyPI | `python3 -m pip install --upgrade "pkg>=X"` |
| npm | `npm install pkg@X` |
| Go | `go get pkg@X` |
| crates.io | `cargo update -p pkg --precise X` |
| NuGet | `dotnet add package Pkg --version X` |
| Debian/Ubuntu | `sudo apt-get install --only-upgrade pkg` |
| Alpine | `sudo apk upgrade pkg` |
| Rocky/Alma | `sudo dnf upgrade pkg` |

Firewall remediation is diagnostics-aware: enki picks `ufw`, `nft`,
`firewalld`, `iptables`, `pfctl`, or `netsh` based on the host and states when
sudo/administrator is required. Rebinding the service to loopback is always
preferred over a firewall rule.

## Volume and safety

- Packages are capped per run (10 000) and advisories at 1 500, with explicit
  gaps when truncation happens.
- Advisory details are fetched with a 12-way pool and jittered backoff; a 24 h
  disk cache reduces repeat traffic.
- enki never executes package managers other than read-only inventory
  commands (`dpkg-query -W`, `rpm -qa`, file reads) and `npm ls -g` when
  explicitly enabled.

## Known limitations

- Maven/Gradle dependency resolution is not implemented (requires a build).
- `go.sum` without `go.mod` cannot identify selected versions.
- Declarations without a resolving lockfile remain visible in the inventory,
  but version ranges are unresolved and are reported as a coverage gap rather
  than queried as pinned dependencies.
- RHEL support needs stream-scoped ecosystems and is deferred.
