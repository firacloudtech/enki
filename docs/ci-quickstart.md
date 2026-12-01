# Add enki to a GitHub CI pipeline

The scanner runs on the GitHub runner. No server, account, or hosted service
is required — the CI gate is free and sends nothing off the runner.

## 0. Publish enki (once)

The composite action lives in the enki repository, so GitHub runners must be
able to fetch it:

1. Push this repository to GitHub (public is simplest).
2. Tag a release so the action is pinned and signed:
   ```bash
   git tag v0.5.4
   git push origin v0.5.4
   ```
   `.github/workflows/release.yml` builds and signs the binaries.

If you cannot publish yet, reference a branch or commit instead of a tag:
`uses: <owner>/enki@main` (less reproducible — pin a SHA for stability).

## 1. Add the workflow to your application repo

Copy [`docs/examples/enki-workflow.yml`](examples/enki-workflow.yml) to
`.github/workflows/enki.yml` and replace `<owner>`.

The fast PR gate uses only the repository and offline modules — no host
inspection and no OSV network dependency:

```yaml
- uses: <owner>/enki@v0.5.4
  with:
    args: "--scope project --fail-on high --deps ai --modules mcp,secrets,agent-permissions"
```

What it provides:

- fails the job (exit 1) when findings meet the threshold; runtime errors
  (exit 2) always fail
- uploads `enki.sarif` and `enki-report.txt` as artifacts
- needs no secrets and sends nothing off the runner

### What CI can and cannot see

A GitHub-hosted runner is not a developer laptop. Use `--scope project` for the
PR gate and treat host checks as a separate, local responsibility.

| Scope | Inspects | Does not inspect |
|---|---|---|
| `project` | repo MCP/agent configs, repo `.env` files, repo model artifacts, project dependency manifests | network listeners, user-level configs, shell history, credential stores, OS packages |
| `host` | network listeners, user configs, history/credentials, home model caches, OS packages | repository-level configs and manifest files |
| `full` (default) | both | nothing in enki's rule set, but still subject to permissions and platform limits |

Skipped surfaces are reported as `not-applicable` coverage gaps, so a project
scan cannot claim a laptop is clean.

## 2. Optional: SARIF in code scanning

Add after the enki step if the repo has code scanning enabled (free for public
repos; private repos need GitHub Code Security):

```yaml
- uses: github/codeql-action/upload-sarif@v4
  if: always()
  with:
    sarif_file: enki.sarif
```

The artifact upload works regardless.

## 3. Review mode: gate what the change introduces

A full-repository CVE gate tells a reviewer what the repo already owes, which is
why most teams keep it on a schedule. To block on the change itself, run the
action in review mode with both commit SHAs:

```yaml
dependency-review:
  permissions:
    contents: read
  steps:
    - uses: <owner>/enki@v0.5.4
      env:
        # Only needed for review-history: true. Credentials stay in the
        # environment so they are never rendered into an action input.
        ENKI_CLOUD_URL: https://<your-hosted-endpoint>
        ENKI_CLOUD_TOKEN: ${{ secrets.ENKI_CLOUD_TOKEN }}
      with:
        mode: review
        base-ref: ${{ github.event.pull_request.base.sha }}
        head-ref: ${{ github.event.pull_request.head.sha }}
        fail-on: high
        deps: all
        review-history: true
```

The action checks out both revisions into `$RUNNER_TEMP` with
`persist-credentials: false`, compares them with one advisory view, writes the
summary to the job summary (fenced, naming both compared SHAs), and uploads
`enki-review.json` plus `enki-review.txt`. Snapshot inputs must be full commit
SHAs so a force-push cannot change what a completed run claimed to have checked.
The same SHAs are passed to `enki review --base-commit/--head-commit`, so the
report itself and any hosted history row name the revisions, not the temporary
checkout paths.

`review-history: true` stores the count-only summary in hosted review history so
the next change lands in a trend instead of in isolation. It needs
`ENKI_CLOUD_URL` and `ENKI_CLOUD_TOKEN` on the step, sends no repository content,
costs no triage credit, and never changes the job's verdict: a failed upload is a
warning, and the run id plus attempt makes a retried job idempotent.

Guarantees that make the result usable as a required check:

- Review mode will not build the scanner from source. It installs the pinned
  signed release, because a source build would compile the pull request under
  review. Use `uses: <owner>/enki@v0.5.4`, not `uses: ./`, or set `version:`.
- Nothing is installed and no repository code runs: the review parses manifests
  and lockfiles only. Machine-wide inventory (global npm, OS packages,
  `node_modules`) is excluded from both sides.
- `incomplete` coverage exits 2 and fails the step. An unreadable lockfile, a
  truncated walk, or an unanswered advisory query is reported as an unknown
  outcome, not a pass.
- Existing debt is listed separately from introduced findings, so a busy
  dependency bump does not hide the new CVE in with the old ones.

Fork pull requests get an explicit unavailable result instead of a skip: they run
without account authorization, and a skipped required check reports success on a
commit nobody reviewed. Maintain a fork contribution by fetching its head
locally and running
`enki review --base-dir BASE --head-dir HEAD --base-commit BASE_SHA --head-commit HEAD_SHA --fail-on high`,
or by dispatching this workflow with both SHAs from a trusted branch.

See [docs/examples/enki-workflow.yml](examples/enki-workflow.yml) for the full
two-job example and [docs/dependencies.md](dependencies.md#reviewing-a-change)
for the CLI flags.

## 4. Nightly full scan

Dependency and Linux package checks call `api.osv.dev`, KEV, and EPSS. Run them
on a schedule, not on every PR:

```yaml
on:
  schedule: [{cron: "17 3 * * *"}]
  workflow_dispatch:
```

```yaml
- uses: actions/cache@v6
  with:
    path: ~/.cache/enki
    key: enki-osv-${{ hashFiles('**/package-lock.json', '**/requirements*.txt') }}

- uses: <owner>/enki@v0.5.4
  with:
    args: "--scope project --fail-on critical --deps all"
```

The cache keeps OSV advisory details fresh within the 24 h TTL while cutting
API traffic.

## 5. Start conservative, then tighten

Suggested progression:

1. `--fail-on critical --modules mcp,secrets,agent-permissions` (noisy legacy repos)
2. `--fail-on high` for the AI/MCP/secret gate
3. `--deps all --fail-on high` in the nightly job
4. Suppress reviewed findings with `--ignore-rule RULE-ID` and a reason in the
   PR description; never suppress whole modules

Exit codes: `0` clean/below threshold, `1` threshold met, `2` error.

## 6. Private repositories

- The action repo must be readable by the runner (public, or same org with
  Actions access enabled).
- Alternatively install from a release asset or `go install` in a step:
  ```yaml
  - run: go install github.com/<owner>/enki/cmd/enki@v0.5.4
  - run: enki scan --sarif --report enki-report.txt --fail-on high > enki.sarif
  ```

## 7. Optional: AI triage in CI (BYOK)

Triage is not needed for the gate. If you want it, run `enki triage
report.json` with `ENKI_AI_PROVIDER`, `ENKI_AI_BASE_URL`, and `ENKI_AI_KEY`
from GitHub secrets. Prefer a provider endpoint your runner can reach
directly; keep triage out of the blocking gate because it is advisory and adds
latency/cost.

## Troubleshooting

| Symptom | Cause |
|---|---|
| "Resource not accessible by integration" on SARIF upload | Code scanning not enabled for the repo |
| Action cannot be found | Action repo private / tag missing |
| "osv.dev unreachable … unknown" | Runner egress blocked; allow `api.osv.dev`, `www.cisa.gov`, `api.first.org`, or keep the offline module set |
| Findings on legacy code | Start at `--fail-on critical`, then ratchet |
| Exit code 1 on a clean-looking PR | Lower the threshold or suppress the specific reviewed rule |
