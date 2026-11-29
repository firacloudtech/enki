# MCP registry submissions

`server.json` at the repository root is metadata for the local **stdio** MCP
server (`enki-mcp`). Its packaged distribution is the multi-arch OCI image
`ghcr.io/firacloudtech/enki-mcp:<Version>`, built by goreleaser on every
release tag (see `Dockerfile.mcp`). It deliberately carries no remote registry
entry: hosted MCP is a separate paid surface published from a private
repository, not from the open core. `enki-mcp --http` is a self-host option
for your own LAN or tailnet (see [getting-started.md](getting-started.md)),
not a hosted endpoint, and must not be registered as a remote server.

Status: the live official registry entry is `io.github.firacloudtech/enki`
(2026-11-29, v0.5.4, status `active`), published from GitHub Actions via OIDC
after the ghcr package was made public in publish-registry.yml run
[46287777530](https://github.com/firacloudtech/enki/actions/runs/46287777530).
The pre-move personal entry `io.github.yogenpoonudurai/enki` (v0.5.3) is
`deprecated` with message "Moved to io.github.firacloudtech/enki". The
automated release flow re-publishes the org entry after each new image
release; see [release.md](release.md#cut-a-release).

## Packaged distribution (OCI)

- The release workflow pushes `ghcr.io/firacloudtech/enki-mcp:<Version>`
  (linux/amd64 + linux/arm64 manifest) via the goreleaser `dockers_v2` pipe.
- Two Dockerfiles, on purpose: `Dockerfile.mcp` is the goreleaser variant that
  stages pre-cross-compiled binaries from the build context, and the root
  `Dockerfile` is a self-contained multi-stage source build for consumers
  that run `docker build` against the repository (notably the Docker MCP
  Registry, which analyzes the root `Dockerfile`). Both carry the same
  ownership label.
- The image must carry the label
  `io.modelcontextprotocol.server.name=io.github.firacloudtech/enki`;
  the registry uses it to verify image ownership. Set in `Dockerfile.mcp`;
  do not remove.
- `server.json` `packages[].identifier` pins the exact image version (the
  registry rejects version ranges). Bump it in the same release-prep commit
  as the `version` field, and never publish a server.json whose pinned image
  tag does not yet exist on ghcr.io.
- Container scope: the packaged server sees only the image filesystem, so a
  registry install without extra configuration audits an empty container, not
  the user's machine. Users who want host visibility must edit the generated
  client config to bind-mount what they scan and run as their own uid, e.g.
  `docker run -i --rm -u "$(id -u):$(id -g)" -v "$HOME":/workspace --workdir /workspace ghcr.io/firacloudtech/enki-mcp:<Version>`
  (the default nonroot user cannot read private paths like `~/.ssh`). The
  `go install` and release-binary paths are the mount-free alternative; point
  users at getting-started.md when directory listings offer only the
  container install.

## Official MCP Registry (preview)

Publishing the org entry is automated by `.github/workflows/publish-registry.yml`.
It is called by `auto-release.yml` immediately after the release workflow for
the new image succeeds through the reusable workflow interface. The job
downloads a cosign-verified `mcp-publisher`, authenticates with GitHub OIDC,
validates `server.json`, and publishes. No secrets are involved.

Verify:

```bash
curl "https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.firacloudtech/enki"
```

Notes:

- Publishing does not happen via a PR to the registry repository; use the CLI.
- With GitHub auth the name must start with `io.github.<your-username>/`.
  The device-flow login authenticates your personal account, so it cannot
  claim `io.github.firacloudtech/`; the registry accepts an organisation
  namespace when publishing from GitHub Actions (OIDC) on that
  organisation's repository. That is why the workflow, not the laptop CLI,
  publishes the org entry.
- The device flow remains useful for personal-namespace maintenance, e.g.
  retiring the pre-move entry once the org entry is active:
  `mcp-publisher login github` then
  `mcp-publisher status --status deprecated --message "Moved to io.github.firacloudtech/enki" --all-versions io.github.yogenpoonudurai/enki`.
- Publish only after the release tag whose image version is pinned in
  `server.json` has completed (the registry importer pulls the image to
  verify the ownership label). Do not point the entry at the paid hosted
  endpoint.
- Registry is in preview; data resets are possible.

## Other directories

Checked 2026-11-29: publication to the official MCP Registry did **not** seed
any of these three. Each needs its own logged-in submission, done by a human
through the vendor's web UI; none of them can be automated from CI.

### mcp.so: skipped (paid-only)

- Verified 2026-11-29: new server listings are paywalled. The form at
  `https://mcp.so/submit?type=server` requires the one-time $39 fee; the paid
  option cannot be unchecked, even when signed in with GitHub.
- The former free intake path (the `chatmcp/mcp-directory` GitHub repository)
  is now only the site's source code; it has no listing contribution process.
- Decision: skip. The fee buys an SEO backlink and a verified badge, not
  discovery by security-tool users; the official registry and Glama are the
  surfaces that matter. Revisit only if a free path returns.

### Glama

- Sign in, open `https://glama.ai/mcp/servers`, click "Add MCP Server", and
  enter the same GitHub repository URL.
- The form asks for Name, a 1-2 sentence Description (use the short copy block
  below), and the repository URL. Choose the repository tab, not "Hosted
  endpoint": users run `enki-mcp` themselves.
- Glama then scans, scores, and ranks the repository itself (license, quality,
  maintenance, Tool Definition Quality Score), so the README and the tool
  descriptions in `enki-mcp` drive the listing grades.
- It claims to be a superset of the official registry but indexes on its own
  cadence, so keep the manual add rather than waiting for propagation.
- `glama.json` at the repository root declares maintainers (the schema accepts
  only `$schema` and `maintainers`). After changing it, re-run the Claim
  ownership flow so Glama re-reads the file.
- Admin "Discovery score" checklist: `glama.json`, README, license, and
  maintenance are satisfiable from the repository. "No Glama release" is
  deliberate: Releases/Auto-Release make Glama host a deployed instance of the
  server, which is the same hosted-instance decision Smithery is blocked on.
  Keep Auto-Release off. "No recent usage" and "No related servers" are
  adoption signals, not configuration.
- Status: submitted 2026-11-29 and approved the same day. After the
  organisation transfer the listing was re-created under the org: it is live
  at `https://glama.ai/mcp/servers/firacloudtech/enki` (HTTP 200) with the
  claimed marker and "verified by Glama" badge, and the personal path
  `yogenpoonudurai/enki` now 301-redirects to it. Re-verified 2026-11-30.
  The listing description carries the short copy block below (updated
  2026-11-30). Auto-Release confirmed off by the maintainer in the admin page.

### Smithery

- Policy caveat first, and it is blocking: Smithery's model is to *host* an
  instance of your stdio server itself and expose it as a remote server.
  This repository deliberately publishes no hosted MCP endpoint; hosted MCP is
  a separate paid surface published from a private repository (see the top of
  this file).
- Listing on Smithery therefore means a third-party-hosted instance of the
  open-core `enki-mcp`, which is a product decision, not a submission task.
  Do not point Smithery at the paid hosted endpoint to work around it.
- If that decision is approved, the flow is: sign up on smithery.ai, add the
  server from the GitHub repository, and supply a deployable definition, i.e.
  the ghcr image `ghcr.io/firacloudtech/enki-mcp:<Version>` with a stdio
  transport, or a Dockerfile that builds `./cmd/enki-mcp`. Then verify the
  deployment with their CLI.
- The public documentation could not be confirmed: the `smithery.ai/docs`
  endpoints returned 404 on 2026-11-29. Re-read the onboarding flow in the
  logged-in dashboard before spending time on this one.

### Docker MCP Catalog (hub.docker.com/mcp)

- Submission channel verified 2026-11-29: a pull request to
  `https://github.com/docker/mcp-registry` (fork, then `servers/<name>/server.yaml`),
  following its `CONTRIBUTING.md`; Docker reviews, then builds, signs, and
  hosts the image as `mcp/<name>` on Docker Hub within ~24h of approval.
  No credentials form is needed: `enki-mcp` stdio takes none.
- Prerequisite was a root `Dockerfile` that builds from source (their tooling
  analyzes the repository-root Dockerfile; `Dockerfile.mcp` is goreleaser
  staging-only). Added in this repository; keep both files in sync when the
  MCP entrypoint or ownership label changes.
- Entry shape: `name: enki`, `image: mcp/enki-mcp`, `type: server`,
  `meta.category` per their allowed list, `about` with title/description
  (short copy block below) and icon, `source.project` + `source.commit`
  pinned to a `main` commit that contains the root Dockerfile.
- Their local validation steps (`task validate -- --name enki`,
  `task build -- --tools enki`) need Docker Desktop + Task; the same checks
  run in their PR CI, so a passing CI is equivalent evidence if the local
  toolchain is unavailable.
- Do not register the `--http` self-host option as a remote entry here
  either; the catalog entry is the stdio server image.

### Already covered by the repository

| Surface | How |
|---|---|
| Claude Code plugins | Repository already contains `.claude-plugin/plugin.json` and `marketplace.json`; users add it with `/plugin marketplace add <repo>` then `/plugin install enki@enki-marketplace`. |
| Cursor | Ship `skills/enki` via `~/.cursor/skills` or `.cursor/skills`; configure `enki-mcp` as a local stdio server. |

## Copy blocks

Short (≤200 chars):

> AI configuration and exposure scanning for laptops and GPU servers: exposed inference endpoints,
> MCP supply-chain risk, agent permissions, secrets, model artifacts, and CVE
> scanning — with reversible fixes.

Long:

> enki audits the AI stack on developer machines and servers. It finds inference
> services bound to the network, risky MCP server configuration, agent
> permission sprawl, provider secrets, unsafe model artifacts, and dependency
> vulnerabilities across npm, PyPI, Go, Cargo, NuGet, and Linux packages. Safe
> fixes apply with backups; every change is reversible with `enki undo`.
> Outputs include SARIF, OCSF, and CycloneDX.

## Preflight checklist

- [x] `server.json` name matches the publishing GitHub namespace.
- [x] Version matches the release tag.
- [x] No remote endpoint is published from this repository.
- [x] `mcp-publisher validate` passes for the current schema.
- [x] OCI image with ownership label is wired into goreleaser and release CI.
- [x] Release for the pinned image version has completed (first org-path
      release: `v0.5.4`, 2026-11-29).
- [x] `mcp-publisher publish` run; entry verified via registry search API.
      (personal namespace, pre-move)
- [x] Registry: published `io.github.firacloudtech/enki` via GitHub Actions
      OIDC after `v0.5.4`; verified `active` via the search API. The ghcr
      package had to be made public first (org packages default to private;
      the registry rejects private images).
- [x] Registry: retired `io.github.yogenpoonudurai/enki` (v0.5.3 `deprecated`,
      message "Moved to io.github.firacloudtech/enki").
- [x] Docker MCP Catalog: PR
      [docker/mcp-registry#7907](https://github.com/docker/mcp-registry/pull/7907)
      sets `source.project` to `https://github.com/firacloudtech/enki` and
      re-pins `source.commit` to `1c2dd32` (the post-move `main` head);
      validator run [30384007665](https://github.com/docker/mcp-registry/actions/runs/30384007665)
      is green, awaiting Docker maintainer review.
- [x] Demo GIF and getting-started link are live.
- [x] mcp.so: skipped; paid-only intake verified 2026-11-29.
- [x] Glama: submitted via "Add MCP Server" and approved 2026-11-29.
- [x] Glama: listing live under the org at
      `glama.ai/mcp/servers/firacloudtech/enki` (HTTP 200, claimed and
      "verified by Glama"); the personal path `yogenpoonudurai/enki` now
      301-redirects to it (verified 2026-11-30).
- [x] Glama: Claim flow covers the org listing so the discovery score picks
      up `glama.json`, and Auto-Release is off (confirmed 2026-11-30).
- [ ] Smithery: hosted-instance decision made (blocked by policy until then).
- [x] Docker MCP Catalog: root `Dockerfile` is on `main` and
      `servers/enki/server.yaml` is in PR #7907; awaiting maintainer review.
