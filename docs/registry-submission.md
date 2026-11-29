# MCP registry submissions

`server.json` at the repository root is metadata for the local **stdio** MCP
server (`enki-mcp`). Its packaged distribution is the multi-arch OCI image
`ghcr.io/yogenpoonudurai/enki-mcp:<Version>`, built by goreleaser on every
release tag (see `Dockerfile.mcp`). It deliberately carries no remote registry
entry: hosted MCP is a separate paid surface published from a private
repository, not from the open core. `enki-mcp --http` is a self-host option
for your own LAN or tailnet (see [getting-started.md](getting-started.md)),
not a hosted endpoint, and must not be registered as a remote server.

Status: published to the official registry as `io.github.yogenpoonudurai/enki`
(2026-11-29, v0.5.3, status `active`). Re-publish after each release-prep
version bump with `mcp-publisher publish`.

## Packaged distribution (OCI)

- The release workflow pushes `ghcr.io/yogenpoonudurai/enki-mcp:<Version>`
  (linux/amd64 + linux/arm64 manifest) via the goreleaser `dockers_v2` pipe.
- The image must carry the label
  `io.modelcontextprotocol.server.name=io.github.yogenpoonudurai/enki`;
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
  `docker run -i --rm -u "$(id -u):$(id -g)" -v "$HOME":/workspace --workdir /workspace ghcr.io/yogenpoonudurai/enki-mcp:<Version>`
  (the default nonroot user cannot read private paths like `~/.ssh`). The
  `go install` and release-binary paths are the mount-free alternative; point
  users at getting-started.md when directory listings offer only the
  container install.

## Official MCP Registry (preview)

```bash
# install (macOS/Linux, amd64/arm64)
curl -L "https://github.com/modelcontextprotocol/registry/releases/latest/download/mcp-publisher_$(uname -s | tr '[:upper:]' '[:lower:]')_$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/').tar.gz" \
  | tar xz mcp-publisher && sudo mv mcp-publisher /usr/local/bin/

mcp-publisher validate        # validates server.json
mcp-publisher login github    # device flow; uses your GitHub identity
mcp-publisher publish
```

Verify:

```bash
curl "https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.yogenpoonudurai/enki"
```

Notes:

- Publishing does not happen via a PR to the registry repository; use the CLI.
- With GitHub auth the name must start with `io.github.<your-username>/`.
- Publish only after the release tag whose image version is pinned in
  `server.json` has completed (the registry importer pulls the image to
  verify the ownership label). Do not point the entry at the paid hosted
  endpoint.
- Registry is in preview; data resets are possible.

## Other directories

| Directory | How |
|---|---|
| mcp.so | Submit via the “Submit server” form on mcp.so; use the short description below. |
| Smithery | Add the local stdio server on smithery.ai. |
| Glama | Submit through the Glama MCP directory form. |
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
- [x] Release for the pinned image version has completed (`v0.5.3`).
- [x] `mcp-publisher publish` run; entry verified via registry search API.
- [x] Demo GIF and getting-started link are live.
