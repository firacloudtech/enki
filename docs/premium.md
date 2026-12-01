# Hosted service

Hosted triage, hosted MCP, scan history, review history, team policy, and SSO are
a separate paid product. The open-source CLI includes the client; local scanning,
remediation, SBOM export, local MCP, and BYOK triage are never gated.

```sh
export ENKI_CLOUD_URL="https://<your-hosted-endpoint>"
export ENKI_CLOUD_TOKEN="enki_..."
enki triage --hosted --consent report.json
enki account
```

`--consent` is required, and only the locally redacted payload is uploaded.
`--key sk-...` forwards your own provider key without spending credits.

## Review history

`enki review` can store the outcome of a change-aware comparison so the next
change is measured against the last one:

```sh
enki review --base-dir /tmp/base --head-dir . \
  --base-commit "$BASE_SHA" --head-commit "$HEAD_SHA" \
  --fail-on high --upload --consent
```

The record is a summary, not a report: introduced / existing / resolved counts,
the severity split of the introduced items, the coverage gap count, the verdict,
the dependency scope, the compared SHAs, the scanner version, and the CI context.
No source, lockfile, package inventory, manifest path, or advisory text leaves the
machine, and the request body is capped at 16 KiB.

Three boundaries are deliberate:

- Uploading is its own consent. `--upload` needs `--consent`, and neither is
  implied by `enki triage --hosted --consent`.
- It is not metered. A review upload charges no triage credit and consumes no
  scan authorization, because it reports work already done locally.
- It cannot change the result. Upload failures are warnings on stderr; the exit
  code still comes from the local comparison.

Re-posting the same outcome is idempotent, so a retried CI job does not create a
second row. Re-using an id for a different outcome is refused with a `409` rather
than overwriting, and the digest that decides this is computed by the service, so
a client cannot pick a value that makes two outcomes look identical. Repository,
branch, and commit fields are client-reported and labelled as such by the API:
the service has no way to confirm which commits a review compared.

Retention follows the plan's history window (30 / 90 / 365 days), `POST
/v1/data/delete` removes review rows along with scan history and audit events, and
plan gating is reported as `402` rather than a scan failure.

Plans, pricing, and hosted data-handling details are published with the
service. Legal terms: [legal/terms.md](legal/terms.md); privacy:
[legal/privacy.md](legal/privacy.md).

The service implementation, billing, store, and premium feeds are not part of
this repository. See the [open-core boundary](open-core.md) for the public
client contract and the release-asset allowlist.
