# MetaAudit

**Evidence-first auditing of package registry metadata.** MetaAudit checks what
PyPI, npm and crates.io *say* about a package (license, repository, version tag,
provenance attestation) against what the upstream source actually shows, and
emits one **evidence record** per claim.

> Status: **alpha** (0.2.0). The evidence model, the first four checks, the
> CycloneDX 1.6 / SPDX 3.0 emitters and the GitHub Action work; the schema may
> still change before 1.0.

## Why

Supply-chain tools — SBOM generators, scanners, curation services — trust
registry metadata that is often wrong, stale or unverifiable: a `license` field
that disagrees with the LICENSE file, a `repository` URL that 404s or points at
a fork, a version with no matching release tag, provenance that is announced
but not published. MetaAudit makes each of those claims checkable and records
*how* the answer was reached, so a disagreement can be reported with evidence
instead of an assertion.

The design rule is simple: **missing evidence is never reported as a mismatch.**
Every claim ends in one of three states:

| state | meaning |
| --- | --- |
| `match` | the claimed value agrees with the observed source |
| `mismatch` | the claimed value disagrees, and the evidence supports that |
| `unavailable` | the claim could not be verified (no LICENSE file, no repository access, no attestation mechanism, rate limit, offline bundle miss, …) |

## What it does

One command audits one or more targets and writes evidence records:

```console
$ metaaudit audit pypi:requests@2.32.3 npm:lodash crates:serde
```

For each target MetaAudit:

1. reads the registry metadata (PyPI JSON API, npm registry, crates.io API v1),
2. resolves the declared repository through the GitHub or GitLab API,
3. runs the selected checks and emits one record per claim.

### Checks

| claim type | question | evidence source |
| --- | --- | --- |
| `license` | does the declared license agree with the LICENSE text of the release? | LICENSE file at the release tag in the repo, or inside the release artifact (sdist, wheel, tarball, .crate); built-in normalizing detector, optional ScanCode backend |
| `repository` | does the declared repository URL resolve to a real repository? | GitHub / GitLab API (follows redirects, notes renames and archived repositories) |
| `version_tag` | is there a release tag for the published version? | GitHub tags API / GitLab tags API; accepts `1.2.3`, `v1.2.3`, `pkg@1.2.3`, `pkg-v1.2.3`, `release/1.2.3`, … |
| `provenance_attestation` | is a signed attestation published and reachable? | npm `dist.attestations`, PyPI PEP 740 attestations; crates.io has no equivalent → `unavailable`; an absent attestation is an observation, not a failure |

Declared SPDX expressions are evaluated properly: `MIT OR Apache-2.0` matches
whichever of the two licenses is found, `MIT AND Apache-2.0` needs both.

## Quickstart

Requires Python 3.11+ and [uv](https://docs.astral.sh/uv/).

```console
$ uv sync --extra dev            # create .venv with dev tools
$ uv run metaaudit audit pypi:requests@2.32.3 --format table
$ uv run metaaudit audit npm:lodash crates:serde --format jsonl > records.jsonl
$ uv run metaaudit audit pypi:requests@2.32.3 --checks license,repository
$ uv run metaaudit audit --input targets.txt --offline ./bundle
$ uv run metaaudit bundle fetch pypi:requests@2.32.3 npm:lodash crates:serde -o ./bundle
$ uv run metaaudit sbom pypi:requests@2.32.3 npm:lodash@4.17.21 --spec cyclonedx-1.6 -o sbom.cdx.json
$ uv run metaaudit sbom crates:serde@1.0.219 --spec spdx-3.0 -o sbom.spdx.json
```

Target syntax is `<ecosystem>:<package>[@<version>]`; without a version the
registry's newest release is audited (`latest` on npm, newest stable on
crates.io, latest on PyPI). Scoped npm packages work as expected:
`npm:@babel/core@7.24.0`.

### Output formats and exit codes

`--format jsonl` (default) writes one record per line, `--format json` an
array, `--format table` a human-readable summary. Records go to stdout,
progress and errors to stderr.

| exit code | meaning |
| --- | --- |
| 0 | no mismatch was found (matches and `unavailable` only) |
| 1 | at least one mismatch was found |
| 2 | error: bad arguments, unknown target, registry unreachable, bundle unreadable |

### SBOM output

`metaaudit sbom` runs the same audit and writes one standard-format document
for all audited packages instead of raw evidence records:

```console
$ metaaudit sbom pypi:requests@2.32.3 npm:lodash@4.17.21 --spec cyclonedx-1.6 --out sbom.cdx.json
$ metaaudit sbom crates:serde@1.0.219 --spec spdx-3.0 --out sbom.spdx.json
```

It takes the same target options as `audit` (`--input`, `--checks`,
`--offline`, `--cache-dir`, `--no-cache`, `--timeout`, `--license-detector`)
and returns the same exit codes. Without `--out` the document is written to
stdout.

- **`cyclonedx-1.6`** — one CycloneDX 1.6 BOM: `metadata` carries the MetaAudit
  tool and timestamp, each component has its name, version, purl
  (`pkg:pypi/...`, `pkg:npm/...`, `pkg:cargo/...`) and declared license
  (SPDX expression when the declared license is recognizable, a named license
  otherwise). Every evidence record is attached twice: as structured
  `metaaudit:claim:<claim_type>:*` properties on the component (state, claimed
  and observed value, confidence, sources, method, checked_at, notes) and as a
  BOM `annotations` entry whose text is the full evidence record JSON.
- **`spdx-3.0`** — one SPDX 3.0.1 JSON-LD document (`SpdxDocument` +
  `software_Sbom`): every package becomes a `software_Package` element with
  `software_packageVersion`, `software_packageUrl` and an `ExternalIdentifier`
  of type `packageUrl`. Declared licenses are linked with `hasDeclaredLicense`
  (to a listed license URI or a `simplelicensing_LicenseExpression` for
  compound expressions); a matching license claim adds `hasConcludedLicense`.
  Evidence records are attached as `Annotation` elements (content type
  `application/json`) on their subject package.

The emitters use only the standard library. The output is validated in the
test suite against the vendored official schemas
(`tests/schemas/bom-1.6.schema.json` with its `spdx.schema.json` and
`jsf-0.82.schema.json` dependencies, and `tests/schemas/spdx-3.0.1.schema.json`)
and compared with golden snapshots under `tests/golden/`.

### GitHub Action

The repository ships a composite action (`action.yml`) that installs
MetaAudit, runs the audit, writes the evidence records and the SBOM, appends a
summary table to the job summary, and fails when a mismatch is found.

```yaml
name: metaaudit

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: z2ray/metaaudit@v0.2.0
        id: metaaudit
        with:
          targets: pypi:requests@2.32.3 npm:lodash@4.17.21 crates:serde@1.0.219
          spec: cyclonedx-1.6
          report: metaaudit-sbom.cdx.json
          audit-report: metaaudit-evidence.json
          fail-on-mismatch: true
      - uses: actions/upload-artifact@v7
        with:
          name: metaaudit
          path: |
            ${{ steps.metaaudit.outputs.report }}
            metaaudit-evidence.json
```

| input | default | meaning |
| --- | --- | --- |
| `targets` | — | space-separated targets |
| `input-file` | — | file with one target per line (combined with `targets`) |
| `checks` | all | comma-separated checks, e.g. `license,repository` |
| `offline` | — | path to an offline bundle directory (no network) |
| `spec` | `cyclonedx-1.6` | SBOM specification: `cyclonedx-1.6` or `spdx-3.0` |
| `report` | `metaaudit-sbom.json` | output SBOM path |
| `audit-report` | `metaaudit-evidence.json` | output evidence records (JSON) path |
| `fail-on-mismatch` | `true` | fail the step (exit code 1) on any mismatch |
| `python-version` | `3.12` | Python used to run MetaAudit |

Outputs: `report` (path of the SBOM document) and `mismatches` (number of
mismatched claims).

To audit from a recorded bundle instead of the network, pass
`offline: path/to/bundle` (see `metaaudit bundle fetch`). This repository's CI
runs the action against the recorded fixtures under `tests/fixtures/recorded/`.

### Offline bundles

`metaaudit bundle fetch` runs a normal audit and records every HTTP response it
needed into a bundle directory (`manifest.json` + `blobs/`). `metaaudit audit
--offline <bundle>` replays the audit from that directory without touching the
network, so CI or air-gapped environments can re-run a chosen set of checks on
recorded evidence. A URL that is not in the bundle becomes `unavailable` for
the checks that need it, never a crash.

### HTTP behaviour

Requests send a descriptive `User-Agent`, are spaced for hosts that ask for it
(crates.io: one request per second), are retried on transient failures, are
cached on disk for 24 hours (`--no-cache` disables this), and use `GITHUB_TOKEN`
when it is set in the environment. Without a token GitHub allows 60 requests
per hour; when that limit is hit, repository existence and release tags are
checked with `git ls-remote` instead, and the license falls back to the release
artifact.

## Example evidence record

One record from the smoke run saved in [`examples/smoke-run.jsonl`](examples/smoke-run.jsonl)
(`metaaudit audit pypi:requests npm:lodash crates:serde`, 2026-12-30: 12 claims,
10 match, 0 mismatch, 2 unavailable):

```json
{
  "schema_version": "1.0",
  "claim_id": "crates:serde@1.0.230:license",
  "ecosystem": "crates",
  "package": "serde",
  "version": "1.0.230",
  "claim_type": "license",
  "claimed_value": "MIT OR Apache-2.0",
  "observed_value": "Apache-2.0, MIT",
  "state": "match",
  "sources": [
    {
      "url": "https://crates.io/api/v1/crates/serde",
      "kind": "registry"
    },
    {
      "url": "https://github.com/serde-rs/serde",
      "kind": "tag"
    },
    {
      "url": "https://crates.io/api/v1/crates/serde/1.0.230/download",
      "kind": "release_artifact"
    }
  ],
  "method": {
    "tool": "builtin-license-detector",
    "version": "0.1.0"
  },
  "checked_at": "2026-12-30T10:03:28Z",
  "confidence": 0.95,
  "notes": "declared 'MIT OR Apache-2.0' (MIT OR Apache-2.0) agrees with detected Apache-2.0, MIT in serde-1.0.230/LICENSE-APACHE, serde-1.0.230/LICENSE-MIT",
  "details": {
    "declared_expression": "MIT OR Apache-2.0",
    "detected": [
      {
        "file": "serde-1.0.230/LICENSE-APACHE",
        "spdx_id": "Apache-2.0",
        "confidence": 0.95
      },
      {
        "file": "serde-1.0.230/LICENSE-MIT",
        "spdx_id": "MIT",
        "confidence": 0.95
      }
    ],
    "files": [
      "serde-1.0.230/LICENSE-APACHE",
      "serde-1.0.230/LICENSE-MIT"
    ],
    "detector": "builtin"
  }
}
```

Every field has a defined meaning: `claimed_value` is what the registry says,
`observed_value` what the evidence shows, `sources` every URL that was read,
`method` the tool and its version, `checked_at` an RFC 3339 UTC timestamp,
`confidence` a 0-1 estimate of how solid the state is, and `details` optional
structured extras. The JSON Schema (2020-12) lives in
[`schemas/evidence-record.schema.json`](schemas/evidence-record.schema.json).
Claim types are an open set: new checks add a new `claim_type` without changing
the record shape.

## Repository layout

```
src/metaaudit/
  model.py         evidence record, sources, methods
  targets.py       target parsing
  http.py          cached, throttled HTTP client with recording and offline replay
  store.py         the on-disk response store shared by cache and bundles
  adapters/        registry adapters: pypi.py, npm.py, crates.py
  repos.py         repository URL parsing and resolution (GitHub, GitLab)
  repo_content.py  release tags and license files at a ref
  artifacts.py     LICENSE extraction from sdists, wheels, tarballs, crates
  spdx.py          SPDX expression parser, normalizer, matcher
  licenses.py      built-in license detector, optional ScanCode backend
  checks/          one module per claim type
  audit.py         the engine that joins metadata and checks
  purl.py          canonical package URLs for the three ecosystems
  emitters/        CycloneDX 1.6 and SPDX 3.0 JSON emitters (stdlib only)
  bundle.py        offline bundle fetch
  cli.py           the metaaudit command
action.yml         composite GitHub Action
schemas/           evidence-record.schema.json
tests/             pytest suite, entirely fixture-based (no network in CI)
tests/schemas/     vendored CycloneDX 1.6 and SPDX 3.0.1 JSON schemas
tests/golden/      golden snapshots of the emitted SBOM documents
examples/          records from a live smoke run
```

## Development

```console
$ uv sync --extra dev
$ uv run ruff check .
$ uv run pytest -q
```

The test suite never touches the network: every HTTP exchange is replayed from
recorded response bundles under `tests/fixtures/`. To refresh a recorded
fixture after a schema or check change:

```console
$ uv run metaaudit bundle fetch pypi:requests@2.32.3 -o tests/fixtures/recorded/pypi-requests
```

Optional extras: `metaaudit[scancode]` installs the ScanCode toolkit and enables
`--license-detector scancode`; `metaaudit[spdx]` adds `license-expression` for
canonical SPDX id lookups.

## Roadmap

Shipped in 0.2.0: CycloneDX 1.6 and SPDX 3.0 emitters for the evidence records
(`metaaudit sbom`), and the composite GitHub Action (`action.yml`).

Planned next:

- the monthly, checksummed JSONL dataset pipeline across the three ecosystems
- an accuracy and coverage evaluation harness (stratified sample, second
  annotation, precision with confidence intervals)
- a maintainer disclosure workflow (private report before publication)
- a documentation site

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Issues and pull requests are welcome.

## License

Apache-2.0. See [LICENSE](LICENSE).
