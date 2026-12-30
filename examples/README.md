# Examples

`smoke-run.jsonl` holds evidence records from a live run on 2026-12-30:

```console
$ uv run metaaudit audit pypi:requests npm:lodash crates:serde --format jsonl --no-cache > examples/smoke-run.jsonl
```

Versions resolved on that date: `pypi:requests@2.34.2`, `npm:lodash@4.18.1`,
`crates:serde@1.0.230`. Result: 12 claims, 10 `match`, 0 `mismatch`,
2 `unavailable`:

- `npm:lodash@4.18.1` publishes no provenance attestation (`unavailable`,
  "no attestation published");
- crates.io has no provenance attestation mechanism (`unavailable`).

GitHub's unauthenticated API limit was exhausted during the run, so the
repository and tag checks of this run used the `git ls-remote` fallback and the
license check read the LICENSE files from the release artifacts. With
`GITHUB_TOKEN` set, the same audit reads the repository contents and tags
through the GitHub API instead.

The file is checked against `schemas/evidence-record.schema.json` by
`tests/test_examples.py`.
