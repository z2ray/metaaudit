# Contributing to MetaAudit

MetaAudit is at an early alpha stage (0.1.0). Bug reports, new registry
adapters, new checks and new license detector rules are all welcome. Please
open an issue describing the case before a larger pull request.

## Ground rules

- **Evidence first.** Every check returns `match`, `mismatch` or `unavailable`
  with the URLs it read. A check must never crash the audit and must never
  report `unavailable` as `mismatch`.
- **No surprise network calls.** All HTTP goes through `metaaudit.http.HttpClient`
  so caching, throttling, offline bundles and tests keep working.
- **Tests never touch the network.** Record a response bundle instead:

  ```console
  $ uv run metaaudit bundle fetch pypi:requests@2.32.3 -o tests/fixtures/recorded/pypi-requests
  ```

  and replay it with `HttpClient(offline=ResponseStore.open(...))`.

## Development setup

```console
$ uv sync --extra dev
$ uv run ruff check .
$ uv run pytest -q
```

CI runs the lint and the test suite on Python 3.11, 3.12 and 3.13.

## Adding a check

1. Add a module under `src/metaaudit/checks/` that exports `CLAIM_TYPE`, `TOOL`
   and `run(ctx: CheckContext) -> CheckOutcome`.
2. Register it in `src/metaaudit/checks/__init__.py` (`CHECKS` and
   `DEFAULT_CHECKS`).
3. If the record shape changes, update `schemas/evidence-record.schema.json` and
   bump `schema_version`.
4. Add tests for the match, mismatch and unavailable paths in
   `tests/test_checks_synthetic.py`.

## Adding a registry adapter

Implement `metadata_url()` and `fetch()` (see `src/metaaudit/adapters/base.py`),
normalize the declared metadata into `PackageMetadata`, register the adapter in
`src/metaaudit/adapters/__init__.py`, and add the ecosystem to `ECOSYSTEMS` in
`model.py` and to the schema's `ecosystem` enum.

## Commits and pull requests

Keep commits small and focused. Describe in the pull request what claim or
behaviour changed, the evidence source it reads, and which tests cover it.

## License

By contributing you agree that your contribution is licensed under
Apache-2.0, the license of this project.
