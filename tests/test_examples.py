from __future__ import annotations

import json

from conftest import ROOT


def test_smoke_run_examples_are_schema_valid(validator) -> None:
    path = ROOT / "examples" / "smoke-run.jsonl"
    records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(records) == 12
    for record in records:
        validator.validate(record)
    assert {record["ecosystem"] for record in records} == {"pypi", "npm", "crates"}
    assert all(record["state"] in {"match", "mismatch", "unavailable"} for record in records)


def test_smoke_run_has_no_duplicate_sources() -> None:
    path = ROOT / "examples" / "smoke-run.jsonl"
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        record = json.loads(line)
        sources = record["sources"]
        assert len(sources) == len({(source["url"], source["kind"]) for source in sources})
