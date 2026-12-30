from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

from metaaudit.audit import run_audit
from metaaudit.checks import resolve_checks
from metaaudit.http import HttpClient
from metaaudit.model import EvidenceRecord, utc_now
from metaaudit.store import ResponseStore, StoredResponse
from metaaudit.targets import parse_target

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = ROOT / "schemas" / "evidence-record.schema.json"
RECORDED_DIR = ROOT / "tests" / "fixtures" / "recorded"
FIXED_TIME = "2026-01-01T00:00:00Z"


@pytest.fixture(scope="session")
def schema() -> dict[str, Any]:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


@pytest.fixture(scope="session")
def validator(schema: dict[str, Any]) -> Draft202012Validator:
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


@pytest.fixture
def assert_valid(validator: Draft202012Validator):
    def _check(records: Iterable[EvidenceRecord | dict[str, Any]]) -> None:
        for record in records:
            data = record.to_dict() if isinstance(record, EvidenceRecord) else record
            problems = [error.message for error in validator.iter_errors(data)]
            assert not problems, f"{data.get('claim_id')}: {problems}"

    return _check


@pytest.fixture
def build_bundle(tmp_path: Path):
    """Build an offline bundle directory from a dict of URL -> response spec."""

    def _build(entries: dict[str, dict[str, Any]], name: str = "bundle") -> Path:
        store = ResponseStore(tmp_path / name)
        for url, spec in entries.items():
            body = spec.get("json")
            if body is not None:
                raw = json.dumps(body).encode("utf-8")
                content_type = "application/json"
            elif "text" in spec:
                raw = spec["text"].encode("utf-8")
                content_type = "text/plain; charset=utf-8"
            else:
                raw = spec.get("bytes", b"")
                content_type = "application/octet-stream"
            store.put(
                StoredResponse(
                    url=url,
                    status=int(spec.get("status", 200)),
                    content_type=content_type,
                    final_url=str(spec.get("final_url", url)),
                    body=raw,
                    fetched_at=utc_now(),
                )
            )
        store.save()
        return store.path

    return _build


@pytest.fixture
def audit_offline():
    """Run a full audit against an offline bundle and return (records, errors)."""

    def _run(bundle_dir: Path, target_spec: str, checks: list[str] | None = None, detector: str = "builtin"):
        http = HttpClient(offline=ResponseStore.open(bundle_dir))
        records, errors = run_audit(
            [parse_target(target_spec)],
            resolve_checks(checks),
            http=http,
            detector=detector,
            clock=lambda: FIXED_TIME,
        )
        return records, errors

    return _run
