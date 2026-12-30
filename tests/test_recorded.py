"""Replay of bundles recorded from the live registries (no network at test time)."""

from __future__ import annotations

from pathlib import Path

import pytest
from conftest import RECORDED_DIR

ALL_MATCH = {
    "license": "match",
    "repository": "match",
    "version_tag": "match",
    "provenance_attestation": "match",
}
NO_ATTESTATION = {
    "license": "match",
    "repository": "match",
    "version_tag": "match",
    "provenance_attestation": "unavailable",
}


@pytest.mark.parametrize(
    ("bundle", "target", "expected"),
    [
        ("pypi-requests", "pypi:requests@2.32.3", NO_ATTESTATION),
        ("npm-lodash", "npm:lodash@4.17.21", NO_ATTESTATION),
        ("crates-serde", "crates:serde@1.0.219", NO_ATTESTATION),
        ("npm-vite", "npm:vite@8.4.6", ALL_MATCH),
        ("pypi-twine", "pypi:twine@6.0.0", ALL_MATCH),
    ],
)
def test_recorded_bundle_replays_expected_states(bundle: str, target: str, expected: dict[str, str], audit_offline, assert_valid) -> None:
    records, errors = audit_offline(RECORDED_DIR / bundle, target)
    assert errors == []
    assert {record.claim_type: record.state for record in records} == expected
    assert all(record.checked_at == "2026-01-01T00:00:00Z" for record in records)
    assert_valid(records)


def test_recorded_crates_dual_license_record(audit_offline) -> None:
    records, _ = audit_offline(RECORDED_DIR / "crates-serde", "crates:serde@1.0.219", checks=["license"])
    record = records[0]
    assert record.state == "match"
    assert record.claimed_value == "MIT OR Apache-2.0"
    assert record.observed_value == "Apache-2.0, MIT"
    assert record.method.tool == "builtin-license-detector"
    assert any(source.kind == "repository" for source in record.sources)
    assert len(record.sources) == len({(source.url, source.kind) for source in record.sources})


def test_recorded_requests_repository_and_tag(audit_offline) -> None:
    records, _ = audit_offline(RECORDED_DIR / "pypi-requests", "pypi:requests@2.32.3", checks=["repository", "version_tag"])
    by_type = {record.claim_type: record for record in records}
    assert by_type["repository"].observed_value == "https://github.com/psf/requests"
    assert by_type["version_tag"].observed_value == "v2.32.3"
    assert by_type["version_tag"].method.tool == "github-api"


def test_recorded_vite_provenance_is_verified(audit_offline) -> None:
    records, _ = audit_offline(RECORDED_DIR / "npm-vite", "npm:vite@8.4.6", checks=["provenance_attestation"])
    record = records[0]
    assert record.claimed_value == "https://slsa.dev/provenance/v1"
    assert record.state == "match"
    assert any(source.kind == "attestation" for source in record.sources)


def test_recorded_bundles_declare_their_targets() -> None:
    import json

    for bundle in sorted(Path(RECORDED_DIR).iterdir()):
        manifest = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
        assert manifest["metadata"]["kind"] == "metaaudit-bundle"
        assert manifest["metadata"]["targets"]
        assert manifest["entries"]
