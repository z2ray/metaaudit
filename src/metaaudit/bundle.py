"""Offline bundles: record every HTTP response an audit needs, then audit offline."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from metaaudit.audit import AuditError, run_audit
from metaaudit.checks import Check
from metaaudit.http import HttpClient
from metaaudit.model import EvidenceRecord, utc_now
from metaaudit.store import ResponseStore
from metaaudit.targets import Target

__all__ = ["BundleResult", "fetch_bundle", "open_bundle"]


@dataclass(frozen=True)
class BundleResult:
    path: Path
    responses: int
    records: list[EvidenceRecord]
    errors: list[AuditError]


def fetch_bundle(
    output: Path,
    targets: Sequence[Target],
    checks: Sequence[Check],
    *,
    detector: str = "builtin",
    timeout: float = 30.0,
) -> BundleResult:
    """Run the audit against the network and write every response to ``output``."""
    store = ResponseStore(output)
    http = HttpClient(timeout=timeout, recorder=store)
    records, errors = run_audit(targets, checks, http=http, detector=detector)
    store.save(
        metadata={
            "kind": "metaaudit-bundle",
            "created_at": utc_now(),
            "targets": [target.spec for target in targets],
            "checks": [check.claim_type for check in checks],
            "detector": detector,
        }
    )
    return BundleResult(path=output, responses=len(store), records=records, errors=errors)


def open_bundle(path: Path) -> ResponseStore:
    """Open a bundle written by :func:`fetch_bundle` for offline reading."""
    return ResponseStore.open(path)
