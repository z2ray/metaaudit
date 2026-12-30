"""The audit engine: registry metadata -> context -> one record per check."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass

from metaaudit import __version__
from metaaudit.adapters import RegistryError, adapter_for
from metaaudit.checks import Check, CheckContext, CheckOutcome
from metaaudit.http import HttpClient
from metaaudit.model import EvidenceRecord, Method, Source, make_claim_id, utc_now
from metaaudit.repos import resolve_repository
from metaaudit.targets import Target

__all__ = ["AuditError", "audit_target", "run_audit"]


@dataclass(frozen=True)
class AuditError:
    target: str
    message: str


def _unique_sources(sources: Sequence[Source]) -> tuple[Source, ...]:
    seen: set[tuple[str, str]] = set()
    unique: list[Source] = []
    for source in sources:
        key = (source.url, source.kind)
        if key not in seen:
            seen.add(key)
            unique.append(source)
    return tuple(unique)


def audit_target(
    target: Target,
    checks: Sequence[Check],
    http: HttpClient,
    *,
    detector: str = "builtin",
    clock: Callable[[], str] = utc_now,
) -> list[EvidenceRecord]:
    """Fetch registry metadata for one target and run every check on it."""
    metadata = adapter_for(target.ecosystem).fetch(target, http)
    repo = resolve_repository(metadata.repository_url, http)
    ctx = CheckContext(target=target, metadata=metadata, http=http, repo=repo, detector=detector)
    records: list[EvidenceRecord] = []
    for check in checks:
        try:
            outcome = check.run(ctx)
        except Exception as exc:  # noqa: BLE001 - one failing check must not lose the others
            outcome = CheckOutcome(
                claimed_value=None,
                observed_value=None,
                state="unavailable",
                confidence=0.0,
                notes=f"check failed: {type(exc).__name__}: {exc}",
                sources=(Source(metadata.metadata_url, "registry"),),
            )
        records.append(
            EvidenceRecord(
                claim_id=make_claim_id(metadata.ecosystem, metadata.name, metadata.version, check.claim_type),
                ecosystem=metadata.ecosystem,
                package=metadata.name,
                version=metadata.version,
                claim_type=check.claim_type,
                claimed_value=outcome.claimed_value,
                observed_value=outcome.observed_value,
                state=outcome.state,
                sources=_unique_sources(outcome.sources),
                method=Method(tool=outcome.method_tool or check.tool, version=__version__),
                checked_at=clock(),
                confidence=outcome.confidence,
                notes=outcome.notes,
                details=outcome.details,
            )
        )
    return records


def run_audit(
    targets: Sequence[Target],
    checks: Sequence[Check],
    *,
    http: HttpClient,
    detector: str = "builtin",
    clock: Callable[[], str] = utc_now,
) -> tuple[list[EvidenceRecord], list[AuditError]]:
    """Audit every target; registry failures are collected instead of raised."""
    records: list[EvidenceRecord] = []
    errors: list[AuditError] = []
    for target in targets:
        try:
            records.extend(audit_target(target, checks, http, detector=detector, clock=clock))
        except RegistryError as exc:
            errors.append(AuditError(target.spec, str(exc)))
    return records, errors
