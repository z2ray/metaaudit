"""Check registry: claim type -> implementation."""

from __future__ import annotations

from collections.abc import Iterable

from metaaudit.checks import license, provenance, repository, version_tag
from metaaudit.checks.base import Check, CheckContext, CheckOutcome

__all__ = ["CHECKS", "DEFAULT_CHECKS", "Check", "CheckContext", "CheckOutcome", "resolve_checks"]

DEFAULT_CHECKS: tuple[str, ...] = ("license", "repository", "version_tag", "provenance_attestation")

CHECKS: dict[str, Check] = {
    license.CLAIM_TYPE: Check(
        claim_type=license.CLAIM_TYPE,
        tool=license.TOOL,
        description="declared license vs license text of the repository release tag or release artifact",
        run=license.run,
    ),
    repository.CLAIM_TYPE: Check(
        claim_type=repository.CLAIM_TYPE,
        tool=repository.TOOL,
        description="declared repository URL resolves to a real GitHub/GitLab repository",
        run=repository.run,
    ),
    version_tag.CLAIM_TYPE: Check(
        claim_type=version_tag.CLAIM_TYPE,
        tool=version_tag.TOOL,
        description="repository has a release tag for the published version",
        run=version_tag.run,
    ),
    provenance.CLAIM_TYPE: Check(
        claim_type=provenance.CLAIM_TYPE,
        tool=provenance.TOOL,
        description="provenance attestation is published by the registry and reachable",
        run=provenance.run,
    ),
}


def resolve_checks(names: Iterable[str] | None) -> list[Check]:
    """Return the checks named in ``names`` (all checks when None)."""
    if names is None:
        return [CHECKS[name] for name in DEFAULT_CHECKS]
    selected: list[Check] = []
    for name in names:
        if name not in CHECKS:
            known = ", ".join(CHECKS)
            raise ValueError(f"unknown check {name!r} (known: {known})")
        selected.append(CHECKS[name])
    return selected
