"""Standard-format SBOM emitters (CycloneDX 1.6, SPDX 3.0) for evidence records."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from metaaudit import __version__
from metaaudit.model import EvidenceRecord
from metaaudit.purl import purl_for

__all__ = ["Component", "SPECS", "emit_sbom", "group_components", "license_claim"]


@dataclass(frozen=True)
class Component:
    """One audited package version and the evidence records collected for it."""

    ecosystem: str
    package: str
    version: str
    purl: str
    records: tuple[EvidenceRecord, ...]

    @property
    def key(self) -> str:
        return f"{self.ecosystem}:{self.package}@{self.version}"


def group_components(records: Sequence[EvidenceRecord]) -> list[Component]:
    """Group evidence records by package version, preserving first-seen order."""
    grouped: dict[tuple[str, str, str], list[EvidenceRecord]] = {}
    for record in records:
        key = (record.ecosystem, record.package, record.version)
        grouped.setdefault(key, []).append(record)
    return [
        Component(
            ecosystem=ecosystem,
            package=package,
            version=version,
            purl=purl_for(ecosystem, package, version),
            records=tuple(items),
        )
        for (ecosystem, package, version), items in grouped.items()
    ]


def license_claim(component: Component) -> EvidenceRecord | None:
    for record in component.records:
        if record.claim_type == "license":
            return record
    return None


def declared_license(component: Component) -> str | None:
    """The declared license expression, preferring the normalized SPDX form."""
    claim = license_claim(component)
    if claim is None:
        return None
    expression = claim.details.get("declared_expression")
    if isinstance(expression, str) and expression:
        return expression
    return claim.claimed_value or None


def _load_emitters():
    from metaaudit.emitters import cyclonedx, spdx3

    return {"cyclonedx-1.6": cyclonedx.build, "spdx-3.0": spdx3.build}


SPECS: tuple[str, ...] = ("cyclonedx-1.6", "spdx-3.0")


def emit_sbom(
    records: Sequence[EvidenceRecord],
    spec: str,
    *,
    timestamp: str | None = None,
    tool_version: str = __version__,
) -> dict[str, Any]:
    """Build the SBOM document for ``records`` in the requested specification."""
    emitters = _load_emitters()
    builder = emitters.get(spec)
    if builder is None:
        raise ValueError(f"unknown SBOM spec {spec!r} (known: {', '.join(SPECS)})")
    return builder(records, timestamp=timestamp, tool_version=tool_version)
