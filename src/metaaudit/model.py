"""The evidence record: the single output type of every MetaAudit check."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

SCHEMA_VERSION = "1.0"

ECOSYSTEMS: tuple[str, ...] = ("pypi", "npm", "crates")
STATES: tuple[str, ...] = ("match", "mismatch", "unavailable")
KNOWN_CLAIM_TYPES: tuple[str, ...] = (
    "license",
    "repository",
    "version_tag",
    "provenance_attestation",
)
SOURCE_KINDS: tuple[str, ...] = (
    "registry",
    "repository",
    "release_artifact",
    "tag",
    "attestation",
)


def utc_now() -> str:
    """Current time as an RFC 3339 UTC timestamp with second precision."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_claim_id(ecosystem: str, package: str, version: str, claim_type: str) -> str:
    return f"{ecosystem}:{package}@{version}:{claim_type}"


@dataclass(frozen=True)
class Source:
    """A URL that supports a claimed or observed value."""

    url: str
    kind: str

    def __post_init__(self) -> None:
        if self.kind not in SOURCE_KINDS:
            raise ValueError(f"unknown source kind: {self.kind!r}")

    def to_dict(self) -> dict[str, str]:
        return {"url": self.url, "kind": self.kind}


@dataclass(frozen=True)
class Method:
    """The tool that produced an observation."""

    tool: str
    version: str

    def to_dict(self) -> dict[str, str]:
        return {"tool": self.tool, "version": self.version}


@dataclass(frozen=True)
class EvidenceRecord:
    claim_id: str
    ecosystem: str
    package: str
    version: str
    claim_type: str
    claimed_value: str | None
    observed_value: str | None
    state: str
    sources: tuple[Source, ...]
    method: Method
    checked_at: str
    confidence: float
    notes: str = ""
    details: dict[str, Any] = field(default_factory=dict)
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.state not in STATES:
            raise ValueError(f"unknown state: {self.state!r}")
        if self.ecosystem not in ECOSYSTEMS:
            raise ValueError(f"unknown ecosystem: {self.ecosystem!r}")
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError(f"confidence out of range: {self.confidence!r}")

    def to_dict(self) -> dict[str, Any]:
        """Serialize in the field order of the JSON Schema."""
        record: dict[str, Any] = {
            "schema_version": self.schema_version,
            "claim_id": self.claim_id,
            "ecosystem": self.ecosystem,
            "package": self.package,
            "version": self.version,
            "claim_type": self.claim_type,
            "claimed_value": self.claimed_value,
            "observed_value": self.observed_value,
            "state": self.state,
            "sources": [source.to_dict() for source in self.sources],
            "method": self.method.to_dict(),
            "checked_at": self.checked_at,
            "confidence": round(self.confidence, 2),
            "notes": self.notes,
        }
        if self.details:
            record["details"] = self.details
        return record
