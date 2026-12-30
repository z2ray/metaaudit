"""Shared types for checks."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from metaaudit.adapters.base import PackageMetadata
from metaaudit.http import HttpClient
from metaaudit.model import Source
from metaaudit.repos import RepoResolution
from metaaudit.targets import Target

__all__ = ["Check", "CheckContext", "CheckOutcome"]


@dataclass
class CheckContext:
    """Everything a check may consult for one package version."""

    target: Target
    metadata: PackageMetadata
    http: HttpClient
    repo: RepoResolution
    detector: str = "builtin"
    _cache: dict[str, Any] = field(default_factory=dict)

    @property
    def registry_source(self) -> Source:
        return Source(self.metadata.metadata_url, "registry")

    def cached(self, key: str, factory: Callable[[], Any]) -> Any:
        """Compute a value once per target and share it between checks."""
        if key not in self._cache:
            self._cache[key] = factory()
        return self._cache[key]


@dataclass(frozen=True)
class CheckOutcome:
    """The result of one check, before it is wrapped into an evidence record."""

    claimed_value: str | None
    observed_value: str | None
    state: str
    confidence: float
    notes: str = ""
    sources: tuple[Source, ...] = ()
    details: dict[str, Any] = field(default_factory=dict)
    method_tool: str | None = None


@dataclass(frozen=True)
class Check:
    claim_type: str
    tool: str
    description: str
    run: Callable[[CheckContext], CheckOutcome]
