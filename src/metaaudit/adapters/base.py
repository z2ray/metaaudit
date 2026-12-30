"""Shared types for registry adapters."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol

from metaaudit.http import HttpClient
from metaaudit.targets import Target

__all__ = ["Artifact", "PackageMetadata", "RegistryAdapter", "RegistryError"]


class RegistryError(RuntimeError):
    """The registry could not be read (package/version missing or request failed)."""


@dataclass(frozen=True)
class Artifact:
    """A published release file (sdist, wheel, tarball, .crate)."""

    kind: str
    url: str
    filename: str | None = None


@dataclass(frozen=True)
class PackageMetadata:
    """Registry metadata normalized across ecosystems."""

    ecosystem: str
    name: str
    version: str
    metadata_url: str
    declared_license: str | None = None
    repository_url: str | None = None
    repository_directory: str | None = None
    homepage_url: str | None = None
    maintainers: tuple[str, ...] = ()
    artifacts: tuple[Artifact, ...] = ()
    provenance_supported: bool = True
    provenance_present: bool = False
    provenance_label: str | None = None
    provenance_urls: tuple[str, ...] = ()
    extra: dict[str, Any] = field(default_factory=dict)


class RegistryAdapter(Protocol):
    ecosystem: str

    def metadata_url(self, target: Target) -> str: ...

    def fetch(self, target: Target, http: HttpClient) -> PackageMetadata: ...
