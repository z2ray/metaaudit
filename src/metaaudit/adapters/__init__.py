"""Registry adapters: one per ecosystem, normalized to :class:`PackageMetadata`."""

from __future__ import annotations

from metaaudit.adapters.base import Artifact, PackageMetadata, RegistryAdapter, RegistryError
from metaaudit.adapters.crates import CratesAdapter
from metaaudit.adapters.npm import NpmAdapter
from metaaudit.adapters.pypi import PyPIAdapter

__all__ = [
    "ADAPTERS",
    "Artifact",
    "PackageMetadata",
    "RegistryAdapter",
    "RegistryError",
    "adapter_for",
]

ADAPTERS: dict[str, RegistryAdapter] = {
    "pypi": PyPIAdapter(),
    "npm": NpmAdapter(),
    "crates": CratesAdapter(),
}


def adapter_for(ecosystem: str) -> RegistryAdapter:
    try:
        return ADAPTERS[ecosystem]
    except KeyError as exc:
        raise ValueError(f"no adapter for ecosystem {ecosystem!r}") from exc
