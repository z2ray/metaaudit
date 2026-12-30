"""npm adapter (registry API: https://registry.npmjs.org/<name>[/<version>|/latest])."""

from __future__ import annotations

import urllib.parse
from typing import Any

from metaaudit.adapters.base import Artifact, PackageMetadata, RegistryError
from metaaudit.http import FetchError, HttpClient
from metaaudit.targets import Target

__all__ = ["NpmAdapter"]


def _declared_license(document: dict[str, Any]) -> tuple[str | None, str | None]:
    value = document.get("license")
    if isinstance(value, str) and value.strip():
        return value.strip(), "license"
    if isinstance(value, dict):
        license_type = str(value.get("type") or "").strip()
        if license_type:
            return license_type, "license"
    legacy = document.get("licenses")
    if isinstance(legacy, list):
        types = []
        for item in legacy:
            text = item.get("type") if isinstance(item, dict) else item
            if isinstance(text, str) and text.strip():
                types.append(text.strip())
        if types:
            return " OR ".join(types), "licenses"
    return None, None


def _repository(document: dict[str, Any]) -> tuple[str | None, str | None]:
    value = document.get("repository")
    if isinstance(value, str):
        return value.strip() or None, None
    if isinstance(value, dict):
        url = str(value.get("url") or "").strip() or None
        directory = str(value.get("directory") or "").strip() or None
        return url, directory
    return None, None


class NpmAdapter:
    ecosystem = "npm"
    REGISTRY = "https://registry.npmjs.org"

    def metadata_url(self, target: Target) -> str:
        name = urllib.parse.quote(target.package, safe="@")
        if target.version:
            return f"{self.REGISTRY}/{name}/{urllib.parse.quote(target.version, safe='')}"
        return f"{self.REGISTRY}/{name}/latest"

    def fetch(self, target: Target, http: HttpClient) -> PackageMetadata:
        url = self.metadata_url(target)
        try:
            response, data = http.get_json(url, accept="application/json")
        except FetchError as exc:
            raise RegistryError(f"npm registry request failed for {target.spec}: {exc}") from exc
        if response.status == 404:
            raise RegistryError(f"{target.spec} not found on npm (HTTP 404)")
        if not response.ok or not isinstance(data, dict):
            raise RegistryError(f"npm registry returned HTTP {response.status} for {target.spec}")
        version = str(data.get("version") or target.version or "")
        if not version:
            raise RegistryError(f"npm registry response for {target.spec} has no version")
        declared_license, license_source = _declared_license(data)
        repository_url, repository_directory = _repository(data)

        dist = data.get("dist") or {}
        artifacts: list[Artifact] = []
        if dist.get("tarball"):
            tarball = str(dist["tarball"])
            artifacts.append(Artifact(kind="tarball", url=tarball, filename=tarball.rsplit("/", 1)[-1] or None))

        attestations = dist.get("attestations") if isinstance(dist.get("attestations"), dict) else None
        provenance_urls: tuple[str, ...] = ()
        provenance_label: str | None = None
        if attestations:
            provenance_label = str((attestations.get("provenance") or {}).get("predicateType") or "attestation")
            if attestations.get("url"):
                provenance_urls = (str(attestations["url"]),)

        maintainers = tuple(
            str(item.get("name"))
            for item in data.get("maintainers") or []
            if isinstance(item, dict) and item.get("name")
        )
        return PackageMetadata(
            ecosystem=self.ecosystem,
            name=str(data.get("name") or target.package),
            version=version,
            metadata_url=url,
            declared_license=declared_license,
            repository_url=repository_url,
            repository_directory=repository_directory,
            homepage_url=str(data.get("homepage") or "") or None,
            maintainers=maintainers,
            artifacts=tuple(artifacts),
            provenance_present=bool(attestations),
            provenance_label=provenance_label,
            provenance_urls=provenance_urls,
            extra={"license_source": license_source},
        )
