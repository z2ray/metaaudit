"""PyPI adapter (JSON API: https://pypi.org/pypi/<name>[/<version>]/json)."""

from __future__ import annotations

import urllib.parse
from typing import Any

from metaaudit.adapters.base import Artifact, PackageMetadata, RegistryError
from metaaudit.http import FetchError, HttpClient
from metaaudit.repos import looks_like_repo_url
from metaaudit.targets import Target

__all__ = ["PyPIAdapter", "provenance_url"]

_REPO_KEYS = (
    "source",
    "source code",
    "repository",
    "code",
    "github",
    "gitlab",
    "homepage",
    "home",
    "bug tracker",
    "issues",
)


def provenance_url(project: str, version: str, filename: str) -> str:
    """PEP 740 provenance endpoint for one distribution file."""
    quoted = "/".join(urllib.parse.quote(part, safe="") for part in (project, version, filename))
    return f"https://pypi.org/integrity/{quoted}/provenance"


def _pick_repository(info: dict[str, Any]) -> str | None:
    project_urls = info.get("project_urls") or {}
    by_key = {str(key).strip().lower(): str(value) for key, value in project_urls.items() if value}
    for key in _REPO_KEYS:
        candidate = by_key.get(key)
        if candidate and looks_like_repo_url(candidate):
            return candidate
    for value in by_key.values():
        if looks_like_repo_url(value):
            return value
    home_page = info.get("home_page")
    if home_page and looks_like_repo_url(home_page):
        return str(home_page)
    return None


def _pick_license(info: dict[str, Any]) -> tuple[str | None, str | None]:
    """Return (declared license text, where it came from)."""
    expression = (info.get("license_expression") or "").strip()
    if expression:
        return expression, "license_expression"
    raw = (info.get("license") or "").strip()
    if raw and len(raw) <= 120 and "\n" not in raw:
        return raw, "license"
    for classifier in info.get("classifiers") or []:
        if str(classifier).startswith("License ::"):
            return str(classifier), "classifier"
    return (raw or None), ("license" if raw else None)


class PyPIAdapter:
    ecosystem = "pypi"
    API = "https://pypi.org/pypi"

    def metadata_url(self, target: Target) -> str:
        name = urllib.parse.quote(target.package, safe="")
        if target.version:
            return f"{self.API}/{name}/{urllib.parse.quote(target.version, safe='')}/json"
        return f"{self.API}/{name}/json"

    def fetch(self, target: Target, http: HttpClient) -> PackageMetadata:
        url = self.metadata_url(target)
        try:
            response, data = http.get_json(url)
        except FetchError as exc:
            raise RegistryError(f"PyPI request failed for {target.spec}: {exc}") from exc
        if response.status == 404:
            raise RegistryError(f"{target.spec} not found on PyPI (HTTP 404)")
        if not response.ok or not isinstance(data, dict):
            raise RegistryError(f"PyPI returned HTTP {response.status} for {target.spec}")
        info = data.get("info") or {}
        version = str(info.get("version") or target.version or "")
        if not version:
            raise RegistryError(f"PyPI response for {target.spec} has no version")
        declared_license, license_source = _pick_license(info)

        artifacts: list[Artifact] = []
        for entry in data.get("urls") or []:
            filename = str(entry.get("filename") or "")
            packagetype = str(entry.get("packagetype") or "")
            if entry.get("url") and packagetype in {"sdist", "bdist_wheel"}:
                kind = "sdist" if packagetype == "sdist" else "wheel"
                artifacts.append(Artifact(kind=kind, url=str(entry["url"]), filename=filename or None))
        artifacts.sort(key=lambda artifact: 0 if artifact.kind == "sdist" else 1)

        # PEP 740 attestations are not part of the JSON API; PyPI serves them at
        # one integrity URL per file, so presence is established by probing.
        project_name = str(info.get("name") or target.package)
        provenance_urls: list[str] = []
        probe_error: str | None = None
        for artifact in artifacts[:4]:
            if not artifact.filename:
                continue
            candidate_url = provenance_url(project_name, version, artifact.filename)
            try:
                probe = http.get(candidate_url)
            except FetchError as exc:
                probe_error = str(exc)
                break
            if probe.ok:
                provenance_urls.append(candidate_url)
                break
            if probe.status != 404:
                probe_error = f"provenance probe returned HTTP {probe.status}"
                break

        maintainers = tuple(
            name for name in (info.get("author"), info.get("maintainer")) if isinstance(name, str) and name.strip()
        )
        return PackageMetadata(
            ecosystem=self.ecosystem,
            name=str(info.get("name") or target.package),
            version=version,
            metadata_url=url,
            declared_license=declared_license,
            repository_url=_pick_repository(info),
            homepage_url=info.get("home_page") or None,
            maintainers=maintainers,
            artifacts=tuple(artifacts),
            provenance_present=bool(provenance_urls),
            provenance_label="PEP 740 attestations" if provenance_urls else None,
            provenance_urls=tuple(provenance_urls),
            extra={
                "license_source": license_source,
                "project_urls": dict(info.get("project_urls") or {}),
                "yanked": bool(data.get("urls")) and all(bool(entry.get("yanked")) for entry in data["urls"]),
                "provenance_probe_error": probe_error,
            },
        )
