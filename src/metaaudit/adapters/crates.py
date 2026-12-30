"""crates.io adapter (API v1: https://crates.io/api/v1/crates/<name>[/<version>])."""

from __future__ import annotations

import urllib.parse
from typing import Any

from metaaudit.adapters.base import Artifact, PackageMetadata, RegistryError
from metaaudit.http import FetchError, HttpClient
from metaaudit.targets import Target

__all__ = ["CratesAdapter"]


class CratesAdapter:
    ecosystem = "crates"
    API = "https://crates.io/api/v1/crates"

    def metadata_url(self, target: Target) -> str:
        name = urllib.parse.quote(target.package, safe="")
        if target.version:
            return f"{self.API}/{name}/{urllib.parse.quote(target.version, safe='')}"
        return f"{self.API}/{name}"

    def fetch(self, target: Target, http: HttpClient) -> PackageMetadata:
        url = self.metadata_url(target)
        try:
            response, data = http.get_json(url)
        except FetchError as exc:
            raise RegistryError(f"crates.io request failed for {target.spec}: {exc}") from exc
        if response.status == 404:
            raise RegistryError(f"{target.spec} not found on crates.io (HTTP 404)")
        if not response.ok or not isinstance(data, dict):
            raise RegistryError(f"crates.io returned HTTP {response.status} for {target.spec}")

        crate = data.get("crate") if isinstance(data.get("crate"), dict) else {}
        entry: dict[str, Any]
        if target.version:
            entry = data.get("version") if isinstance(data.get("version"), dict) else {}
            crate_name = str(entry.get("crate") or crate.get("name") or target.package)
        else:
            versions = data.get("versions") if isinstance(data.get("versions"), list) else []
            wanted = (
                crate.get("max_stable_version")
                or crate.get("max_version")
                or crate.get("newest_version")
            )
            entry = next((item for item in versions if isinstance(item, dict) and item.get("num") == wanted), {})
            if not entry:
                raise RegistryError(f"crates.io listed no release for {target.spec}")
            crate_name = str(crate.get("name") or target.package)
        version = str(entry.get("num") or target.version or "")
        if not version:
            raise RegistryError(f"crates.io response for {target.spec} has no version")

        dl_path = str(entry.get("dl_path") or f"/api/v1/crates/{crate_name}/{version}/download")
        artifact = Artifact(
            kind="crate",
            url=urllib.parse.urljoin("https://crates.io", dl_path),
            filename=f"{crate_name}-{version}.crate",
        )
        license_text = str(entry.get("license") or "").strip() or None
        return PackageMetadata(
            ecosystem=self.ecosystem,
            name=crate_name,
            version=version,
            metadata_url=url,
            declared_license=license_text,
            repository_url=str(entry.get("repository") or crate.get("repository") or "") or None,
            homepage_url=str(entry.get("homepage") or crate.get("homepage") or "") or None,
            maintainers=(),
            artifacts=(artifact,),
            provenance_supported=False,
            provenance_present=False,
            provenance_urls=(),
            extra={
                "yanked": bool(entry.get("yanked")),
                "trusted_publishing_record": bool(entry.get("trustpub_data")),
            },
        )
