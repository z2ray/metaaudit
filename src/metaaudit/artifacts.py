"""Extract LICENSE files from release artifacts (sdists, wheels, tarballs, crates)."""

from __future__ import annotations

import io
import tarfile
import zipfile
from dataclasses import dataclass

from metaaudit.adapters.base import Artifact
from metaaudit.http import FetchError, HttpClient
from metaaudit.licenses import MAX_LICENSE_BYTES, is_license_filename
from metaaudit.repo_content import LicenseFile

__all__ = ["ArtifactFetch", "license_files_from_artifact"]

MAX_ARTIFACT_LICENSE_FILES = 5


@dataclass(frozen=True)
class ArtifactFetch:
    files: tuple[LicenseFile, ...]
    notes: str = ""


def _relative(name: str) -> str:
    path = name.replace("\\", "/")
    while path.startswith("./"):
        path = path[2:]
    return path.lstrip("/")


def _is_license_member(rel: str) -> bool:
    parts = rel.split("/")
    if len(parts) == 1:
        return is_license_filename(parts[0])
    if len(parts) == 2:
        return is_license_filename(parts[1])
    if len(parts) == 3 and parts[0].upper() == "LICENSES":
        return is_license_filename(parts[2])
    return False


def _from_zip(body: bytes, url: str) -> tuple[LicenseFile, ...]:
    files: list[LicenseFile] = []
    with zipfile.ZipFile(io.BytesIO(body)) as archive:
        infos = sorted(archive.infolist(), key=lambda info: info.filename)
        for info in infos:
            if info.is_dir() or info.file_size > MAX_LICENSE_BYTES:
                continue
            rel = _relative(info.filename)
            if not _is_license_member(rel):
                continue
            text = archive.read(info).decode("utf-8", errors="replace")
            files.append(LicenseFile(name=rel, url=url, text=text))
            if len(files) >= MAX_ARTIFACT_LICENSE_FILES:
                break
    return tuple(files)


def _from_tar(body: bytes, url: str, *, compressed: bool) -> tuple[LicenseFile, ...]:
    files: list[LicenseFile] = []
    mode = "r:gz" if compressed else "r:"
    with tarfile.open(fileobj=io.BytesIO(body), mode=mode) as archive:
        members = sorted(archive.getmembers(), key=lambda member: member.name)
        for member in members:
            if not member.isfile() or member.size > MAX_LICENSE_BYTES:
                continue
            rel = _relative(member.name)
            if not _is_license_member(rel):
                continue
            extracted = archive.extractfile(member)
            if extracted is None:
                continue
            text = extracted.read().decode("utf-8", errors="replace")
            files.append(LicenseFile(name=rel, url=url, text=text))
            if len(files) >= MAX_ARTIFACT_LICENSE_FILES:
                break
    return tuple(files)


def license_files_from_artifact(artifact: Artifact, http: HttpClient) -> ArtifactFetch:
    """Download one release artifact and read license-named files from its root."""
    try:
        response = http.get(artifact.url)
    except FetchError as exc:
        return ArtifactFetch((), f"artifact download failed: {exc}")
    if not response.ok:
        return ArtifactFetch((), f"artifact download returned HTTP {response.status}")
    body = response.body
    hint = (artifact.filename or artifact.url).lower()
    try:
        if hint.endswith((".whl", ".zip")) or body[:2] == b"PK":
            files = _from_zip(body, artifact.url)
        elif body[:2] == b"\x1f\x8b" or hint.endswith((".tar.gz", ".tgz", ".crate")):
            files = _from_tar(body, artifact.url, compressed=True)
        elif hint.endswith(".tar"):
            files = _from_tar(body, artifact.url, compressed=False)
        else:
            return ArtifactFetch((), "artifact format not supported for license extraction")
    except (tarfile.TarError, zipfile.BadZipFile, OSError, EOFError) as exc:
        return ArtifactFetch((), f"artifact could not be read: {exc}")
    if not files:
        return ArtifactFetch((), "no license-named file in the artifact root")
    return ArtifactFetch(files)
