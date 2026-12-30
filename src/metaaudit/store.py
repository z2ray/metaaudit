"""Response stores: the on-disk format shared by the cache and offline bundles.

A store is a directory with ``manifest.json`` and a ``blobs/`` folder. Each
entry in the manifest maps a requested URL to the recorded response: HTTP
status, content type, final URL after redirects, and the blob holding the
raw body. The same format is used for the HTTP cache and for bundles written
by ``metaaudit bundle fetch`` and read by ``metaaudit audit --offline``.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from metaaudit import __version__
from metaaudit.model import utc_now

STORE_SCHEMA_VERSION = "1.0"
MANIFEST_NAME = "manifest.json"
BLOBS_DIR = "blobs"


@dataclass(frozen=True)
class StoredResponse:
    """One recorded HTTP response."""

    url: str
    status: int
    content_type: str
    final_url: str
    body: bytes
    fetched_at: str


class ResponseStore:
    """A directory of recorded HTTP responses."""

    def __init__(self, path: Path, metadata: dict[str, Any] | None = None) -> None:
        self.path = Path(path)
        self.metadata: dict[str, Any] = dict(metadata or {})
        self._entries: dict[str, dict[str, Any]] = {}

    # -- construction -----------------------------------------------------
    @classmethod
    def open(cls, path: Path, *, create: bool = False) -> ResponseStore:
        store = cls(path)
        manifest_path = store.path / MANIFEST_NAME
        if manifest_path.exists():
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            if manifest.get("schema_version") != STORE_SCHEMA_VERSION:
                raise ValueError(
                    f"unsupported store schema version {manifest.get('schema_version')!r} in {path}"
                )
            store.metadata = dict(manifest.get("metadata", {}))
            store._entries = dict(manifest.get("entries", {}))
        elif not create:
            raise FileNotFoundError(f"no response store at {path}")
        return store

    # -- access -----------------------------------------------------------
    def __contains__(self, url: str) -> bool:
        return url in self._entries

    def __len__(self) -> int:
        return len(self._entries)

    def urls(self) -> list[str]:
        return sorted(self._entries)

    def get(self, url: str) -> StoredResponse | None:
        entry = self._entries.get(url)
        if entry is None:
            return None
        blob_path = self.path / BLOBS_DIR / entry["blob"]
        if not blob_path.exists():
            return None
        return StoredResponse(
            url=url,
            status=int(entry["status"]),
            content_type=entry.get("content_type", ""),
            final_url=entry.get("final_url", url),
            body=blob_path.read_bytes(),
            fetched_at=entry.get("fetched_at", ""),
        )

    def put(self, response: StoredResponse) -> None:
        blob = hashlib.sha256(response.body).hexdigest()
        blobs_dir = self.path / BLOBS_DIR
        blobs_dir.mkdir(parents=True, exist_ok=True)
        blob_path = blobs_dir / blob
        if not blob_path.exists():
            blob_path.write_bytes(response.body)
        self._entries[response.url] = {
            "status": response.status,
            "content_type": response.content_type,
            "final_url": response.final_url,
            "blob": blob,
            "fetched_at": response.fetched_at or utc_now(),
        }

    # -- persistence ------------------------------------------------------
    def save(self, metadata: dict[str, Any] | None = None) -> None:
        if metadata is not None:
            self.metadata = dict(metadata)
        manifest = {
            "schema_version": STORE_SCHEMA_VERSION,
            "tool": {"name": "metaaudit", "version": __version__},
            "saved_at": utc_now(),
            "metadata": self.metadata,
            "entries": {url: self._entries[url] for url in sorted(self._entries)},
        }
        self.path.mkdir(parents=True, exist_ok=True)
        manifest_path = self.path / MANIFEST_NAME
        tmp_path = manifest_path.with_suffix(".json.tmp")
        tmp_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(tmp_path, manifest_path)
