from __future__ import annotations

import json
from pathlib import Path

import pytest

from metaaudit.model import utc_now
from metaaudit.store import ResponseStore, StoredResponse


def _response(url: str, body: bytes = b"{}", status: int = 200) -> StoredResponse:
    return StoredResponse(
        url=url, status=status, content_type="application/json", final_url=url, body=body, fetched_at=utc_now()
    )


def test_put_get_round_trip(tmp_path: Path) -> None:
    store = ResponseStore(tmp_path / "store")
    store.put(_response("https://example.com/a", b'{"a": 1}'))
    store.save({"kind": "test"})
    reopened = ResponseStore.open(tmp_path / "store")
    assert "https://example.com/a" in reopened
    assert len(reopened) == 1
    assert reopened.urls() == ["https://example.com/a"]
    stored = reopened.get("https://example.com/a")
    assert stored is not None
    assert stored.body == b'{"a": 1}'
    assert stored.status == 200
    assert reopened.metadata == {"kind": "test"}


def test_identical_bodies_share_one_blob(tmp_path: Path) -> None:
    store = ResponseStore(tmp_path / "store")
    store.put(_response("https://example.com/a", b"same"))
    store.put(_response("https://example.com/b", b"same"))
    store.save()
    blobs = list((tmp_path / "store" / "blobs").iterdir())
    assert len(blobs) == 1


def test_missing_store_raises_when_not_creating(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        ResponseStore.open(tmp_path / "nope")


def test_missing_blob_returns_none(tmp_path: Path) -> None:
    store = ResponseStore(tmp_path / "store")
    store.put(_response("https://example.com/a", b"data"))
    store.save()
    for blob in (tmp_path / "store" / "blobs").iterdir():
        blob.unlink()
    assert ResponseStore.open(tmp_path / "store").get("https://example.com/a") is None


def test_unsupported_schema_version_is_rejected(tmp_path: Path) -> None:
    store_dir = tmp_path / "store"
    store_dir.mkdir()
    (store_dir / "manifest.json").write_text(json.dumps({"schema_version": "0.1", "entries": {}}), encoding="utf-8")
    with pytest.raises(ValueError):
        ResponseStore.open(store_dir)
