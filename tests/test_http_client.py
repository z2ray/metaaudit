"""HttpClient behaviour against a local loopback server (no external network)."""

from __future__ import annotations

import gzip
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from metaaudit.http import FetchError, HttpClient, OfflineMiss
from metaaudit.store import ResponseStore, StoredResponse


class _Handler(BaseHTTPRequestHandler):
    hits: dict[str, int] = {}

    def log_message(self, format: str, *args) -> None:  # noqa: A002 - silence test output
        return

    def _send(self, status: int, body: bytes, content_type: str = "application/json", **headers: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        for key, value in headers.items():
            self.send_header(key.replace("_", "-"), value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802 - http.server naming
        path = self.path
        count = _Handler.hits.get(path, 0) + 1
        _Handler.hits[path] = count
        if path == "/json":
            self._send(200, json.dumps({"ok": True}).encode())
        elif path == "/gzip":
            self._send(200, gzip.compress(json.dumps({"gz": True}).encode()), Content_Encoding="gzip")
        elif path == "/missing":
            self._send(404, json.dumps({"error": "not found"}).encode())
        elif path == "/redirect":
            self._send(301, b"", Location="/json")
        elif path == "/flaky":
            if count == 1:
                self._send(503, b"{}", Retry_After="0")
            else:
                self._send(200, json.dumps({"retry": True}).encode())
        elif path == "/notjson":
            self._send(200, b"<html>hello</html>", "text/html")
        else:
            self._send(500, b"{}")


@pytest.fixture(scope="module")
def base_url():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


@pytest.fixture(autouse=True)
def reset_hits():
    _Handler.hits = {}
    yield


def _client(**kwargs) -> HttpClient:
    kwargs.setdefault("sleep", lambda seconds: None)
    kwargs.setdefault("min_interval", {})
    return HttpClient(**kwargs)


def test_get_json(base_url: str) -> None:
    response = _client().get(base_url + "/json")
    assert response.status == 200
    assert response.json() == {"ok": True}
    assert response.from_cache is False


def test_404_is_returned_not_raised(base_url: str) -> None:
    client = _client()
    response, payload = client.get_json(base_url + "/missing")
    assert response.status == 404
    assert response.ok is False
    assert payload is None


def test_gzip_response_is_decoded(base_url: str) -> None:
    assert _client().get(base_url + "/gzip").json() == {"gz": True}


def test_redirects_are_followed(base_url: str) -> None:
    response = _client().get(base_url + "/redirect")
    assert response.status == 200
    assert response.final_url.endswith("/json")


def test_invalid_json_raises(base_url: str) -> None:
    with pytest.raises(FetchError):
        _client().get(base_url + "/notjson").json()


def test_cache_serves_second_request(base_url: str, tmp_path: Path) -> None:
    store = ResponseStore.open(tmp_path / "cache", create=True)
    client = _client(cache=store)
    first = client.get(base_url + "/json")
    second = client.get(base_url + "/json")
    assert first.from_cache is False
    assert second.from_cache is True
    assert _Handler.hits["/json"] == 1
    reopened = _client(cache=ResponseStore.open(tmp_path / "cache"))
    assert reopened.get(base_url + "/json").from_cache is True
    assert _Handler.hits["/json"] == 1


def test_cache_ttl_zero_disables_cache(base_url: str, tmp_path: Path) -> None:
    store = ResponseStore.open(tmp_path / "cache", create=True)
    client = _client(cache=store, cache_ttl=0)
    client.get(base_url + "/json")
    client.get(base_url + "/json")
    assert _Handler.hits["/json"] == 2


def test_recorder_captures_responses(base_url: str, tmp_path: Path) -> None:
    store = ResponseStore(tmp_path / "recorded")
    _client(recorder=store).get(base_url + "/json")
    store.save()
    offline = _client(offline=ResponseStore.open(tmp_path / "recorded"))
    assert offline.get(base_url + "/json").json() == {"ok": True}


def test_offline_miss_raises(base_url: str, tmp_path: Path) -> None:
    store = ResponseStore.open(tmp_path / "cache", create=True)
    store.save()
    client = _client(offline=store)
    with pytest.raises(OfflineMiss):
        client.get(base_url + "/json")


def test_offline_returns_recorded_404(base_url: str, tmp_path: Path) -> None:
    store = ResponseStore(tmp_path / "recorded")
    store.put(StoredResponse(base_url + "/missing", 404, "application/json", base_url + "/missing", b"{}", "2026-01-01T00:00:00Z"))
    store.save()
    response = _client(offline=ResponseStore.open(tmp_path / "recorded")).get(base_url + "/missing")
    assert response.status == 404


def test_retry_after_503(base_url: str) -> None:
    client = _client(max_attempts=2)
    response = client.get(base_url + "/flaky")
    assert response.status == 200
    assert response.json() == {"retry": True}
    assert _Handler.hits["/flaky"] == 2


def test_throttle_waits_between_requests(base_url: str) -> None:
    sleeps: list[float] = []
    client = HttpClient(sleep=sleeps.append, min_interval={"127.0.0.1": 1.0})
    client.get(base_url + "/json")
    client.get(base_url + "/json")
    assert len(sleeps) == 1
    assert 0 < sleeps[0] <= 1.0


def test_connection_failure_raises_fetch_error() -> None:
    client = _client(max_attempts=1, timeout=2.0)
    with pytest.raises(FetchError):
        client.get("http://127.0.0.1:1/unreachable")


def test_github_token_is_only_sent_to_the_github_api() -> None:
    client = _client(github_token="secret-token")
    headers = client._request_headers("https://api.github.com/repos/a/b", "application/vnd.github+json", None)
    assert headers["Authorization"] == "Bearer secret-token"
    other = client._request_headers("https://registry.npmjs.org/lodash", None, None)
    assert "Authorization" not in other
