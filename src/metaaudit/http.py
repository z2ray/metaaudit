"""HTTP access with polite defaults: caching, throttling and recording.

Every network call in MetaAudit goes through :class:`HttpClient`. It sends a
descriptive User-Agent, spaces requests to the same host, follows redirects,
reads through an on-disk cache, and can record every response into a bundle
or serve responses from an offline bundle instead of the network.
"""

from __future__ import annotations

import gzip
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from metaaudit import __version__
from metaaudit.model import utc_now
from metaaudit.store import ResponseStore, StoredResponse

DEFAULT_TIMEOUT = 30.0
DEFAULT_CACHE_TTL = 24 * 3600

# Minimum seconds between two requests to the same host, by hostname.
HOST_MIN_INTERVAL: dict[str, float] = {
    "crates.io": 1.0,  # crates.io asks for at most one request per second
    "index.crates.io": 1.0,
    "static.crates.io": 1.0,
    "gitlab.com": 0.2,
}

GITHUB_API = "api.github.com"


class FetchError(RuntimeError):
    """A request could not be completed (network error, timeout, bad payload)."""


class OfflineMiss(FetchError):
    """The URL is not present in the offline bundle being read."""

    def __init__(self, url: str) -> None:
        super().__init__(f"offline bundle has no entry for {url}")
        self.url = url


class InvalidResponse(FetchError):
    """The response body could not be parsed as expected."""


def default_cache_dir() -> Path:
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "metaaudit" / "cache"
    return Path(os.environ.get("XDG_CACHE_HOME", str(Path.home() / ".cache"))) / "metaaudit"


def user_agent() -> str:
    return f"metaaudit/{__version__} (evidence-first package metadata auditor)"


@dataclass(frozen=True)
class HttpResponse:
    url: str
    final_url: str
    status: int
    body: bytes
    content_type: str
    from_cache: bool = False

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def json(self) -> Any:
        try:
            return json.loads(self.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise InvalidResponse(f"invalid JSON from {self.url}: {exc}") from exc


class HttpClient:
    def __init__(
        self,
        *,
        timeout: float = DEFAULT_TIMEOUT,
        cache: ResponseStore | None = None,
        cache_ttl: float = DEFAULT_CACHE_TTL,
        offline: ResponseStore | None = None,
        recorder: ResponseStore | None = None,
        github_token: str | None = None,
        min_interval: Mapping[str, float] | None = None,
        max_attempts: int = 3,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.timeout = timeout
        self.max_attempts = max(1, max_attempts)
        self.cache = cache
        self.cache_ttl = cache_ttl
        self.offline = offline
        self.recorder = recorder
        self.github_token = github_token if github_token is not None else os.environ.get("GITHUB_TOKEN")
        self.min_interval = dict(HOST_MIN_INTERVAL if min_interval is None else min_interval)
        self._sleep = sleep
        self._last_request: dict[str, float] = {}
        self._opener = urllib.request.build_opener()

    # -- public API -------------------------------------------------------
    def get(self, url: str, *, accept: str | None = None, headers: dict[str, str] | None = None) -> HttpResponse:
        """GET ``url`` from the offline bundle, the cache, or the network."""
        if self.offline is not None:
            stored = self.offline.get(url)
            if stored is None:
                raise OfflineMiss(url)
            return HttpResponse(
                url=url,
                final_url=stored.final_url,
                status=stored.status,
                body=stored.body,
                content_type=stored.content_type,
                from_cache=True,
            )
        if self.cache is not None:
            stored = self.cache.get(url)
            if stored is not None and self._is_fresh(stored):
                return HttpResponse(
                    url=url,
                    final_url=stored.final_url,
                    status=stored.status,
                    body=stored.body,
                    content_type=stored.content_type,
                    from_cache=True,
                )
        response = self._fetch(url, self._request_headers(url, accept, headers))
        recorded = StoredResponse(
            url=url,
            status=response.status,
            content_type=response.content_type,
            final_url=response.final_url,
            body=response.body,
            fetched_at=utc_now(),
        )
        if self.recorder is not None:
            self.recorder.put(recorded)
        if self.cache is not None:
            self.cache.put(recorded)
            self.cache.save()
        return response

    def get_json(
        self, url: str, *, accept: str = "application/json", headers: dict[str, str] | None = None
    ) -> tuple[HttpResponse, Any]:
        response = self.get(url, accept=accept, headers=headers)
        if not response.ok:
            return response, None
        return response, response.json()

    # -- internals --------------------------------------------------------
    def _is_fresh(self, stored: StoredResponse) -> bool:
        if self.cache_ttl <= 0:
            return False
        try:
            age = time.time() - _parse_timestamp(stored.fetched_at)
        except ValueError:
            return False
        return 0 <= age < self.cache_ttl

    def _request_headers(self, url: str, accept: str | None, extra: dict[str, str] | None) -> dict[str, str]:
        headers = {
            "User-Agent": user_agent(),
            "Accept-Encoding": "gzip",
        }
        if accept:
            headers["Accept"] = accept
        host = urllib.parse.urlsplit(url).hostname or ""
        if host == GITHUB_API:
            headers["X-GitHub-Api-Version"] = "2022-11-28"
            if self.github_token:
                headers["Authorization"] = f"Bearer {self.github_token}"
        if extra:
            headers.update(extra)
        return headers

    def _throttle(self, url: str) -> None:
        host = urllib.parse.urlsplit(url).hostname or ""
        interval = self.min_interval.get(host, 0.0)
        if interval <= 0:
            return
        last = self._last_request.get(host)
        now = time.monotonic()
        if last is not None and now - last < interval:
            self._sleep(interval - (now - last))
        self._last_request[host] = time.monotonic()

    def _fetch(self, url: str, headers: dict[str, str]) -> HttpResponse:
        last_error: FetchError | None = None
        for attempt in range(self.max_attempts):
            try:
                response, retry_after = self._fetch_once(url, headers)
            except FetchError as exc:
                last_error = exc
                if attempt + 1 < self.max_attempts:
                    self._sleep(0.5 * (attempt + 1))
                    continue
                raise
            if response.status in (429, 503) and retry_after is not None and attempt + 1 < self.max_attempts:
                self._sleep(min(retry_after, 10.0))
                continue
            return response
        raise last_error or FetchError(f"request failed for {url}")

    def _fetch_once(self, url: str, headers: dict[str, str]) -> tuple[HttpResponse, float | None]:
        request = urllib.request.Request(url, headers=headers, method="GET")
        self._throttle(url)
        try:
            with self._opener.open(request, timeout=self.timeout) as raw:
                status = raw.status
                final_url = raw.geturl()
                content_type = raw.headers.get("Content-Type", "")
                encoding = raw.headers.get("Content-Encoding", "").lower()
                body = raw.read()
        except urllib.error.HTTPError as err:
            status = err.code
            final_url = err.geturl() or url
            content_type = err.headers.get("Content-Type", "") if err.headers else ""
            encoding = err.headers.get("Content-Encoding", "").lower() if err.headers else ""
            try:
                body = err.read()
            except OSError:  # pragma: no cover - broken error body
                body = b""
            retry_after = _parse_retry_after(err.headers.get("Retry-After") if err.headers else None)
            if encoding == "gzip" and body:
                body = _gunzip(body)
            return (
                HttpResponse(url, final_url, status, body, content_type),
                retry_after,
            )
        except (urllib.error.URLError, TimeoutError, OSError) as err:
            raise FetchError(f"request failed for {url}: {err}") from err
        if encoding == "gzip" and body:
            body = _gunzip(body)
        return HttpResponse(url, final_url, status, body, content_type), None


def _gunzip(body: bytes) -> bytes:
    try:
        return gzip.decompress(body)
    except OSError:
        return body


def _parse_retry_after(value: str | None) -> float | None:
    if not value:
        return None
    try:
        return float(value)
    except ValueError:
        return None


def _parse_timestamp(value: str) -> float:
    if not value:
        raise ValueError("empty timestamp")
    parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    return parsed.timestamp()
