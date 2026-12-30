"""Read release tags and license files from a resolved GitHub/GitLab repository."""

from __future__ import annotations

import urllib.parse
from collections.abc import Iterable
from dataclasses import dataclass

from metaaudit.gitcli import ls_remote
from metaaudit.http import FetchError, HttpClient
from metaaudit.licenses import MAX_LICENSE_BYTES, is_license_filename
from metaaudit.repos import RepoRef, RepoResolution

__all__ = [
    "LicenseFetch",
    "LicenseFile",
    "TagList",
    "fetch_license_files",
    "list_tags",
    "match_version_tag",
]

MAX_LICENSE_FILES = 5


@dataclass(frozen=True)
class TagList:
    tags: tuple[str, ...]
    source_url: str
    truncated: bool = False
    method: str = "github-api"


@dataclass(frozen=True)
class LicenseFile:
    name: str
    url: str
    text: str


@dataclass(frozen=True)
class LicenseFetch:
    files: tuple[LicenseFile, ...]
    ref: str | None
    listing_url: str | None
    notes: str = ""


def _list_tags_via_git(repo: RepoRef) -> TagList:
    """Fallback when the GitHub API is rate limited: ask git for the tag refs."""
    refs = ls_remote(repo.web_url)
    tags = [ref[len("refs/tags/") :] for ref in refs if ref.startswith("refs/tags/")]
    return TagList(tuple(dict.fromkeys(tags)), repo.web_url, truncated=False, method="git-ls-remote")


def list_tags(resolution: RepoResolution, http: HttpClient, *, max_pages: int = 3, page_size: int = 100) -> TagList:
    """List tag names of the repository, newest first, without cloning.

    Uses the GitHub/GitLab API. If the GitHub API refuses the request because
    of a rate limit and the client is online, ``git ls-remote`` is used instead.
    """
    if resolution.status != "ok" or resolution.ref is None:
        raise ValueError("cannot list tags: repository is not resolved")
    repo = resolution.ref
    method = "github-api" if repo.host == "github" else "gitlab-api"
    tags: list[str] = []
    source_url = ""
    truncated = False
    for page in range(1, max_pages + 1):
        if repo.host == "github":
            url = f"{repo.api_url}/tags?per_page={page_size}&page={page}"
            accept = "application/vnd.github+json"
        else:
            url = f"{repo.api_url}/repository/tags?per_page={page_size}&page={page}"
            accept = "application/json"
        if page == 1:
            source_url = url
        response, data = http.get_json(url, accept=accept)
        if page == 1 and repo.host == "github" and response.status in (403, 429) and http.offline is None:
            return _list_tags_via_git(repo)
        if not response.ok or not isinstance(data, list):
            raise FetchError(f"tag listing failed (HTTP {response.status}) for {url}")
        names = [str(item["name"]) for item in data if isinstance(item, dict) and item.get("name")]
        tags.extend(names)
        if len(names) < page_size:
            break
        if page == max_pages:
            truncated = True
    return TagList(tuple(tags), source_url, truncated, method)


def _package_aliases(package: str, subpath: str | None) -> set[str]:
    aliases = {package}
    if "/" in package:
        aliases.add(package.rsplit("/", 1)[-1])
        aliases.add(package.replace("/", "-"))
        aliases.add(package.lstrip("@").replace("/", "-"))
    if subpath:
        aliases.add(subpath.rstrip("/").rsplit("/", 1)[-1])
    return {alias for alias in aliases if alias}


def _add_version(target: set[str], text: str) -> None:
    candidate = text.strip()
    if not candidate:
        return
    if candidate[:1] in "vV" and len(candidate) > 1 and candidate[1].isdigit():
        candidate = candidate[1:]
    target.add(candidate)


def _tag_versions(tag: str, aliases: Iterable[str]) -> set[str]:
    """All version strings a tag could stand for (``v1.2.3``, ``pkg-v1.2.3``, ``pkg@1.2.3``)."""
    text = tag.strip()
    if text.startswith("refs/tags/"):
        text = text[len("refs/tags/") :]
    forms = {text}
    if "/" in text:
        forms.add(text.rsplit("/", 1)[-1])
    versions: set[str] = set()
    for form in forms:
        _add_version(versions, form)
        if "@" in form:
            _add_version(versions, form.rsplit("@", 1)[1])
        lowered = form.lower()
        if lowered.startswith(("release-", "release_", "release/")):
            _add_version(versions, form[len("release") + 1 :])
        for alias in aliases:
            for sep in ("-", "_", ".", "/"):
                prefix = f"{alias}{sep}"
                if form.lower().startswith(prefix.lower()):
                    _add_version(versions, form[len(prefix) :])
    return versions


def match_version_tag(version: str, tags: Iterable[str], package: str, subpath: str | None = None) -> str | None:
    """Return the tag that corresponds to ``version``, or None.

    Accepts plain (``1.2.3``), ``v``-prefixed (``v1.2.3``), npm (``pkg@1.2.3``) and
    monorepo (``pkg-v1.2.3``, ``pkg/1.2.3``) conventions, plus ``release-`` prefixes.
    """
    aliases = _package_aliases(package, subpath)
    wanted = {version.strip()}
    if version.strip()[:1] in "vV":
        wanted.add(version.strip()[1:])
    for tag in tags:
        if wanted & _tag_versions(tag, aliases):
            return tag
    return None


def fetch_license_files(
    resolution: RepoResolution,
    ref: str,
    http: HttpClient,
    *,
    subpath: str | None = None,
) -> LicenseFetch:
    """Fetch license-named files at ``ref`` from the repository contents API."""
    if resolution.status != "ok" or resolution.ref is None:
        return LicenseFetch((), ref, None, "repository is not resolved")
    repo = resolution.ref
    directory = subpath if subpath is not None else repo.subpath
    candidates: list[tuple[str, str]] = []
    if repo.host == "github":
        contents_url = f"{repo.api_url}/contents"
        if directory:
            contents_url += f"/{urllib.parse.quote(directory.strip('/'), safe='/')}"
        contents_url += f"?ref={urllib.parse.quote(ref, safe='')}"
        response, data = http.get_json(contents_url, accept="application/vnd.github+json")
        if response.status == 404:
            return LicenseFetch((), ref, contents_url, f"no repository content at ref {ref!r} (HTTP 404)")
        if not response.ok:
            raise FetchError(f"contents listing failed (HTTP {response.status}) for {contents_url}")
        entries = data if isinstance(data, list) else [data] if isinstance(data, dict) else []
        for entry in entries:
            if not isinstance(entry, dict) or entry.get("type") != "file":
                continue
            name = str(entry.get("name", ""))
            download_url = entry.get("download_url")
            if is_license_filename(name) and download_url:
                candidates.append((name, str(download_url)))
    else:
        project = urllib.parse.quote(f"{repo.owner}/{repo.name}", safe="")
        tree_url = (
            f"https://gitlab.com/api/v4/projects/{project}/repository/tree"
            f"?ref={urllib.parse.quote(ref, safe='')}&per_page=100"
        )
        if directory:
            tree_url += f"&path={urllib.parse.quote(directory.strip('/'), safe='')}"
        response, data = http.get_json(tree_url)
        if response.status == 404:
            return LicenseFetch((), ref, tree_url, f"no repository content at ref {ref!r} (HTTP 404)")
        if not response.ok:
            raise FetchError(f"tree listing failed (HTTP {response.status}) for {tree_url}")
        contents_url = tree_url
        for entry in data if isinstance(data, list) else []:
            if not isinstance(entry, dict) or entry.get("type") != "blob":
                continue
            name = str(entry.get("name", ""))
            path = str(entry.get("path", ""))
            if is_license_filename(name):
                quoted_ref = urllib.parse.quote(ref, safe="")
                quoted_path = urllib.parse.quote(path, safe="/")
                raw_url = f"{repo.web_url}/-/raw/{quoted_ref}/{quoted_path}"
                candidates.append((name, raw_url))
    files: list[LicenseFile] = []
    for name, url in candidates[:MAX_LICENSE_FILES]:
        raw = http.get(url)
        if raw.ok and raw.body:
            text = raw.body[:MAX_LICENSE_BYTES].decode("utf-8", errors="replace")
            files.append(LicenseFile(name=name, url=url, text=text))
    notes = "" if files else "no license-named file found in repository contents"
    return LicenseFetch(tuple(files), ref, contents_url, notes)
