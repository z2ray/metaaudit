"""Repository URL parsing and resolution to a canonical GitHub/GitLab repository."""

from __future__ import annotations

import urllib.parse
from dataclasses import dataclass

from metaaudit.gitcli import ls_remote
from metaaudit.http import FetchError, HttpClient

__all__ = [
    "RepoRef",
    "RepoResolution",
    "looks_like_repo_url",
    "parse_repo_url",
    "resolve_repository",
]

_HOSTS = {"github.com": "github", "www.github.com": "github", "gitlab.com": "gitlab"}
_TREE_SEGMENTS = {"tree", "blob"}


@dataclass(frozen=True)
class RepoRef:
    host: str  # "github" | "gitlab"
    owner: str
    name: str
    subpath: str | None = None

    @property
    def slug(self) -> str:
        return f"{self.owner}/{self.name}"

    @property
    def web_url(self) -> str:
        hostname = "github.com" if self.host == "github" else "gitlab.com"
        return f"https://{hostname}/{self.owner}/{self.name}"

    @property
    def api_url(self) -> str:
        if self.host == "github":
            return f"https://api.github.com/repos/{self.owner}/{self.name}"
        quoted = urllib.parse.quote(self.slug, safe="")
        return f"https://gitlab.com/api/v4/projects/{quoted}"


@dataclass(frozen=True)
class RepoResolution:
    declared_url: str | None
    status: str  # ok | not_found | unsupported_host | unavailable | no_repository
    ref: RepoRef | None = None
    canonical_url: str | None = None
    renamed_from: str | None = None
    archived: bool | None = None
    default_branch: str | None = None
    source_url: str | None = None
    notes: str = ""
    method: str = ""


def _clean_url(url: str) -> str:
    text = url.strip()
    if text.startswith("git+"):
        text = text[4:]
    if text.startswith("git@") and ":" in text:
        host_part, path = text[4:].split(":", 1)
        text = f"https://{host_part}/{path.lstrip('/')}"
    elif text.startswith("ssh://"):
        parts = urllib.parse.urlsplit(text)
        text = f"https://{parts.hostname or ''}{parts.path}"
    elif text.startswith("git://"):
        text = "https://" + text[len("git://") :]
    elif text.startswith("//"):
        text = "https:" + text
    elif "://" not in text:
        text = "https://" + text
    return text


def parse_repo_url(url: str | None) -> RepoRef | None:
    """Parse a repository URL into a GitHub/GitLab reference, or None if unsupported."""
    if not url or not url.strip():
        return None
    try:
        parts = urllib.parse.urlsplit(_clean_url(url))
    except ValueError:
        return None
    hostname = (parts.hostname or "").lower()
    host = _HOSTS.get(hostname)
    if host is None:
        return None
    segments = [urllib.parse.unquote(segment) for segment in parts.path.split("/") if segment]
    if len(segments) < 2:
        return None
    if host == "gitlab":
        # GitLab projects may live in nested groups: group/subgroup/project.
        owner, name = "/".join(segments[:-1]), segments[-1]
    else:
        owner, name = segments[0], segments[1]
    if name.endswith(".git"):
        name = name[: -len(".git")]
    if not owner or not name:
        return None
    subpath: str | None = None
    rest = segments[2:] if host == "github" else []
    marker = next((i for i, segment in enumerate(rest) if segment in _TREE_SEGMENTS or segment == "-"), None)
    if marker is not None:
        tail = rest[marker + 1 :]
        if rest[marker] == "-" and tail and tail[0] in _TREE_SEGMENTS:
            tail = tail[1:]
        # tail is [<ref>, <subpath...>]; without the ref only the path is meaningful.
        if len(tail) > 1:
            subpath = "/".join(tail[1:]) or None
    return RepoRef(host=host, owner=owner, name=name, subpath=subpath)


def looks_like_repo_url(url: str | None) -> bool:
    return parse_repo_url(url) is not None


def resolve_repository(declared_url: str | None, http: HttpClient) -> RepoResolution:
    """Resolve a declared repository URL through the GitHub/GitLab API."""
    if not declared_url or not declared_url.strip():
        return RepoResolution(None, "no_repository", notes="registry metadata declares no repository URL")
    ref = parse_repo_url(declared_url)
    if ref is None:
        return RepoResolution(
            declared_url,
            "unsupported_host",
            notes=f"repository host is not supported (GitHub and GitLab only): {declared_url}",
        )
    api_url = ref.api_url
    method = f"{ref.host}-api"
    accept = "application/vnd.github+json" if ref.host == "github" else "application/json"
    try:
        response, data = http.get_json(api_url, accept=accept)
    except FetchError as exc:
        return RepoResolution(
            declared_url,
            "unavailable",
            ref=ref,
            source_url=api_url,
            notes=f"repository lookup failed: {exc}",
            method=method,
        )
    if response.status == 404:
        return RepoResolution(
            declared_url,
            "not_found",
            ref=ref,
            source_url=api_url,
            notes=f"{ref.host} API reports HTTP 404 for {ref.slug}",
            method=method,
        )
    if not response.ok or not isinstance(data, dict):
        if response.status in (403, 429) and http.offline is None:
            fallback = _resolve_via_git(declared_url, ref)
            if fallback is not None:
                return fallback
        hint = " (rate limited; set GITHUB_TOKEN)" if response.status in (403, 429) else ""
        return RepoResolution(
            declared_url,
            "unavailable",
            ref=ref,
            source_url=api_url,
            notes=f"{ref.host} API returned HTTP {response.status}{hint}",
            method=f"{ref.host}-api",
        )
    if ref.host == "github":
        full_name = str(data.get("full_name") or ref.slug)
        canonical_url = str(data.get("html_url") or f"https://github.com/{full_name}")
    else:
        full_name = str(data.get("path_with_namespace") or ref.slug)
        canonical_url = str(data.get("web_url") or f"https://gitlab.com/{full_name}")
    canonical_ref = parse_repo_url(canonical_url) or ref
    if canonical_ref.subpath is None and ref.subpath:
        canonical_ref = RepoRef(canonical_ref.host, canonical_ref.owner, canonical_ref.name, ref.subpath)
    renamed_from = ref.slug if full_name.lower() != ref.slug.lower() else None
    archived = data.get("archived")
    return RepoResolution(
        declared_url,
        "ok",
        ref=canonical_ref,
        canonical_url=canonical_url,
        renamed_from=renamed_from,
        archived=bool(archived) if archived is not None else None,
        default_branch=data.get("default_branch"),
        source_url=api_url,
        method=method,
    )


def _resolve_via_git(declared_url: str, ref: RepoRef) -> RepoResolution | None:
    """Fallback for a rate-limited API: prove the repository answers with a git handshake."""
    try:
        ls_remote(ref.web_url)
    except FetchError:
        return None
    return RepoResolution(
        declared_url,
        "ok",
        ref=ref,
        canonical_url=ref.web_url,
        archived=None,
        default_branch=None,
        source_url=ref.web_url,
        notes="repository answers git ls-remote (API was rate limited; archived status and renames not checked)",
        method="git-ls-remote",
    )
