from __future__ import annotations

import pytest

from metaaudit.http import HttpClient
from metaaudit.repos import parse_repo_url, resolve_repository
from metaaudit.store import ResponseStore


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://github.com/psf/requests", ("github", "psf", "requests", None)),
        ("git+https://github.com/psf/requests.git", ("github", "psf", "requests", None)),
        ("git://github.com/lodash/lodash.git", ("github", "lodash", "lodash", None)),
        ("git@github.com:serde-rs/serde.git", ("github", "serde-rs", "serde", None)),
        ("ssh://git@github.com/owner/repo.git", ("github", "owner", "repo", None)),
        ("https://www.github.com/owner/repo/", ("github", "owner", "repo", None)),
        ("https://github.com/owner/repo/tree/main/packages/foo", ("github", "owner", "repo", "packages/foo")),
        ("https://gitlab.com/group/project", ("gitlab", "group", "project", None)),
        ("https://gitlab.com/group/subgroup/project", ("gitlab", "group/subgroup", "project", None)),
    ],
)
def test_parse_repo_url(url: str, expected: tuple[str, str, str, str | None]) -> None:
    ref = parse_repo_url(url)
    assert ref is not None
    assert (ref.host, ref.owner, ref.name, ref.subpath) == expected


@pytest.mark.parametrize("url", [None, "", "https://codeberg.org/owner/repo", "https://example.com", "not a url"])
def test_unsupported_urls_return_none(url: str | None) -> None:
    assert parse_repo_url(url) is None


def test_gitlab_nested_group_api_url_is_quoted() -> None:
    ref = parse_repo_url("https://gitlab.com/group/subgroup/project")
    assert ref is not None
    assert ref.api_url == "https://gitlab.com/api/v4/projects/group%2Fsubgroup%2Fproject"


def test_resolve_without_repository_url() -> None:
    resolution = resolve_repository(None, HttpClient())
    assert resolution.status == "no_repository"


def test_resolve_unsupported_host() -> None:
    resolution = resolve_repository("https://codeberg.org/x/y", HttpClient())
    assert resolution.status == "unsupported_host"


def test_resolve_ok(build_bundle) -> None:
    bundle = build_bundle(
        {
            "https://api.github.com/repos/psf/requests": {
                "json": {
                    "full_name": "psf/requests",
                    "html_url": "https://github.com/psf/requests",
                    "archived": False,
                    "default_branch": "main",
                }
            }
        }
    )
    resolution = resolve_repository("https://github.com/psf/requests", HttpClient(offline=ResponseStore.open(bundle)))
    assert resolution.status == "ok"
    assert resolution.canonical_url == "https://github.com/psf/requests"
    assert resolution.renamed_from is None
    assert resolution.archived is False
    assert resolution.default_branch == "main"


def test_resolve_follows_rename(build_bundle) -> None:
    bundle = build_bundle(
        {
            "https://api.github.com/repos/old/demo": {
                "final_url": "https://api.github.com/repos/new/demo",
                "json": {"full_name": "new/demo", "html_url": "https://github.com/new/demo", "archived": False},
            }
        }
    )
    resolution = resolve_repository("https://github.com/old/demo", HttpClient(offline=ResponseStore.open(bundle)))
    assert resolution.status == "ok"
    assert resolution.renamed_from == "old/demo"
    assert resolution.canonical_url == "https://github.com/new/demo"
    assert resolution.ref is not None and resolution.ref.slug == "new/demo"


def test_resolve_not_found(build_bundle) -> None:
    bundle = build_bundle({"https://api.github.com/repos/ghost/missing": {"status": 404, "json": {"message": "Not Found"}}})
    resolution = resolve_repository("https://github.com/ghost/missing", HttpClient(offline=ResponseStore.open(bundle)))
    assert resolution.status == "not_found"


def test_resolve_rate_limited_is_unavailable(build_bundle) -> None:
    bundle = build_bundle(
        {"https://api.github.com/repos/psf/requests": {"status": 403, "json": {"message": "API rate limit exceeded"}}}
    )
    resolution = resolve_repository("https://github.com/psf/requests", HttpClient(offline=ResponseStore.open(bundle)))
    assert resolution.status == "unavailable"
    assert "403" in resolution.notes


def test_resolve_offline_miss_is_unavailable(build_bundle) -> None:
    bundle = build_bundle({})
    resolution = resolve_repository("https://github.com/psf/requests", HttpClient(offline=ResponseStore.open(bundle)))
    assert resolution.status == "unavailable"


def test_resolve_gitlab(build_bundle) -> None:
    api = "https://gitlab.com/api/v4/projects/group%2Fsubgroup%2Fproject"
    bundle = build_bundle(
        {
            api: {
                "json": {
                    "path_with_namespace": "group/subgroup/project",
                    "web_url": "https://gitlab.com/group/subgroup/project",
                    "archived": True,
                    "default_branch": "main",
                }
            }
        }
    )
    resolution = resolve_repository(
        "https://gitlab.com/group/subgroup/project", HttpClient(offline=ResponseStore.open(bundle))
    )
    assert resolution.status == "ok"
    assert resolution.archived is True
    assert resolution.ref is not None and resolution.ref.host == "gitlab"


def test_resolve_rate_limited_falls_back_to_git_ls_remote(monkeypatch) -> None:
    from metaaudit import repos
    from metaaudit.http import HttpResponse

    def fake_get_json(self, url, **kwargs):
        return HttpResponse(url, url, 403, b'{"message": "rate limited"}', "application/json"), {"message": "rate limited"}

    monkeypatch.setattr(HttpClient, "get_json", fake_get_json)
    calls: list[str] = []
    monkeypatch.setattr(repos, "ls_remote", lambda url, **kwargs: calls.append(url) or ["refs/heads/main", "refs/tags/v1.0.0"])
    resolution = repos.resolve_repository("https://github.com/psf/requests", HttpClient())
    assert resolution.status == "ok"
    assert resolution.method == "git-ls-remote"
    assert resolution.canonical_url == "https://github.com/psf/requests"
    assert resolution.archived is None
    assert calls == ["https://github.com/psf/requests"]


def test_resolve_rate_limited_without_git_access_is_unavailable(monkeypatch) -> None:
    from metaaudit import repos
    from metaaudit.http import FetchError, HttpResponse

    def fake_get_json(self, url, **kwargs):
        return HttpResponse(url, url, 403, b"{}", "application/json"), {}

    def failing_ls_remote(url, **kwargs):
        raise FetchError("git not found")

    monkeypatch.setattr(HttpClient, "get_json", fake_get_json)
    monkeypatch.setattr(repos, "ls_remote", failing_ls_remote)
    resolution = repos.resolve_repository("https://github.com/psf/requests", HttpClient())
    assert resolution.status == "unavailable"
    assert "403" in resolution.notes


def test_gitcli_ls_remote_parses_and_deduplicates_refs(monkeypatch) -> None:
    from metaaudit import gitcli

    class _Completed:
        returncode = 0
        stdout = "aaa\trefs/tags/v1.0.0\nbbb\trefs/tags/v1.0.0^{}\nccc\trefs/heads/main\n"
        stderr = ""

    monkeypatch.setattr(gitcli.subprocess, "run", lambda *args, **kwargs: _Completed())
    assert gitcli.ls_remote("https://github.com/x/y") == ["refs/tags/v1.0.0", "refs/heads/main"]


def test_gitcli_ls_remote_raises_when_git_is_missing(monkeypatch) -> None:
    from metaaudit import gitcli
    from metaaudit.http import FetchError

    def boom(*args, **kwargs):
        raise FileNotFoundError("git")

    monkeypatch.setattr(gitcli.subprocess, "run", boom)
    with pytest.raises(FetchError, match="git ls-remote failed"):
        gitcli.ls_remote("https://github.com/x/y")
