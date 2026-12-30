from __future__ import annotations

import pytest

from metaaudit.repo_content import match_version_tag


@pytest.mark.parametrize(
    ("version", "tags", "package", "subpath", "expected"),
    [
        ("1.2.3", ["v1.2.3", "v1.2.2"], "pkg", None, "v1.2.3"),
        ("1.2.3", ["1.2.3"], "pkg", None, "1.2.3"),
        ("1.2.3", ["V1.2.3"], "pkg", None, "V1.2.3"),
        ("1.2.3", ["release/v1.2.3"], "pkg", None, "release/v1.2.3"),
        ("1.2.3", ["release-1.2.3"], "pkg", None, "release-1.2.3"),
        ("2.1.0", ["widget-v2.1.0", "widget-v2.0.0"], "@acme/widget", "packages/widget", "widget-v2.1.0"),
        ("2.1.0", ["widget@2.1.0"], "@acme/widget", None, "widget@2.1.0"),
        ("2.1.0", ["@acme/widget@2.1.0"], "@acme/widget", None, "@acme/widget@2.1.0"),
        ("2.1.0", ["widget/2.1.0"], "@acme/widget", None, "widget/2.1.0"),
        ("1.0.0", ["serde-1.0.0"], "serde", None, "serde-1.0.0"),
        ("1.0.0", ["mypkg/v1.0.0"], "mypkg", None, "mypkg/v1.0.0"),
        ("1.0.0", ["other-v1.0.0"], "mypkg", None, None),
        ("1.0.0", ["v1.0.0-beta"], "pkg", None, None),
        ("1.0.0", ["v1.0.00"], "pkg", None, None),
        ("1.0.0", [], "pkg", None, None),
    ],
)
def test_match_version_tag(version, tags, package, subpath, expected) -> None:
    assert match_version_tag(version, tags, package, subpath) == expected


def test_refs_tags_prefix_is_accepted() -> None:
    assert match_version_tag("1.0.0", ["refs/tags/v1.0.0"], "pkg") == "refs/tags/v1.0.0"


def test_git_ls_remote_fallback_parses_tag_refs(monkeypatch) -> None:
    from metaaudit import repo_content
    from metaaudit.repos import RepoRef

    seen: list[str] = []

    def fake_ls_remote(url, **kwargs):
        seen.append(url)
        return ["refs/tags/v1.0.0", "refs/tags/widget-v2.0.0", "refs/heads/main"]

    monkeypatch.setattr(repo_content, "ls_remote", fake_ls_remote)
    repo = RepoRef(host="github", owner="example", name="demo")
    result = repo_content._list_tags_via_git(repo)
    assert result.tags == ("v1.0.0", "widget-v2.0.0")
    assert result.method == "git-ls-remote"
    assert result.source_url == "https://github.com/example/demo"
    assert seen == ["https://github.com/example/demo"]


def test_git_ls_remote_failure_raises_fetch_error(monkeypatch) -> None:
    from metaaudit import repo_content
    from metaaudit.http import FetchError
    from metaaudit.repos import RepoRef

    def fake_ls_remote(url, **kwargs):
        raise FetchError("git ls-remote failed (128): fatal: repository not found")

    monkeypatch.setattr(repo_content, "ls_remote", fake_ls_remote)
    with pytest.raises(FetchError, match="git ls-remote failed"):
        repo_content._list_tags_via_git(RepoRef(host="github", owner="ghost", name="missing"))
