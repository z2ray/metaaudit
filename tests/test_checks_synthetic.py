"""Check behaviour against hand-built offline bundles (no network)."""

from __future__ import annotations

import io
import json
import tarfile

import license_texts as texts
from conftest import FIXED_TIME

GITHUB = "https://api.github.com"
NPM = "https://registry.npmjs.org"
PYPI = "https://pypi.org/pypi"
CRATES = "https://crates.io/api/v1/crates"
DEMO_REPO = "git+https://github.com/example/demo-pkg.git"


def make_tar_gz(files: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for path, text in files.items():
            data = text.encode("utf-8")
            info = tarfile.TarInfo(path)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def gh_repo(owner: str, name: str, *, status: int = 200, body: dict | None = None, final_url: str | None = None):
    url = f"{GITHUB}/repos/{owner}/{name}"
    if status != 200:
        return {url: {"status": status, "json": {"message": "error"}}}
    payload = body or {
        "full_name": f"{owner}/{name}",
        "html_url": f"https://github.com/{owner}/{name}",
        "archived": False,
        "default_branch": "main",
    }
    entry: dict = {"json": payload}
    if final_url:
        entry["final_url"] = final_url
    return {url: entry}


def gh_tags(owner: str, name: str, tags: list[str]):
    return {f"{GITHUB}/repos/{owner}/{name}/tags?per_page=100&page=1": {"json": [{"name": t} for t in tags]}}


def gh_contents(owner: str, name: str, ref: str, files: dict[str, str] | None = None, *, path: str = ""):
    base = f"{GITHUB}/repos/{owner}/{name}/contents"
    listing_url = base + (f"/{path}" if path else "") + f"?ref={ref}"
    if files is None:
        return {listing_url: {"status": 404, "json": {"message": "Not Found"}}}
    entries: dict = {}
    listing = []
    for filename, text in files.items():
        raw_path = f"{path}/{filename}" if path else filename
        raw_url = f"https://raw.githubusercontent.com/{owner}/{name}/{ref}/{raw_path}"
        listing.append({"name": filename, "type": "file", "download_url": raw_url})
        entries[raw_url] = {"text": text}
    entries[listing_url] = {"json": listing}
    return entries


def npm_manifest(
    name: str,
    version: str,
    *,
    license: str = "MIT",
    repo: str | None = None,
    directory: str | None = None,
    tarball: str | None = None,
    attestations: dict | None = None,
):
    document: dict = {
        "name": name,
        "version": version,
        "license": license,
        "dist": {"tarball": tarball or f"{NPM}/{name}/-/pkg-{version}.tgz"},
        "maintainers": [{"name": "dev"}],
    }
    if repo:
        document["repository"] = {"type": "git", "url": repo}
        if directory:
            document["repository"]["directory"] = directory
    if attestations is not None:
        document["dist"]["attestations"] = attestations
    return document


def npm_registry(name: str, version: str, document: dict):
    encoded = name.replace("/", "%2F")
    return {f"{NPM}/{encoded}/{version}": {"json": document}}


def states(records) -> dict[str, str]:
    return {record.claim_type: record.state for record in records}


def by_type(records) -> dict:
    return {record.claim_type: record for record in records}


# ---------------------------------------------------------------- license ---


def test_license_match_with_repository_license_file(build_bundle, audit_offline, assert_valid) -> None:
    entries = {
        **npm_registry("demo-pkg", "1.0.0", npm_manifest("demo-pkg", "1.0.0", repo="git+https://github.com/example/demo-pkg.git")),
        **gh_repo("example", "demo-pkg"),
        **gh_tags("example", "demo-pkg", ["v1.0.0"]),
        **gh_contents("example", "demo-pkg", "v1.0.0", {"LICENSE": texts.MIT}),
    }
    records, errors = audit_offline(build_bundle(entries), "npm:demo-pkg@1.0.0")
    assert errors == []
    assert states(records) == {
        "license": "match",
        "repository": "match",
        "version_tag": "match",
        "provenance_attestation": "unavailable",
    }
    license_record = by_type(records)["license"]
    assert license_record.observed_value == "MIT"
    assert license_record.confidence == 0.95
    assert any(source.kind == "repository" and "raw.githubusercontent" in source.url for source in license_record.sources)
    assert license_record.checked_at == FIXED_TIME
    assert_valid(records)


def test_dual_license_or_expression_matches_either_and_both(build_bundle, audit_offline) -> None:
    files = {"LICENSE-MIT": texts.MIT, "LICENSE-APACHE": texts.APACHE_2}
    entries = {
        **npm_registry("demo-pkg", "1.0.0", npm_manifest("demo-pkg", "1.0.0", repo=DEMO_REPO, license="MIT OR Apache-2.0")),
        **gh_repo("example", "demo-pkg"),
        **gh_tags("example", "demo-pkg", ["v1.0.0"]),
        **gh_contents("example", "demo-pkg", "v1.0.0", files),
    }
    records, _ = audit_offline(build_bundle(entries), "npm:demo-pkg@1.0.0", checks=["license"])
    assert by_type(records)["license"].state == "match"
    assert by_type(records)["license"].observed_value == "Apache-2.0, MIT"

    only_mit = {"LICENSE": texts.MIT}
    entries = {
        **npm_registry("demo-pkg", "1.0.0", npm_manifest("demo-pkg", "1.0.0", repo=DEMO_REPO, license="MIT OR Apache-2.0")),
        **gh_repo("example", "demo-pkg"),
        **gh_tags("example", "demo-pkg", ["v1.0.0"]),
        **gh_contents("example", "demo-pkg", "v1.0.0", only_mit),
    }
    records, _ = audit_offline(build_bundle(entries, name="b2"), "npm:demo-pkg@1.0.0", checks=["license"])
    assert by_type(records)["license"].state == "match"


def test_and_expression_requires_both_licenses(build_bundle, audit_offline) -> None:
    entries = {
        **npm_registry("demo-pkg", "1.0.0", npm_manifest("demo-pkg", "1.0.0", repo=DEMO_REPO, license="MIT AND Apache-2.0")),
        **gh_repo("example", "demo-pkg"),
        **gh_tags("example", "demo-pkg", ["v1.0.0"]),
        **gh_contents("example", "demo-pkg", "v1.0.0", {"LICENSE": texts.MIT}),
    }
    records, _ = audit_offline(build_bundle(entries), "npm:demo-pkg@1.0.0", checks=["license"])
    record = by_type(records)["license"]
    assert record.state == "mismatch"
    assert record.claimed_value == "MIT AND Apache-2.0"
    assert record.observed_value == "MIT"
    assert "does not match" in record.notes


def test_license_mismatch_when_file_holds_other_license(build_bundle, audit_offline) -> None:
    entries = {
        **npm_registry("demo-pkg", "1.0.0", npm_manifest("demo-pkg", "1.0.0", repo=DEMO_REPO, license="MIT")),
        **gh_repo("example", "demo-pkg"),
        **gh_tags("example", "demo-pkg", ["v1.0.0"]),
        **gh_contents("example", "demo-pkg", "v1.0.0", {"LICENSE": texts.GPL_3}),
    }
    records, _ = audit_offline(build_bundle(entries), "npm:demo-pkg@1.0.0", checks=["license"])
    record = by_type(records)["license"]
    assert record.state == "mismatch"
    assert record.observed_value == "GPL-3.0-only"
    assert record.confidence < 0.95


def test_missing_license_file_is_unavailable_not_mismatch(build_bundle, audit_offline) -> None:
    entries = {
        **npm_registry("demo-pkg", "1.0.0", npm_manifest("demo-pkg", "1.0.0", repo=DEMO_REPO, license="MIT")),
        **gh_repo("example", "demo-pkg"),
        **gh_tags("example", "demo-pkg", ["v1.0.0"]),
        **gh_contents("example", "demo-pkg", "v1.0.0", None),
        f"{NPM}/demo-pkg/-/pkg-1.0.0.tgz": {"status": 404, "text": "not found"},
    }
    records, _ = audit_offline(build_bundle(entries), "npm:demo-pkg@1.0.0", checks=["license"])
    record = by_type(records)["license"]
    assert record.state == "unavailable"
    assert record.observed_value is None
    assert "no LICENSE file" in record.notes


def test_license_falls_back_to_default_branch_when_tag_is_missing(build_bundle, audit_offline) -> None:
    entries = {
        **npm_registry("demo-pkg", "1.0.0", npm_manifest("demo-pkg", "1.0.0", repo=DEMO_REPO, license="MIT")),
        **gh_repo("example", "demo-pkg"),
        **gh_tags("example", "demo-pkg", ["v0.9.0"]),
        **gh_contents("example", "demo-pkg", "main", {"LICENSE": texts.MIT}),
    }
    records, _ = audit_offline(build_bundle(entries), "npm:demo-pkg@1.0.0")
    assert states(records)["version_tag"] == "mismatch"
    assert states(records)["license"] == "match"
    record = by_type(records)["license"]
    assert "no release tag found for 1.0.0" not in record.notes
    assert any(source.url.endswith("contents?ref=main") for source in record.sources)


def test_license_from_release_artifact_when_repository_has_none(build_bundle, audit_offline) -> None:
    tarball_url = f"{NPM}/demo-pkg/-/pkg-1.0.0.tgz"
    archive = make_tar_gz({"package/LICENSE": texts.ISC, "package/index.js": "module.exports = {}"})
    entries = {
        **npm_registry("demo-pkg", "1.0.0", npm_manifest("demo-pkg", "1.0.0", repo=DEMO_REPO, license="ISC", tarball=tarball_url)),
        **gh_repo("example", "demo-pkg"),
        **gh_tags("example", "demo-pkg", ["v1.0.0"]),
        **gh_contents("example", "demo-pkg", "v1.0.0", {}),
        tarball_url: {"bytes": archive},
    }
    records, _ = audit_offline(build_bundle(entries), "npm:demo-pkg@1.0.0", checks=["license"])
    record = by_type(records)["license"]
    assert record.state == "match"
    assert record.observed_value == "ISC"
    assert any(source.kind == "release_artifact" for source in record.sources)


def test_unrecognized_license_text_is_unavailable(build_bundle, audit_offline) -> None:
    entries = {
        **npm_registry("demo-pkg", "1.0.0", npm_manifest("demo-pkg", "1.0.0", repo=DEMO_REPO, license="MIT")),
        **gh_repo("example", "demo-pkg"),
        **gh_tags("example", "demo-pkg", ["v1.0.0"]),
        **gh_contents("example", "demo-pkg", "v1.0.0", {"LICENSE": texts.PROPRIETARY}),
    }
    records, _ = audit_offline(build_bundle(entries), "npm:demo-pkg@1.0.0", checks=["license"])
    record = by_type(records)["license"]
    assert record.state == "unavailable"
    assert "did not recognize" in record.notes


def test_unparseable_declared_license_is_unavailable(build_bundle, audit_offline) -> None:
    entries = npm_registry("demo-pkg", "1.0.0", npm_manifest("demo-pkg", "1.0.0", license="Proprietary"))
    records, _ = audit_offline(build_bundle(entries), "npm:demo-pkg@1.0.0", checks=["license"])
    record = by_type(records)["license"]
    assert record.state == "unavailable"
    assert record.claimed_value == "Proprietary"
    assert "not a recognizable SPDX expression" in record.notes


def test_no_declared_license_is_unavailable(build_bundle, audit_offline) -> None:
    entries = npm_registry("demo-pkg", "1.0.0", npm_manifest("demo-pkg", "1.0.0", license=""))
    records, _ = audit_offline(build_bundle(entries), "npm:demo-pkg@1.0.0", checks=["license"])
    record = by_type(records)["license"]
    assert record.state == "unavailable"
    assert record.claimed_value is None


def test_monorepo_tag_prefix_and_package_directory(build_bundle, audit_offline) -> None:
    entries = {
        **npm_registry(
            "@acme/widget",
            "2.1.0",
            npm_manifest(
                "@acme/widget",
                "2.1.0",
                repo="git+https://github.com/acme/monorepo.git",
                directory="packages/widget",
            ),
        ),
        **gh_repo("acme", "monorepo"),
        **gh_tags("acme", "monorepo", ["widget-v2.1.0", "widget-v2.0.0", "other-v0.1.0"]),
        **gh_contents("acme", "monorepo", "widget-v2.1.0", {"LICENSE": texts.MIT}, path="packages/widget"),
    }
    records, errors = audit_offline(build_bundle(entries), "npm:@acme/widget@2.1.0")
    assert errors == []
    assert states(records) == {
        "license": "match",
        "repository": "match",
        "version_tag": "match",
        "provenance_attestation": "unavailable",
    }
    tag_record = by_type(records)["version_tag"]
    assert tag_record.observed_value == "widget-v2.1.0"
    assert tag_record.details["tag_url"] == "https://github.com/acme/monorepo/releases/tag/widget-v2.1.0"


def test_monorepo_falls_back_to_root_license(build_bundle, audit_offline) -> None:
    entries = {
        **npm_registry(
            "@acme/widget",
            "2.1.0",
            npm_manifest(
                "@acme/widget",
                "2.1.0",
                license="Apache-2.0",
                repo="git+https://github.com/acme/monorepo.git",
                directory="packages/widget",
            ),
        ),
        **gh_tags("acme", "monorepo", ["widget-v2.1.0"]),
        **gh_contents("acme", "monorepo", "widget-v2.1.0", {}, path="packages/widget"),
        **gh_contents("acme", "monorepo", "widget-v2.1.0", {"LICENSE": texts.APACHE_2}, path=""),
    }
    entries[f"{GITHUB}/repos/acme/monorepo"] = {
        "json": {
            "full_name": "acme/monorepo",
            "html_url": "https://github.com/acme/monorepo",
            "archived": False,
            "default_branch": "main",
        }
    }
    records, _ = audit_offline(build_bundle(entries), "npm:@acme/widget@2.1.0", checks=["license"])
    record = by_type(records)["license"]
    assert record.state == "match"
    assert record.observed_value == "Apache-2.0"


def test_license_check_with_crates_dual_license_repository(build_bundle, audit_offline) -> None:
    entries = {
        f"{CRATES}/serde/1.0.219": {
            "json": {
                "version": {
                    "num": "1.0.219",
                    "license": "MIT OR Apache-2.0",
                    "repository": "https://github.com/serde-rs/serde",
                    "dl_path": "/api/v1/crates/serde/1.0.219/download",
                    "yanked": False,
                    "trustpub_data": None,
                }
            }
        },
        **gh_repo("serde-rs", "serde"),
        **gh_tags("serde-rs", "serde", ["v1.0.219"]),
        **gh_contents("serde-rs", "serde", "v1.0.219", {"LICENSE-MIT": texts.MIT, "LICENSE-APACHE": texts.APACHE_2}),
    }
    records, errors = audit_offline(build_bundle(entries), "crates:serde@1.0.219")
    assert errors == []
    assert states(records) == {
        "license": "match",
        "repository": "match",
        "version_tag": "match",
        "provenance_attestation": "unavailable",
    }
    provenance = by_type(records)["provenance_attestation"]
    assert provenance.observed_value == "no attestation mechanism"
    assert "not a mismatch" in provenance.notes


def test_pypi_license_from_classifier_and_sdist(build_bundle, audit_offline) -> None:
    sdist = "https://files.pythonhosted.org/packages/demo-1.0.0.tar.gz"
    entries = {
        f"{PYPI}/demo/1.0.0/json": {
            "json": {
                "info": {
                    "name": "demo",
                    "version": "1.0.0",
                    "license": "Copyright (c) 2026\n\nSee the LICENSE file for the full text of the license.",
                    "license_expression": None,
                    "classifiers": ["License :: OSI Approved :: MIT License", "Programming Language :: Python"],
                    "project_urls": {"Source": "https://github.com/example/demo"},
                    "author": "Example Author",
                    "home_page": "",
                },
                "urls": [{"filename": "demo-1.0.0.tar.gz", "packagetype": "sdist", "url": sdist, "yanked": False}],
            }
        },
        **gh_repo("example", "demo"),
        **gh_tags("example", "demo", ["v1.0.0"]),
        **gh_contents("example", "demo", "v1.0.0", {"LICENSE": texts.MIT}),
        "https://pypi.org/integrity/demo/1.0.0/demo-1.0.0.tar.gz/provenance": {"status": 404, "text": "Not Found"},
    }
    records, errors = audit_offline(build_bundle(entries), "pypi:demo@1.0.0")
    assert errors == []
    assert states(records) == {
        "license": "match",
        "repository": "match",
        "version_tag": "match",
        "provenance_attestation": "unavailable",
    }
    assert by_type(records)["license"].claimed_value == "License :: OSI Approved :: MIT License"
    assert by_type(records)["license"].details["declared_expression"] == "MIT"
    assert by_type(records)["provenance_attestation"].observed_value == "no attestation published"


# ------------------------------------------------------------- repository ---


def test_repository_redirect_is_a_match_and_renamed(build_bundle, audit_offline) -> None:
    entries = {
        **npm_registry("demo-pkg", "1.0.0", npm_manifest("demo-pkg", "1.0.0", repo="git+https://github.com/old/demo.git")),
        **gh_repo(
            "old",
            "demo",
            body={"full_name": "new/demo", "html_url": "https://github.com/new/demo", "archived": False, "default_branch": "main"},
            final_url=f"{GITHUB}/repos/new/demo",
        ),
        **gh_tags("new", "demo", ["v1.0.0"]),
        **gh_contents("new", "demo", "v1.0.0", {"LICENSE": texts.MIT}),
    }
    records, errors = audit_offline(build_bundle(entries), "npm:demo-pkg@1.0.0")
    assert errors == []
    repository = by_type(records)["repository"]
    assert repository.state == "match"
    assert repository.observed_value == "https://github.com/new/demo"
    assert "renamed from old/demo" in repository.notes
    assert repository.confidence == 0.85
    assert by_type(records)["version_tag"].state == "match"
    assert by_type(records)["license"].state == "match"


def test_repository_archived_is_noted_but_still_a_match(build_bundle, audit_offline) -> None:
    entries = {
        **npm_registry("demo-pkg", "1.0.0", npm_manifest("demo-pkg", "1.0.0", repo="git+https://github.com/example/demo-pkg.git")),
        **gh_repo(
            "example",
            "demo-pkg",
            body={
                "full_name": "example/demo-pkg",
                "html_url": "https://github.com/example/demo-pkg",
                "archived": True,
                "default_branch": "main",
            },
        ),
        **gh_tags("example", "demo-pkg", ["v1.0.0"]),
        **gh_contents("example", "demo-pkg", "v1.0.0", {"LICENSE": texts.MIT}),
    }
    records, _ = audit_offline(build_bundle(entries), "npm:demo-pkg@1.0.0", checks=["repository"])
    record = by_type(records)["repository"]
    assert record.state == "match"
    assert "archived" in record.notes
    assert record.details["archived"] is True


def test_repository_not_found_is_a_mismatch_and_dependants_are_unavailable(build_bundle, audit_offline) -> None:
    entries = {
        **npm_registry("demo-pkg", "1.0.0", npm_manifest("demo-pkg", "1.0.0", repo="git+https://github.com/ghost/demo.git")),
        **gh_repo("ghost", "demo", status=404),
        f"{NPM}/demo-pkg/-/pkg-1.0.0.tgz": {"status": 404, "text": "Not Found"},
    }
    records, _ = audit_offline(build_bundle(entries), "npm:demo-pkg@1.0.0")
    assert states(records) == {
        "license": "unavailable",
        "repository": "mismatch",
        "version_tag": "unavailable",
        "provenance_attestation": "unavailable",
    }
    assert by_type(records)["repository"].observed_value is None


def test_repository_declared_absent_is_unavailable(build_bundle, audit_offline) -> None:
    entries = {
        **npm_registry("demo-pkg", "1.0.0", npm_manifest("demo-pkg", "1.0.0")),
        f"{NPM}/demo-pkg/-/pkg-1.0.0.tgz": {"status": 404, "text": "Not Found"},
    }
    records, _ = audit_offline(build_bundle(entries), "npm:demo-pkg@1.0.0")
    assert states(records)["repository"] == "unavailable"
    assert by_type(records)["repository"].claimed_value is None
    assert states(records)["version_tag"] == "unavailable"
    assert states(records)["license"] == "unavailable"


def test_repository_unsupported_host_is_unavailable(build_bundle, audit_offline) -> None:
    entries = npm_registry(
        "demo-pkg", "1.0.0", npm_manifest("demo-pkg", "1.0.0", repo="https://codeberg.org/example/demo-pkg.git")
    )
    records, _ = audit_offline(build_bundle(entries), "npm:demo-pkg@1.0.0", checks=["repository"])
    record = by_type(records)["repository"]
    assert record.state == "unavailable"
    assert "not supported" in record.notes


def test_repository_rate_limit_is_unavailable(build_bundle, audit_offline) -> None:
    entries = {
        **npm_registry("demo-pkg", "1.0.0", npm_manifest("demo-pkg", "1.0.0", repo="git+https://github.com/example/demo-pkg.git")),
        **gh_repo("example", "demo-pkg", status=403),
    }
    records, _ = audit_offline(build_bundle(entries), "npm:demo-pkg@1.0.0", checks=["repository"])
    record = by_type(records)["repository"]
    assert record.state == "unavailable"
    assert "403" in record.notes
    assert record.confidence == 0.0


# ------------------------------------------------------------ version_tag ---


def test_version_tag_mismatch_when_no_tag_matches(build_bundle, audit_offline) -> None:
    entries = {
        **npm_registry("demo-pkg", "2.0.0", npm_manifest("demo-pkg", "2.0.0", repo="git+https://github.com/example/demo-pkg.git")),
        **gh_repo("example", "demo-pkg"),
        **gh_tags("example", "demo-pkg", ["v1.9.0", "v1.8.0"]),
        **gh_contents("example", "demo-pkg", "v1.9.0", None),
        **gh_contents("example", "demo-pkg", "main", None),
        f"{NPM}/demo-pkg/-/pkg-2.0.0.tgz": {"status": 404, "text": "Not Found"},
    }
    records, _ = audit_offline(build_bundle(entries), "npm:demo-pkg@2.0.0", checks=["version_tag"])
    record = by_type(records)["version_tag"]
    assert record.state == "mismatch"
    assert record.claimed_value == "2.0.0"
    assert "no tag matches version 2.0.0" in record.notes
    assert record.details["tags_listed"] == 2


def test_version_tag_unavailable_on_offline_miss(build_bundle, audit_offline) -> None:
    entries = {
        **npm_registry("demo-pkg", "1.0.0", npm_manifest("demo-pkg", "1.0.0", repo="git+https://github.com/example/demo-pkg.git")),
        **gh_repo("example", "demo-pkg"),
    }
    records, _ = audit_offline(build_bundle(entries), "npm:demo-pkg@1.0.0", checks=["version_tag"])
    record = by_type(records)["version_tag"]
    assert record.state == "unavailable"
    assert "tag listing failed" in record.notes


def test_version_tag_accepts_npm_package_tag_convention(build_bundle, audit_offline) -> None:
    entries = {
        **npm_registry(
            "@acme/widget",
            "2.1.0",
            npm_manifest("@acme/widget", "2.1.0", repo="git+https://github.com/acme/monorepo.git", directory="packages/widget"),
        ),
        **gh_repo("acme", "monorepo"),
        **gh_tags("acme", "monorepo", ["@acme/widget@2.1.0", "other@1.0.0"]),
    }
    records, _ = audit_offline(build_bundle(entries), "npm:@acme/widget@2.1.0", checks=["version_tag"])
    assert by_type(records)["version_tag"].observed_value == "@acme/widget@2.1.0"


# ------------------------------------------------------------- provenance ---


def test_npm_attestation_published_and_reachable_is_a_match(build_bundle, audit_offline) -> None:
    attestation_url = f"{NPM}/-/npm/v1/attestations/demo-pkg@1.0.0"
    entries = {
        **npm_registry(
            "demo-pkg",
            "1.0.0",
            npm_manifest(
                "demo-pkg",
                "1.0.0",
                attestations={"url": attestation_url, "provenance": {"predicateType": "https://slsa.dev/provenance/v1"}},
            ),
        ),
        attestation_url: {"json": {"attestations": [{"predicateType": "https://slsa.dev/provenance/v1"}, {"predicateType": "x"}]}},
    }
    records, _ = audit_offline(build_bundle(entries), "npm:demo-pkg@1.0.0", checks=["provenance_attestation"])
    record = by_type(records)["provenance_attestation"]
    assert record.state == "match"
    assert record.claimed_value == "https://slsa.dev/provenance/v1"
    assert "2 attestation(s)" in record.observed_value
    assert any(source.kind == "attestation" for source in record.sources)


def test_npm_absent_attestation_is_unavailable_not_a_failure(build_bundle, audit_offline) -> None:
    entries = npm_registry("demo-pkg", "1.0.0", npm_manifest("demo-pkg", "1.0.0"))
    records, _ = audit_offline(build_bundle(entries), "npm:demo-pkg@1.0.0", checks=["provenance_attestation"])
    record = by_type(records)["provenance_attestation"]
    assert record.state == "unavailable"
    assert record.observed_value == "no attestation published"
    assert "not a mismatch" in record.notes


def test_npm_broken_attestation_url_is_a_mismatch(build_bundle, audit_offline) -> None:
    attestation_url = f"{NPM}/-/npm/v1/attestations/demo-pkg@1.0.0"
    entries = {
        **npm_registry(
            "demo-pkg",
            "1.0.0",
            npm_manifest("demo-pkg", "1.0.0", attestations={"url": attestation_url, "provenance": {"predicateType": "slsa"}}),
        ),
        attestation_url: {"status": 404, "json": {"error": "Not found"}},
    }
    records, _ = audit_offline(build_bundle(entries), "npm:demo-pkg@1.0.0", checks=["provenance_attestation"])
    record = by_type(records)["provenance_attestation"]
    assert record.state == "mismatch"
    assert "HTTP 404" in record.notes


def test_attestation_missing_from_offline_bundle_is_unavailable(build_bundle, audit_offline) -> None:
    attestation_url = f"{NPM}/-/npm/v1/attestations/demo-pkg@1.0.0"
    entries = npm_registry(
        "demo-pkg",
        "1.0.0",
        npm_manifest("demo-pkg", "1.0.0", attestations={"url": attestation_url, "provenance": {"predicateType": "slsa"}}),
    )
    records, _ = audit_offline(build_bundle(entries), "npm:demo-pkg@1.0.0", checks=["provenance_attestation"])
    record = by_type(records)["provenance_attestation"]
    assert record.state == "unavailable"
    assert "offline bundle" in record.notes


def test_pypi_pep740_attestation_is_verified(build_bundle, audit_offline) -> None:
    integrity = "https://pypi.org/integrity/demo/1.0.0/demo-1.0.0.tar.gz/provenance"
    entries = {
        f"{PYPI}/demo/1.0.0/json": {
            "json": {
                "info": {"name": "demo", "version": "1.0.0", "license": "MIT", "project_urls": {}},
                "urls": [
                    {
                        "filename": "demo-1.0.0.tar.gz",
                        "packagetype": "sdist",
                        "url": "https://files.pythonhosted.org/packages/demo-1.0.0.tar.gz",
                        "yanked": False,
                    }
                ],
            }
        },
        integrity: {"json": {"attestation_bundles": [{"publisher": {"kind": "GitHub"}, "attestations": [{"version": 1}]}]}},
    }
    records, _ = audit_offline(build_bundle(entries), "pypi:demo@1.0.0", checks=["provenance_attestation"])
    record = by_type(records)["provenance_attestation"]
    assert record.state == "match"
    assert record.claimed_value == "PEP 740 attestations"
    assert "1 attestation(s)" in record.observed_value


# --------------------------------------------------------------- behaviour ---


def test_offline_replay_is_deterministic(build_bundle, audit_offline) -> None:
    entries = {
        **npm_registry("demo-pkg", "1.0.0", npm_manifest("demo-pkg", "1.0.0", repo="git+https://github.com/example/demo-pkg.git")),
        **gh_repo("example", "demo-pkg"),
        **gh_tags("example", "demo-pkg", ["v1.0.0"]),
        **gh_contents("example", "demo-pkg", "v1.0.0", {"LICENSE": texts.MIT}),
    }
    bundle = build_bundle(entries)
    first, _ = audit_offline(bundle, "npm:demo-pkg@1.0.0")
    second, _ = audit_offline(bundle, "npm:demo-pkg@1.0.0")
    assert [json.dumps(r.to_dict(), sort_keys=True) for r in first] == [
        json.dumps(r.to_dict(), sort_keys=True) for r in second
    ]


def test_registry_404_is_reported_as_an_error(build_bundle, audit_offline) -> None:
    entries = {f"{NPM}/ghost-pkg/1.0.0": {"status": 404, "json": {"error": "Not found"}}}
    records, errors = audit_offline(build_bundle(entries), "npm:ghost-pkg@1.0.0")
    assert records == []
    assert len(errors) == 1
    assert errors[0].target == "npm:ghost-pkg@1.0.0"
    assert "404" in errors[0].message
