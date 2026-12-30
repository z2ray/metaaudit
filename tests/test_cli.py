from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import RECORDED_DIR, ROOT

from metaaudit.cli import main
from metaaudit.http import HttpResponse
from metaaudit.model import utc_now
from metaaudit.store import StoredResponse

REQUESTS_BUNDLE = str(RECORDED_DIR / "pypi-requests")


def _records(capsys):
    captured = capsys.readouterr()
    lines = [json.loads(line) for line in captured.out.splitlines() if line.strip()]
    return captured, lines


def test_audit_jsonl_offline(capsys) -> None:
    code = main(["audit", "pypi:requests@2.32.3", "--offline", REQUESTS_BUNDLE, "--no-cache"])
    captured, lines = _records(capsys)
    assert code == 0
    assert len(lines) == 4
    assert {line["claim_id"] for line in lines} == {
        "pypi:requests@2.32.3:license",
        "pypi:requests@2.32.3:repository",
        "pypi:requests@2.32.3:version_tag",
        "pypi:requests@2.32.3:provenance_attestation",
    }
    assert "4 claims checked" in captured.err


def test_audit_json_format(capsys) -> None:
    code = main(["audit", "pypi:requests@2.32.3", "--offline", REQUESTS_BUNDLE, "--format", "json", "--no-cache"])
    captured = capsys.readouterr()
    assert code == 0
    payload = json.loads(captured.out)
    assert isinstance(payload, list) and len(payload) == 4


def test_audit_table_format(capsys) -> None:
    code = main(["audit", "pypi:requests@2.32.3", "--offline", REQUESTS_BUNDLE, "--format", "table", "--no-cache"])
    captured = capsys.readouterr()
    assert code == 0
    assert "claim_id" in captured.out
    assert "pypi:requests@2.32.3:license" in captured.out


def test_checks_selection(capsys) -> None:
    code = main(["audit", "pypi:requests@2.32.3", "--offline", REQUESTS_BUNDLE, "--checks", "license,repository", "--no-cache"])
    _, lines = _records(capsys)
    assert code == 0
    assert [line["claim_type"] for line in lines] == ["license", "repository"]


def test_input_file(tmp_path: Path, capsys) -> None:
    targets = tmp_path / "targets.txt"
    targets.write_text("# comment\npypi:requests@2.32.3\n\n", encoding="utf-8")
    code = main(["audit", "--input", str(targets), "--offline", REQUESTS_BUNDLE, "--no-cache"])
    _, lines = _records(capsys)
    assert code == 0
    assert len(lines) == 4


def test_unknown_check_is_an_error(capsys) -> None:
    code = main(["audit", "pypi:requests@2.32.3", "--offline", REQUESTS_BUNDLE, "--checks", "nope", "--no-cache"])
    captured = capsys.readouterr()
    assert code == 2
    assert "unknown check" in captured.err


def test_no_targets_is_an_error(capsys) -> None:
    assert main(["audit"]) == 2
    assert "no targets" in capsys.readouterr().err


def test_invalid_target_is_an_error(capsys) -> None:
    assert main(["audit", "gem:rails"]) == 2
    assert "unknown ecosystem" in capsys.readouterr().err


def test_missing_bundle_is_an_error(tmp_path: Path, capsys) -> None:
    assert main(["audit", "pypi:requests@2.32.3", "--offline", str(tmp_path / "nope")]) == 2
    assert "no response store" in capsys.readouterr().err


def test_registry_failure_exits_2(capsys) -> None:
    code = main(["audit", "pypi:ghost-package@1.0.0", "--offline", REQUESTS_BUNDLE, "--no-cache"])
    captured = capsys.readouterr()
    assert code == 2
    assert "ghost-package" in captured.err


def test_mismatch_exits_1(build_bundle, capsys) -> None:
    bundle = build_bundle(
        {
            "https://pypi.org/pypi/demo/1.0.0/json": {
                "json": {
                    "info": {
                        "name": "demo",
                        "version": "1.0.0",
                        "license": "MIT",
                        "project_urls": {"Source": "https://github.com/ghost/demo"},
                    },
                    "urls": [],
                }
            },
            "https://api.github.com/repos/ghost/demo": {"status": 404, "json": {"message": "Not Found"}},
        }
    )
    code = main(["audit", "pypi:demo@1.0.0", "--offline", str(bundle), "--checks", "repository", "--no-cache"])
    _, lines = _records(capsys)
    assert code == 1
    assert lines[0]["state"] == "mismatch"


def test_checks_command_lists_checks(capsys) -> None:
    assert main(["checks"]) == 0
    out = capsys.readouterr().out
    for name in ("license", "repository", "version_tag", "provenance_attestation"):
        assert name in out


def test_schema_file_is_shipped() -> None:
    schema = json.loads((ROOT / "schemas" / "evidence-record.schema.json").read_text(encoding="utf-8"))
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"


class _FakeHttpClient:
    """Stands in for HttpClient while exercising `bundle fetch` end to end."""

    calls: list[str] = []

    def __init__(self, *, timeout: float = 30.0, recorder=None, **kwargs) -> None:
        self.recorder = recorder
        self.timeout = timeout

    def get_json(self, url: str, *, accept: str | None = None, headers=None):
        _FakeHttpClient.calls.append(url)
        payload = {
            "info": {
                "name": "demo",
                "version": "1.0.0",
                "license": "MIT",
                "classifiers": [],
                "project_urls": {},
            },
            "urls": [],
        }
        body = json.dumps(payload).encode("utf-8")
        self.recorder.put(
            StoredResponse(url, 200, "application/json", url, body, utc_now())
        )
        return HttpResponse(url, url, 200, body, "application/json"), payload

    def get(self, url: str, *, accept: str | None = None, headers=None):
        raise AssertionError("unexpected non-JSON request in this test")


def test_bundle_fetch_writes_replayable_bundle(monkeypatch, tmp_path: Path, capsys) -> None:
    _FakeHttpClient.calls = []
    monkeypatch.setattr("metaaudit.bundle.HttpClient", _FakeHttpClient)
    output = tmp_path / "bundle"
    code = main(["bundle", "fetch", "pypi:demo@1.0.0", "--checks", "license", "-o", str(output)])
    captured = capsys.readouterr()
    assert code == 0
    assert "wrote bundle" in captured.err
    manifest = json.loads((output / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["metadata"]["targets"] == ["pypi:demo@1.0.0"]
    assert manifest["metadata"]["checks"] == ["license"]
    assert "https://pypi.org/pypi/demo/1.0.0/json" in manifest["entries"]
    assert len(_FakeHttpClient.calls) == 1

    # The bundle is replayable without the network.
    monkeypatch.undo()
    code = main(["audit", "pypi:demo@1.0.0", "--offline", str(output), "--checks", "license", "--no-cache"])
    _, lines = _records(capsys)
    assert code == 0
    assert lines[0]["state"] == "unavailable"  # no LICENSE file is recorded in this fake bundle
    assert lines[0]["claim_type"] == "license"


def test_version_flag(capsys) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert "metaaudit" in capsys.readouterr().out


def test_sbom_cyclonedx_stdout_offline(capsys) -> None:
    code = main(
        ["sbom", "pypi:requests@2.32.3", "--offline", REQUESTS_BUNDLE, "--spec", "cyclonedx-1.6", "--no-cache"]
    )
    captured = capsys.readouterr()
    assert code == 0
    document = json.loads(captured.out)
    assert document["bomFormat"] == "CycloneDX"
    assert document["specVersion"] == "1.6"
    assert [component["purl"] for component in document["components"]] == ["pkg:pypi/requests@2.32.3"]
    assert "4 claims checked" in captured.err


def test_sbom_spdx_writes_out_file(tmp_path: Path, capsys) -> None:
    out = tmp_path / "sbom.spdx.json"
    code = main(
        [
            "sbom",
            "pypi:requests@2.32.3",
            "--offline",
            REQUESTS_BUNDLE,
            "--spec",
            "spdx-3.0",
            "--out",
            str(out),
            "--no-cache",
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert captured.out == ""
    assert f"wrote spdx-3.0 SBOM to {out}" in captured.err
    document = json.loads(out.read_text(encoding="utf-8"))
    assert document["@context"] == "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"
    packages = [element for element in document["@graph"] if element["type"] == "software_Package"]
    assert packages[0]["externalIdentifier"][0]["identifier"] == "pkg:pypi/requests@2.32.3"


def test_sbom_requires_targets(capsys) -> None:
    assert main(["sbom"]) == 2
    assert "no targets" in capsys.readouterr().err


def test_sbom_reads_targets_from_input_file(tmp_path: Path, capsys) -> None:
    targets = tmp_path / "targets.txt"
    targets.write_text("pypi:requests@2.32.3\n", encoding="utf-8")
    code = main(
        ["sbom", "--input", str(targets), "--offline", REQUESTS_BUNDLE, "--spec", "cyclonedx-1.6", "--no-cache"]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert json.loads(captured.out)["components"][0]["name"] == "requests"


def test_sbom_exit_code_on_mismatch(monkeypatch, capsys) -> None:
    from metaaudit.model import EvidenceRecord, Method, Source

    record = EvidenceRecord(
        claim_id="pypi:requests@2.32.3:license",
        ecosystem="pypi",
        package="requests",
        version="2.32.3",
        claim_type="license",
        claimed_value="MIT",
        observed_value="Apache-2.0",
        state="mismatch",
        sources=(Source("https://pypi.org/pypi/requests/2.32.3/json", "registry"),),
        method=Method(tool="builtin-license-detector", version="0.2.0"),
        checked_at="2026-01-01T00:00:00Z",
        confidence=0.9,
        notes="declared MIT does not match Apache-2.0",
    )
    monkeypatch.setattr("metaaudit.cli.run_audit", lambda *args, **kwargs: ([record], []))
    code = main(["sbom", "pypi:requests@2.32.3", "--offline", REQUESTS_BUNDLE, "--no-cache"])
    captured = capsys.readouterr()
    assert code == 1
    assert "1 mismatch" in captured.err
    assert json.loads(captured.out)["components"][0]["name"] == "requests"
