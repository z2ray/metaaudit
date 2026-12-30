"""CycloneDX 1.6 and SPDX 3.0 emitters: schema validation, structure and snapshots."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import FIXED_TIME, RECORDED_DIR, ROOT

from metaaudit import __version__
from metaaudit.audit import run_audit
from metaaudit.checks import resolve_checks
from metaaudit.emitters import SPECS, emit_sbom
from metaaudit.http import HttpClient
from metaaudit.model import EvidenceRecord, Method, Source
from metaaudit.purl import purl_for
from metaaudit.store import ResponseStore
from metaaudit.targets import parse_target

SCHEMA_DIR = ROOT / "tests" / "schemas"
GOLDEN_DIR = ROOT / "tests" / "golden"
RECORDED = (
    ("pypi:requests@2.32.3", RECORDED_DIR / "pypi-requests"),
    ("npm:lodash@4.17.21", RECORDED_DIR / "npm-lodash"),
    ("crates:serde@1.0.219", RECORDED_DIR / "crates-serde"),
)


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _audit_bundle(spec: str, bundle: Path) -> list[EvidenceRecord]:
    http = HttpClient(offline=ResponseStore.open(bundle))
    records, errors = run_audit(
        [parse_target(spec)], resolve_checks(None), http=http, clock=lambda: FIXED_TIME
    )
    assert not errors
    return records


@pytest.fixture(scope="module")
def three_ecosystem_records() -> list[EvidenceRecord]:
    records: list[EvidenceRecord] = []
    for spec, bundle in RECORDED:
        records.extend(_audit_bundle(spec, bundle))
    return records


def _cyclonedx_validator():
    from jsonschema.validators import validator_for
    from referencing import Registry, Resource

    bom = _load(SCHEMA_DIR / "bom-1.6.schema.json")
    registry = Registry().with_resources(
        [
            (schema["$id"], Resource.from_contents(schema))
            for schema in (
                bom,
                _load(SCHEMA_DIR / "spdx.schema.json"),
                _load(SCHEMA_DIR / "jsf-0.82.schema.json"),
            )
        ]
    )
    validator_cls = validator_for(bom)
    validator_cls.check_schema(bom)
    return validator_cls(bom, registry=registry)


def _spdx_validator():
    from jsonschema.validators import validator_for

    schema = _load(SCHEMA_DIR / "spdx-3.0.1.schema.json")
    validator_cls = validator_for(schema)
    validator_cls.check_schema(schema)
    return validator_cls(schema)


def _errors(validator, instance) -> list[str]:
    return [f"{list(error.path)}: {error.message}" for error in validator.iter_errors(instance)]


def test_specs_are_listed() -> None:
    assert SPECS == ("cyclonedx-1.6", "spdx-3.0")


def test_unknown_spec_raises() -> None:
    with pytest.raises(ValueError, match="unknown SBOM spec"):
        emit_sbom([], "spdx-2.3")


def test_purls_for_three_ecosystems() -> None:
    assert purl_for("pypi", "requests", "2.32.3") == "pkg:pypi/requests@2.32.3"
    assert purl_for("pypi", "Foo_Bar", "1.0") == "pkg:pypi/foo-bar@1.0"
    assert purl_for("npm", "lodash", "4.17.21") == "pkg:npm/lodash@4.17.21"
    assert purl_for("npm", "@babel/core", "7.24.0") == "pkg:npm/%40babel/core@7.24.0"
    assert purl_for("crates", "serde", "1.0.219") == "pkg:cargo/serde@1.0.219"


def test_cyclonedx_validates_against_official_schema(three_ecosystem_records) -> None:
    document = emit_sbom(three_ecosystem_records, "cyclonedx-1.6", timestamp=FIXED_TIME)
    assert _errors(_cyclonedx_validator(), document) == []
    assert document["bomFormat"] == "CycloneDX"
    assert document["specVersion"] == "1.6"
    assert document["serialNumber"].startswith("urn:uuid:")
    assert document["metadata"]["tools"]["components"][0]["name"] == "metaaudit"
    assert document["metadata"]["tools"]["components"][0]["version"] == __version__
    assert document["metadata"]["timestamp"] == FIXED_TIME

    components = {component["purl"]: component for component in document["components"]}
    assert set(components) == {
        "pkg:pypi/requests@2.32.3",
        "pkg:npm/lodash@4.17.21",
        "pkg:cargo/serde@1.0.219",
    }
    for purl, component in components.items():
        assert component["type"] == "library"
        assert component["bom-ref"] == purl
        assert component["licenses"], f"{purl} should carry a declared license"

    serde = components["pkg:cargo/serde@1.0.219"]
    assert serde["licenses"] == [{"expression": "MIT OR Apache-2.0"}]
    claim_names = {prop["name"] for prop in serde["properties"]}
    assert "metaaudit:claim:license:state" in claim_names
    assert "metaaudit:claim:license:observed" in claim_names
    assert "metaaudit:claim:license:confidence" in claim_names
    assert "metaaudit:claim:license:method" in claim_names
    assert any(name.startswith("metaaudit:claim:license:source:") for name in claim_names)

    by_claim = {annotation["bom-ref"]: annotation for annotation in document["annotations"]}
    assert len(by_claim) == len(three_ecosystem_records)
    for record in three_ecosystem_records:
        annotation = by_claim[f"evidence:{record.claim_id}"]
        assert annotation["subjects"] == [purl_for(record.ecosystem, record.package, record.version)]
        assert annotation["annotator"]["component"]["name"] == "metaaudit"
        assert annotation["timestamp"] == record.checked_at
        assert json.loads(annotation["text"]) == record.to_dict()


def test_cyclonedx_non_spdx_declared_license_uses_name() -> None:
    record = EvidenceRecord(
        claim_id="npm:widget@1.0.0:license",
        ecosystem="npm",
        package="widget",
        version="1.0.0",
        claim_type="license",
        claimed_value="Proprietary Widget License",
        observed_value=None,
        state="unavailable",
        sources=(Source("https://registry.npmjs.org/widget", "registry"),),
        method=Method(tool="builtin-license-detector", version=__version__),
        checked_at=FIXED_TIME,
        confidence=0.5,
        notes="not an SPDX expression",
    )
    document = emit_sbom([record], "cyclonedx-1.6", timestamp=FIXED_TIME)
    assert _errors(_cyclonedx_validator(), document) == []
    assert document["components"][0]["licenses"] == [{"license": {"name": "Proprietary Widget License"}}]


def test_spdx3_validates_against_official_schema(three_ecosystem_records) -> None:
    document = emit_sbom(three_ecosystem_records, "spdx-3.0", timestamp=FIXED_TIME)
    assert _errors(_spdx_validator(), document) == []
    assert document["@context"] == "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"

    graph = document["@graph"]
    by_id = {element["spdxId"]: element for element in graph if "spdxId" in element}
    assert len(by_id) == len([element for element in graph if "spdxId" in element]), "spdxIds must be unique"
    creation = [element for element in graph if element["type"] == "CreationInfo"]
    assert len(creation) == 1
    assert creation[0]["@id"] == "_:creationinfo"
    assert creation[0]["specVersion"] == "3.0.1"
    assert creation[0]["created"] == FIXED_TIME

    documents = [element for element in graph if element["type"] == "SpdxDocument"]
    assert len(documents) == 1
    spdx_document = documents[0]
    assert spdx_document["creationInfo"] == "_:creationinfo"
    for referenced in spdx_document["rootElement"] + spdx_document["element"]:
        assert referenced in by_id
    assert all(element_type == "software_Sbom" for element_type in [by_id[i]["type"] for i in spdx_document["rootElement"]])

    packages = [element for element in graph if element["type"] == "software_Package"]
    assert {pkg["externalIdentifier"][0]["identifier"] for pkg in packages} == {
        "pkg:pypi/requests@2.32.3",
        "pkg:npm/lodash@4.17.21",
        "pkg:cargo/serde@1.0.219",
    }
    for package in packages:
        assert package["creationInfo"] == "_:creationinfo"
        assert package["software_packageUrl"] == package["externalIdentifier"][0]["identifier"]
        assert package["externalIdentifier"][0]["externalIdentifierType"] == "packageUrl"
        assert package["software_packageVersion"]

    relations = [element for element in graph if element["type"] == "Relationship"]
    for relation in relations:
        assert relation["from"] in by_id
        for target in relation["to"]:
            assert target in by_id or target.startswith("https://spdx.org/licenses/")
    license_relations = {(rel["relationshipType"], rel["from"], rel["to"][0]) for rel in relations}
    serde = next(pkg for pkg in packages if pkg["name"] == "serde")
    serde_declared = next(rel for rel in license_relations if rel[0] == "hasDeclaredLicense" and rel[1] == serde["spdxId"])
    expression_element = by_id[serde_declared[2]]
    assert expression_element["type"] == "simplelicensing_LicenseExpression"
    assert expression_element["simplelicensing_licenseExpression"] == "MIT OR Apache-2.0"
    assert any(rel[0] == "hasConcludedLicense" and rel[1] == serde["spdxId"] for rel in license_relations)

    annotations = [element for element in graph if element["type"] == "Annotation"]
    assert len(annotations) == len(three_ecosystem_records)
    package_ids = {pkg["spdxId"] for pkg in packages}
    statements = {}
    for annotation in annotations:
        assert annotation["subject"] in package_ids
        assert annotation["creationInfo"] == "_:creationinfo"
        assert annotation["annotationType"] == "other"
        assert annotation["contentType"] == "application/json"
        record = json.loads(annotation["statement"])
        statements[record["claim_id"]] = record
    assert set(statements) == {record.claim_id for record in three_ecosystem_records}
    assert statements["crates:serde@1.0.219:license"]["state"] == "match"


@pytest.mark.parametrize("spec", SPECS)
def test_golden_snapshots(three_ecosystem_records, spec: str) -> None:
    document = emit_sbom(three_ecosystem_records, spec, timestamp=FIXED_TIME)
    golden_path = GOLDEN_DIR / f"{spec}.json"
    if not golden_path.exists():  # pragma: no cover - snapshot regeneration path
        golden_path.parent.mkdir(parents=True, exist_ok=True)
        golden_path.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    assert document == _load(golden_path)


@pytest.mark.parametrize("spec", SPECS)
def test_emitters_handle_empty_records(spec: str) -> None:
    document = emit_sbom([], spec, timestamp=FIXED_TIME)
    if spec == "cyclonedx-1.6":
        assert document["components"] == []
        assert "annotations" not in document
        assert _errors(_cyclonedx_validator(), document) == []
    else:
        assert not any(element["type"] == "software_Package" for element in document["@graph"])
        assert _errors(_spdx_validator(), document) == []
