"""SPDX 3.0 JSON-LD emitter."""

from __future__ import annotations

import json
import uuid
from collections.abc import Sequence
from typing import Any

from metaaudit import spdx
from metaaudit.emitters import Component, declared_license, group_components, license_claim
from metaaudit.model import EvidenceRecord, utc_now

__all__ = ["CONTEXT", "SPEC_VERSION", "build", "render"]

SPEC_VERSION = "3.0.1"
CONTEXT = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"
_LICENSE_BASE = "https://spdx.org/licenses/"
_NAMESPACE = uuid.UUID("1c5f7a2e-0e0d-4e49-9c5f-6b8d3f0a2b11")


def _id(kind: str, name: str) -> str:
    return f"https://spdx.org/spdxdocs/metaaudit-{kind}-{uuid.uuid5(_NAMESPACE, f'{kind}:{name}')}"


def _timestamp(records: Sequence[EvidenceRecord], timestamp: str | None) -> str:
    if timestamp:
        return timestamp
    checked = [record.checked_at for record in records if record.checked_at]
    return max(checked) if checked else utc_now()


def _relationship(rel_type: str, source: str, target: str, description: str) -> dict[str, Any]:
    return {
        "type": "Relationship",
        "spdxId": _id("relationship", f"{rel_type}:{source}->{target}"),
        "creationInfo": "_:creationinfo",
        "relationshipType": rel_type,
        "from": source,
        "to": [target],
        "description": description,
    }


class _LicenseBuilder:
    """Turns license expressions into ``hasDeclaredLicense``/``hasConcludedLicense`` targets."""

    def __init__(self) -> None:
        self.elements: dict[str, dict[str, Any]] = {}

    def target(self, expression: str) -> str | None:
        normalized = spdx.declared_expression(expression)
        if normalized is None:
            return None
        parsed = spdx.parse(normalized)
        if isinstance(parsed, spdx.LicenseId) and parsed.exception is None:
            return f"{_LICENSE_BASE}{parsed.id}"
        element_id = _id("license-expression", normalized)
        if element_id not in self.elements:
            self.elements[element_id] = {
                "type": "simplelicensing_LicenseExpression",
                "spdxId": element_id,
                "creationInfo": "_:creationinfo",
                "simplelicensing_licenseExpression": normalized,
            }
        return element_id


def _package(component: Component) -> dict[str, Any]:
    return {
        "type": "software_Package",
        "spdxId": _id("package", component.key),
        "creationInfo": "_:creationinfo",
        "name": component.package,
        "software_packageVersion": component.version,
        "software_packageUrl": component.purl,
        "software_primaryPurpose": "library",
        "externalIdentifier": [
            {
                "type": "ExternalIdentifier",
                "externalIdentifierType": "packageUrl",
                "identifier": component.purl,
            }
        ],
    }


def _annotation(record: EvidenceRecord, subject: str) -> dict[str, Any]:
    return {
        "type": "Annotation",
        "spdxId": _id("annotation", record.claim_id),
        "creationInfo": "_:creationinfo",
        "annotationType": "other",
        "contentType": "application/json",
        "subject": subject,
        "statement": json.dumps(record.to_dict(), ensure_ascii=False, sort_keys=True),
    }


def _concluded_expression(component: Component) -> str | None:
    claim = license_claim(component)
    if claim is None or claim.state != "match":
        return None
    detected = claim.details.get("detected")
    if not isinstance(detected, list):
        return None
    ids: list[str] = []
    for hit in detected:
        if isinstance(hit, dict):
            spdx_id = hit.get("spdx_id")
            if isinstance(spdx_id, str) and spdx_id not in ids:
                ids.append(spdx_id)
    if not ids:
        return None
    return " AND ".join(ids)


def build(
    records: Sequence[EvidenceRecord],
    *,
    timestamp: str | None = None,
    tool_version: str,
) -> dict[str, Any]:
    components = group_components(records)
    tool_id = _id("tool", "metaaudit")
    document_id = _id("document", f"records:{len(records)}")
    sbom_id = _id("sbom", f"records:{len(records)}")
    created = _timestamp(records, timestamp)

    creation_info = {
        "type": "CreationInfo",
        "@id": "_:creationinfo",
        "specVersion": SPEC_VERSION,
        "created": created,
        "createdBy": [tool_id],
    }
    tool = {
        "type": "Tool",
        "spdxId": tool_id,
        "creationInfo": "_:creationinfo",
        "name": "metaaudit",
        "comment": f"metaaudit {tool_version}",
    }

    licenses = _LicenseBuilder()
    packages: list[dict[str, Any]] = []
    package_ids: list[str] = []
    annotations: list[dict[str, Any]] = []
    relationships: list[dict[str, Any]] = []

    for component in components:
        package = _package(component)
        packages.append(package)
        package_ids.append(package["spdxId"])
        relationships.append(
            _relationship("contains", sbom_id, package["spdxId"], f"SBOM contains {component.purl}")
        )
        declared = declared_license(component)
        if declared:
            target = licenses.target(declared)
            if target is not None:
                relationships.append(
                    _relationship(
                        "hasDeclaredLicense", package["spdxId"], target, f"{component.purl} declares {declared}"
                    )
                )
        concluded = _concluded_expression(component)
        if concluded:
            target = licenses.target(concluded)
            if target is not None:
                relationships.append(
                    _relationship(
                        "hasConcludedLicense",
                        package["spdxId"],
                        target,
                        f"{component.purl} concluded {concluded}",
                    )
                )
        for record in component.records:
            annotations.append(_annotation(record, package["spdxId"]))

    document = {
        "type": "SpdxDocument",
        "spdxId": document_id,
        "creationInfo": "_:creationinfo",
        "profileConformance": ["core", "software", "simpleLicensing"],
        "rootElement": [sbom_id],
        "element": [],
    }
    sbom = {
        "type": "software_Sbom",
        "spdxId": sbom_id,
        "creationInfo": "_:creationinfo",
        "software_sbomType": ["analyzed"],
        "rootElement": package_ids,
    }

    graph: list[dict[str, Any]] = [creation_info, tool, document, sbom, *packages]
    graph.extend(licenses.elements.values())
    graph.extend(annotations)
    graph.extend(relationships)
    document["element"] = [
        element["spdxId"]
        for element in graph
        if element is not document and element is not creation_info and "spdxId" in element
    ]

    return {"@context": CONTEXT, "@graph": graph}


def render(
    records: Sequence[EvidenceRecord],
    *,
    timestamp: str | None = None,
    tool_version: str,
) -> str:
    document = build(records, timestamp=timestamp, tool_version=tool_version)
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"
