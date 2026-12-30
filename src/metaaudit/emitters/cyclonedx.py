"""CycloneDX 1.6 JSON emitter."""

from __future__ import annotations

import json
import uuid
from collections.abc import Sequence
from typing import Any

from metaaudit import spdx
from metaaudit.emitters import Component, declared_license, group_components, license_claim
from metaaudit.model import EvidenceRecord, utc_now

__all__ = ["SPEC_VERSION", "build", "render"]

SPEC_VERSION = "1.6"
_NAMESPACE = uuid.UUID("6f6d2c44-7d3a-4a5b-9d61-2f0c6a9c9a01")


def _serial_number(records: Sequence[EvidenceRecord]) -> str:
    seed = "|".join(sorted(record.claim_id for record in records)) + f"|{SPEC_VERSION}"
    return f"urn:uuid:{uuid.uuid5(_NAMESPACE, seed)}"


def _timestamp(records: Sequence[EvidenceRecord], timestamp: str | None) -> str:
    if timestamp:
        return timestamp
    checked = [record.checked_at for record in records if record.checked_at]
    return max(checked) if checked else utc_now()


def _tool(tool_version: str) -> dict[str, Any]:
    return {"type": "application", "name": "metaaudit", "version": tool_version}


def _licenses(component: Component) -> list[dict[str, Any]]:
    declared = declared_license(component)
    claim = license_claim(component)
    raw = claim.claimed_value if claim else None
    if not declared and not raw:
        return []
    if declared:
        normalized = spdx.declared_expression(declared)
        if normalized is not None:
            return [{"expression": normalized}]
    return [{"license": {"name": raw or declared}}]


def _claim_properties(record: EvidenceRecord) -> list[dict[str, str]]:
    prefix = f"metaaudit:claim:{record.claim_type}"
    properties = [
        {"name": f"{prefix}:claim_id", "value": record.claim_id},
        {"name": f"{prefix}:state", "value": record.state},
        {"name": f"{prefix}:confidence", "value": str(round(record.confidence, 2))},
        {"name": f"{prefix}:checked_at", "value": record.checked_at},
        {"name": f"{prefix}:method", "value": f"{record.method.tool} {record.method.version}"},
    ]
    if record.claimed_value is not None:
        properties.append({"name": f"{prefix}:claimed", "value": record.claimed_value})
    if record.observed_value is not None:
        properties.append({"name": f"{prefix}:observed", "value": record.observed_value})
    for source in record.sources:
        properties.append({"name": f"{prefix}:source:{source.kind}", "value": source.url})
    if record.notes:
        properties.append({"name": f"{prefix}:notes", "value": record.notes})
    return properties


def _component(component: Component) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "type": "library",
        "bom-ref": component.purl,
        "name": component.package,
        "version": component.version,
        "purl": component.purl,
    }
    licenses = _licenses(component)
    if licenses:
        entry["licenses"] = licenses
    properties: list[dict[str, str]] = []
    for record in component.records:
        properties.extend(_claim_properties(record))
    if properties:
        entry["properties"] = properties
    return entry


def _annotation(record: EvidenceRecord, subject: str) -> dict[str, Any]:
    return {
        "bom-ref": f"evidence:{record.claim_id}",
        "subjects": [subject],
        "annotator": {"component": _tool(record.method.version)},
        "timestamp": record.checked_at,
        "text": json.dumps(record.to_dict(), ensure_ascii=False, sort_keys=True),
    }


def build(
    records: Sequence[EvidenceRecord],
    *,
    timestamp: str | None = None,
    tool_version: str,
) -> dict[str, Any]:
    components = group_components(records)
    purl_by_key = {component.key: component.purl for component in components}
    counts = {"match": 0, "mismatch": 0, "unavailable": 0}
    for record in records:
        counts[record.state] = counts.get(record.state, 0) + 1

    document: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": _serial_number(records),
        "version": 1,
        "metadata": {
            "timestamp": _timestamp(records, timestamp),
            "tools": {"components": [_tool(tool_version)]},
            "properties": [
                {
                    "name": "metaaudit:audit:summary",
                    "value": (
                        f"{len(records)} claims checked: {counts['match']} match, "
                        f"{counts['mismatch']} mismatch, {counts['unavailable']} unavailable"
                    ),
                }
            ],
        },
        "components": [_component(component) for component in components],
    }
    if records:
        document["annotations"] = [
            _annotation(record, purl_by_key[f"{record.ecosystem}:{record.package}@{record.version}"])
            for record in records
        ]
    return document


def render(
    records: Sequence[EvidenceRecord],
    *,
    timestamp: str | None = None,
    tool_version: str,
) -> str:
    document = build(records, timestamp=timestamp, tool_version=tool_version)
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"
