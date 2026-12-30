"""The provenance_attestation check: is a signed attestation published, and reachable?"""

from __future__ import annotations

from typing import Any

from metaaudit.checks.base import CheckContext, CheckOutcome
from metaaudit.http import FetchError, OfflineMiss
from metaaudit.model import Source

__all__ = ["CLAIM_TYPE", "TOOL", "run"]

CLAIM_TYPE = "provenance_attestation"
TOOL = "attestation-fetch"


def _count_attestations(payload: Any) -> int:
    """Count attestations in an npm bundle or a PEP 740 provenance payload."""
    if not isinstance(payload, dict):
        return 0
    attestations = payload.get("attestations")
    if isinstance(attestations, list):
        return len(attestations)
    bundles = payload.get("attestation_bundles")
    if isinstance(bundles, list):
        return sum(len(bundle.get("attestations") or []) for bundle in bundles if isinstance(bundle, dict))
    return 0


def run(ctx: CheckContext) -> CheckOutcome:
    meta = ctx.metadata
    sources: list[Source] = [ctx.registry_source]
    if not meta.provenance_supported:
        note = f"{meta.ecosystem} publishes no provenance attestation mechanism; absence is not a mismatch"
        if meta.extra.get("trusted_publishing_record"):
            note += " (a trusted-publishing record exists, but it carries no signed attestation bundle)"
        return CheckOutcome(None, "no attestation mechanism", "unavailable", 1.0, note, tuple(sources))
    claimed = meta.provenance_label or "attestation published"
    if not meta.provenance_present and meta.extra.get("provenance_probe_error"):
        return CheckOutcome(
            None,
            None,
            "unavailable",
            0.0,
            f"attestation presence could not be determined: {meta.extra['provenance_probe_error']}",
            tuple(sources),
        )
    if not meta.provenance_present:
        return CheckOutcome(
            None,
            "no attestation published",
            "unavailable",
            0.9,
            f"{meta.ecosystem} registry publishes no attestation for {meta.name}@{meta.version}; "
            "absence is not a mismatch",
            tuple(sources),
        )
    if not meta.provenance_urls:
        return CheckOutcome(
            claimed,
            None,
            "unavailable",
            0.5,
            "registry reports an attestation but exposes no URL to verify it",
            tuple(sources),
        )
    url = meta.provenance_urls[0]
    attestation_source = Source(url, "attestation")
    try:
        response, payload = ctx.http.get_json(url)
    except OfflineMiss as exc:
        return CheckOutcome(claimed, None, "unavailable", 0.0, str(exc), tuple(sources) + (attestation_source,))
    except FetchError as exc:
        return CheckOutcome(
            claimed,
            None,
            "unavailable",
            0.0,
            f"attestation request failed: {exc}",
            tuple(sources) + (attestation_source,),
        )
    if response.status == 404:
        return CheckOutcome(
            claimed,
            None,
            "mismatch",
            0.9,
            "registry lists an attestation URL, but it returns HTTP 404",
            tuple(sources) + (attestation_source,),
            {"http_status": 404},
        )
    if not response.ok:
        return CheckOutcome(
            claimed,
            None,
            "unavailable",
            0.0,
            f"attestation endpoint returned HTTP {response.status}",
            tuple(sources) + (attestation_source,),
            {"http_status": response.status},
        )
    count = _count_attestations(payload)
    if count:
        observed = f"attestation bundle retrieved (HTTP 200, {count} attestation(s))"
        confidence = 0.95
    else:
        observed = "attestation endpoint reachable (HTTP 200, unrecognized payload)"
        confidence = 0.7
    return CheckOutcome(
        claimed,
        observed,
        "match",
        confidence,
        f"{meta.ecosystem} attestation for {meta.name}@{meta.version} is published and reachable",
        tuple(sources) + (attestation_source,),
        {"attestations": count, "predicate_type": meta.provenance_label},
    )
