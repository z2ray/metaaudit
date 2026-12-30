"""The license check: declared license vs the license text of the release."""

from __future__ import annotations

from dataclasses import dataclass

from metaaudit import spdx
from metaaudit.artifacts import license_files_from_artifact
from metaaudit.checks.base import CheckContext, CheckOutcome
from metaaudit.http import FetchError
from metaaudit.licenses import detect_licenses
from metaaudit.model import Source
from metaaudit.repo_content import fetch_license_files, list_tags, match_version_tag

__all__ = ["CLAIM_TYPE", "TOOL", "run"]

CLAIM_TYPE = "license"
TOOL = "builtin-license-detector"


@dataclass(frozen=True)
class _Candidate:
    name: str
    url: str
    text: str
    kind: str  # "repository" | "release_artifact"


def _directories(ctx: CheckContext) -> list[str]:
    """Repository directories to look in, package directory first, then the root."""
    meta = ctx.metadata
    first = meta.repository_directory or (ctx.repo.ref.subpath if ctx.repo.ref else None)
    return [first, ""] if first else [""]


def _from_repository(ctx: CheckContext, sources: list[Source], notes: list[str]) -> list[_Candidate]:
    if ctx.repo.status != "ok":
        notes.append(f"repository {ctx.repo.status}")
        return []
    try:
        tags = ctx.cached("tags", lambda: list_tags(ctx.repo, ctx.http))
    except FetchError as exc:
        tags = None
        notes.append(f"tag listing failed: {exc}")
    ref: str | None = None
    if tags is not None:
        sources.append(Source(tags.source_url, "tag"))
        ref = match_version_tag(
            ctx.metadata.version, tags.tags, ctx.metadata.name, ctx.metadata.repository_directory
        )
        if ref is None:
            notes.append(f"no release tag found for {ctx.metadata.version}")
    ref = ref or ctx.repo.default_branch
    if not ref:
        notes.append("repository has no usable ref")
        return []
    for directory in _directories(ctx):
        try:
            fetched = fetch_license_files(ctx.repo, ref, ctx.http, subpath=directory)
        except FetchError as exc:
            notes.append(str(exc))
            continue
        if fetched.files:
            if fetched.listing_url:
                sources.append(Source(fetched.listing_url, "repository"))
            return [_Candidate(f.name, f.url, f.text, "repository") for f in fetched.files]
        notes.append(fetched.notes)
    return []


def _from_artifacts(ctx: CheckContext, sources: list[Source], notes: list[str]) -> list[_Candidate]:
    for artifact in ctx.metadata.artifacts:
        result = license_files_from_artifact(artifact, ctx.http)
        if result.files:
            sources.append(Source(artifact.url, "release_artifact"))
            return [_Candidate(f.name, f.url, f.text, "release_artifact") for f in result.files]
        if result.notes:
            notes.append(result.notes)
    return []


def run(ctx: CheckContext) -> CheckOutcome:
    meta = ctx.metadata
    sources: list[Source] = [ctx.registry_source]
    notes: list[str] = []
    declared_raw = meta.declared_license
    if not declared_raw:
        return CheckOutcome(None, None, "unavailable", 0.9, "registry metadata declares no license", tuple(sources))
    declared = spdx.declared_expression(declared_raw)
    if declared is None:
        return CheckOutcome(
            declared_raw,
            None,
            "unavailable",
            0.5,
            f"declared license {declared_raw!r} is not a recognizable SPDX expression",
            tuple(sources),
        )

    candidates = _from_repository(ctx, sources, notes)
    if not candidates:
        candidates = _from_artifacts(ctx, sources, notes)
    if not candidates:
        return CheckOutcome(
            declared_raw,
            None,
            "unavailable",
            0.7,
            "no LICENSE file could be read: " + "; ".join(notes),
            tuple(sources),
        )

    detected_ids: list[str] = []
    confidences: list[float] = []
    hits: list[dict[str, object]] = []
    for candidate in candidates:
        result = detect_licenses(candidate.text, backend=ctx.detector)
        if result.licenses:
            sources.append(Source(candidate.url, candidate.kind))
        for license_match in result.licenses:
            hits.append(
                {
                    "file": candidate.name,
                    "spdx_id": license_match.spdx_id,
                    "confidence": round(license_match.confidence, 2),
                }
            )
            if license_match.spdx_id not in detected_ids:
                detected_ids.append(license_match.spdx_id)
                confidences.append(license_match.confidence)
    if not detected_ids:
        names = ", ".join(candidate.name for candidate in candidates)
        return CheckOutcome(
            declared_raw,
            None,
            "unavailable",
            0.5,
            f"license file(s) {names} found but the {ctx.detector} detector did not recognize the text",
            tuple(sources),
            {"declared_expression": declared, "files": [c.name for c in candidates]},
        )

    matched = spdx.matches(declared, detected_ids)
    observed = ", ".join(sorted(detected_ids))
    confidence = round(min(confidences) * (1.0 if matched else 0.9), 2)
    file_names = ", ".join(candidate.name for candidate in candidates)
    if matched:
        note = f"declared {declared_raw!r} ({declared}) agrees with detected {observed} in {file_names}"
    else:
        note = f"declared {declared_raw!r} ({declared}) does not match detected {observed} in {file_names}"
    return CheckOutcome(
        declared_raw,
        observed,
        "match" if matched else "mismatch",
        confidence,
        note,
        tuple(sources),
        {
            "declared_expression": declared,
            "detected": hits,
            "files": [candidate.name for candidate in candidates],
            "detector": ctx.detector,
        },
        method_tool=TOOL if ctx.detector == "builtin" else f"{ctx.detector}-license-detector",
    )
