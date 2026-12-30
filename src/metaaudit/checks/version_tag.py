"""The version_tag check: the repository has a tag for the published version."""

from __future__ import annotations

from metaaudit.checks.base import CheckContext, CheckOutcome
from metaaudit.http import FetchError
from metaaudit.model import Source
from metaaudit.repo_content import list_tags, match_version_tag

__all__ = ["CLAIM_TYPE", "TOOL", "run"]

CLAIM_TYPE = "version_tag"
TOOL = "repository-tags"


def run(ctx: CheckContext) -> CheckOutcome:
    meta = ctx.metadata
    resolved = ctx.repo
    sources: list[Source] = [ctx.registry_source]
    if resolved.status != "ok" or resolved.ref is None:
        return CheckOutcome(
            meta.version,
            None,
            "unavailable",
            0.9,
            f"cannot list release tags: repository is {resolved.status}",
            tuple(sources),
        )
    tool = f"{resolved.ref.host}-api"
    repo_source = Source(resolved.source_url or resolved.canonical_url or resolved.ref.web_url, "repository")
    try:
        tags = ctx.cached("tags", lambda: list_tags(resolved, ctx.http))
    except FetchError as exc:
        return CheckOutcome(
            meta.version,
            None,
            "unavailable",
            0.0,
            f"tag listing failed: {exc}",
            tuple(sources) + (repo_source,),
            method_tool=tool,
        )
    sources.append(Source(tags.source_url, "tag"))
    tool = tags.method
    matched = match_version_tag(meta.version, tags.tags, meta.name, meta.repository_directory)
    if matched is not None:
        note = f"tag {matched!r} exists in {resolved.canonical_url}"
        confidence = 0.8 if tags.truncated else 1.0
        return CheckOutcome(
            meta.version,
            matched,
            "match",
            confidence,
            note,
            tuple(sources),
            {
                "tag": matched,
                "tag_url": f"{resolved.canonical_url}/releases/tag/{matched}",
                "tags_listed": len(tags.tags),
                "truncated": tags.truncated,
            },
            method_tool=tool,
        )
    sample = ", ".join(tags.tags[:5]) if tags.tags else "none"
    note = f"no tag matches version {meta.version} among {len(tags.tags)} tags (newest: {sample})"
    return CheckOutcome(
        meta.version,
        None,
        "mismatch",
        0.6 if tags.truncated else 0.85,
        note,
        tuple(sources),
        {"tags_listed": len(tags.tags), "truncated": tags.truncated},
        method_tool=tool,
    )
