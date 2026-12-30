"""The repository check: the declared repository URL resolves to a real repository."""

from __future__ import annotations

from metaaudit.checks.base import CheckContext, CheckOutcome
from metaaudit.model import Source

__all__ = ["CLAIM_TYPE", "TOOL", "run"]

CLAIM_TYPE = "repository"
TOOL = "repository-resolver"


def run(ctx: CheckContext) -> CheckOutcome:
    meta = ctx.metadata
    resolved = ctx.repo
    sources: list[Source] = [ctx.registry_source]
    if resolved.status == "no_repository":
        return CheckOutcome(None, None, "unavailable", 0.9, resolved.notes, tuple(sources))
    if resolved.status == "unsupported_host":
        return CheckOutcome(meta.repository_url, None, "unavailable", 0.9, resolved.notes, tuple(sources))
    if resolved.source_url:
        sources.append(Source(resolved.source_url, "repository"))
    tool = resolved.method or TOOL
    if resolved.status == "ok":
        notes = f"repository exists at {resolved.canonical_url}"
        if resolved.renamed_from:
            notes = f"declared URL redirects to {resolved.canonical_url} (renamed from {resolved.renamed_from})"
        if resolved.archived:
            notes += "; repository is archived"
        if resolved.method == "git-ls-remote":
            notes = resolved.notes
        return CheckOutcome(
            meta.repository_url,
            resolved.canonical_url,
            "match",
            0.85 if resolved.renamed_from else (0.8 if resolved.method == "git-ls-remote" else 1.0),
            notes,
            tuple(sources),
            {"archived": resolved.archived, "default_branch": resolved.default_branch},
            method_tool=tool,
        )
    if resolved.status == "not_found":
        return CheckOutcome(
            meta.repository_url,
            None,
            "mismatch",
            0.95,
            resolved.notes,
            tuple(sources),
            {"http_status": 404},
            method_tool=tool,
        )
    return CheckOutcome(meta.repository_url, None, "unavailable", 0.0, resolved.notes, tuple(sources), method_tool=tool)
