"""Package URLs (purl) for the ecosystems MetaAudit supports."""

from __future__ import annotations

from urllib.parse import quote

__all__ = ["purl_for"]

_PURL_TYPES = {"pypi": "pypi", "npm": "npm", "crates": "cargo"}


def _encode(segment: str, *, safe: str = "") -> str:
    return quote(segment, safe=safe)


def purl_for(ecosystem: str, package: str, version: str) -> str:
    """Return the canonical purl for a package version.

    PyPI names are PEP 503 normalized (lowercase, runs of ``-_.`` -> ``-``);
    npm scopes become the namespace with ``@`` percent-encoded; crates use the
    ``cargo`` purl type.
    """
    purl_type = _PURL_TYPES.get(ecosystem)
    if purl_type is None:
        raise ValueError(f"no purl type for ecosystem {ecosystem!r}")
    namespace = ""
    name = package
    if ecosystem == "pypi":
        name = "-".join(part for part in package.lower().replace("_", "-").replace(".", "-").split("-") if part)
    elif ecosystem == "npm" and package.startswith("@") and "/" in package:
        scope, name = package.split("/", 1)
        namespace = _encode(scope) + "/"
    return f"pkg:{purl_type}/{namespace}{_encode(name)}@{_encode(version)}"
