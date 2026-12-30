"""A small SPDX license expression parser, normalizer and matcher.

The parser covers the SPDX expression grammar that registries actually
publish: license ids (optionally ``+``), ``WITH`` exceptions, ``AND``/``OR``
operators and parentheses. It does not implement the SPDX license list; it
only needs to compare a *declared* expression against the set of licenses a
detector found in the LICENSE file, which is what :func:`matches` does.

If the optional ``license-expression`` package is installed (extra ``spdx``),
unknown ids are normalized through the official SPDX license list.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

__all__ = [
    "BinaryOp",
    "LicenseId",
    "SpdxParseError",
    "declared_expression",
    "evaluate",
    "matches",
    "parse",
    "render",
]


class SpdxParseError(ValueError):
    """Raised when text is not a valid SPDX license expression."""


@dataclass(frozen=True)
class LicenseId:
    """A single license, optionally with ``WITH <exception>``."""

    id: str
    exception: str | None = None


@dataclass(frozen=True)
class BinaryOp:
    """``AND`` or ``OR`` over two sub-expressions."""

    op: str
    left: Expr
    right: Expr


Expr = LicenseId | BinaryOp

_TOKEN_RE = re.compile(r"\(|\)|[^\s()]+")
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-]*\+?$")

# Free-text and legacy spellings mapped to canonical SPDX identifiers.
_ALIASES: dict[str, str] = {
    "mit": "MIT",
    "mit license": "MIT",
    "the mit license": "MIT",
    "mit/x11": "MIT",
    "apache-2.0": "Apache-2.0",
    "apache 2.0": "Apache-2.0",
    "apache 2": "Apache-2.0",
    "apache license 2.0": "Apache-2.0",
    "apache license, version 2.0": "Apache-2.0",
    "apache license version 2.0": "Apache-2.0",
    "apache software license": "Apache-2.0",
    "apache-2.0 license": "Apache-2.0",
    "asl 2.0": "Apache-2.0",
    "bsd-3-clause": "BSD-3-Clause",
    "bsd 3-clause": "BSD-3-Clause",
    "3-clause bsd": "BSD-3-Clause",
    "new bsd": "BSD-3-Clause",
    "modified bsd": "BSD-3-Clause",
    "bsd-3-clause license": "BSD-3-Clause",
    "bsd-2-clause": "BSD-2-Clause",
    "bsd 2-clause": "BSD-2-Clause",
    "2-clause bsd": "BSD-2-Clause",
    "simplified bsd": "BSD-2-Clause",
    "isc": "ISC",
    "isc license": "ISC",
    "gpl-2.0": "GPL-2.0-only",
    "gpl-2.0-only": "GPL-2.0-only",
    "gpl-2.0+": "GPL-2.0-or-later",
    "gpl-2.0-or-later": "GPL-2.0-or-later",
    "gplv2": "GPL-2.0-only",
    "gnu general public license v2 (gplv2)": "GPL-2.0-only",
    "gpl-3.0": "GPL-3.0-only",
    "gpl-3.0-only": "GPL-3.0-only",
    "gpl-3.0+": "GPL-3.0-or-later",
    "gpl-3.0-or-later": "GPL-3.0-or-later",
    "gplv3": "GPL-3.0-only",
    "gnu general public license v3 (gplv3)": "GPL-3.0-only",
    "lgpl-2.1": "LGPL-2.1-only",
    "lgpl-2.1-only": "LGPL-2.1-only",
    "lgpl-2.1-or-later": "LGPL-2.1-or-later",
    "lgpl-2.1+": "LGPL-2.1-or-later",
    "gnu lesser general public license v2.1 (lgplv2.1)": "LGPL-2.1-only",
    "lgpl-3.0": "LGPL-3.0-only",
    "lgpl-3.0-only": "LGPL-3.0-only",
    "lgpl-3.0-or-later": "LGPL-3.0-or-later",
    "gnu lesser general public license v3 (lgplv3)": "LGPL-3.0-only",
    "agpl-3.0": "AGPL-3.0-only",
    "agpl-3.0-only": "AGPL-3.0-only",
    "agpl-3.0-or-later": "AGPL-3.0-or-later",
    "gnu affero general public license v3": "AGPL-3.0-only",
    "mpl-2.0": "MPL-2.0",
    "mpl 2.0": "MPL-2.0",
    "mozilla public license 2.0": "MPL-2.0",
    "mozilla public license 2.0 (mpl 2.0)": "MPL-2.0",
    "unlicense": "Unlicense",
    "the unlicense": "Unlicense",
    "the unlicense (unlicense)": "Unlicense",
    "cc0-1.0": "CC0-1.0",
    "cc0": "CC0-1.0",
    "cc0 1.0 universal": "CC0-1.0",
    "zlib": "Zlib",
    "bsl-1.0": "BSL-1.0",
    "artistic-2.0": "Artistic-2.0",
    "epl-2.0": "EPL-2.0",
    "wtfpl": "WTFPL",
    "postgresql": "PostgreSQL",
    "python-2.0": "Python-2.0",
    "psf-2.0": "PSF-2.0",
    "0bsd": "0BSD",
}

_SPDX_LICENSING = None
_SPDX_LOOKUP_FAILED = False


def _optional_spdx_lookup(raw: str) -> str | None:
    """Normalize an id through ``license-expression`` when it is installed."""
    global _SPDX_LICENSING, _SPDX_LOOKUP_FAILED
    if _SPDX_LOOKUP_FAILED:
        return None
    if _SPDX_LICENSING is None:
        try:
            from license_expression import get_spdx_licensing
        except ImportError:  # pragma: no cover - depends on optional extra
            _SPDX_LOOKUP_FAILED = True
            return None
        _SPDX_LICENSING = get_spdx_licensing()
    try:
        symbol = _SPDX_LICENSING.license_symbol(raw.rstrip("+"), lexis=True)
    except Exception:  # noqa: BLE001 - any library error means "not an SPDX id"
        return None
    if symbol is None:
        return None
    rendered = str(symbol)
    return rendered + ("+" if raw.endswith("+") else "")


def _recognized_id(raw: str) -> str | None:
    """Canonical SPDX id for a token MetaAudit can vouch for, else None."""
    key = " ".join(raw.strip().lower().split())
    if key in _ALIASES:
        return _ALIASES[key]
    return _optional_spdx_lookup(raw)


def canonical_id(raw: str) -> str:
    """Return the canonical SPDX spelling of one license id."""
    recognized = _recognized_id(raw)
    if recognized is not None:
        return recognized
    if not _ID_RE.match(raw):
        raise SpdxParseError(f"not a license id: {raw!r}")
    return raw


class _Parser:
    def __init__(self, tokens: list[str]) -> None:
        self.tokens = tokens
        self.pos = 0

    def peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self) -> str:
        token = self.peek()
        if token is None:
            raise SpdxParseError("unexpected end of expression")
        self.pos += 1
        return token

    def parse(self) -> Expr:
        node = self.parse_or()
        if self.peek() is not None:
            raise SpdxParseError(f"unexpected token: {self.peek()!r}")
        return node

    def parse_or(self) -> Expr:
        node = self.parse_and()
        while self.peek() == "OR":
            self.take()
            node = BinaryOp("OR", node, self.parse_and())
        return node

    def parse_and(self) -> Expr:
        node = self.parse_atom()
        while self.peek() == "AND":
            self.take()
            node = BinaryOp("AND", node, self.parse_atom())
        return node

    def parse_atom(self) -> Expr:
        token = self.take()
        if token == "(":
            node = self.parse_or()
            if self.take() != ")":
                raise SpdxParseError("missing closing parenthesis")
            return node
        if token in {"AND", "OR", "WITH", ")"}:
            raise SpdxParseError(f"unexpected token: {token!r}")
        license_id = canonical_id(token)
        exception: str | None = None
        if self.peek() == "WITH":
            self.take()
            exception = canonical_id(self.take())
        return LicenseId(license_id, exception)


def _tokenize(expression: str) -> list[str]:
    text = re.sub(r"\s+(and|or|with)\s+", lambda m: f" {m.group(1).upper()} ", expression.strip())
    return _TOKEN_RE.findall(text)


def parse(expression: str) -> Expr:
    """Parse an SPDX license expression into an expression tree."""
    tokens = _tokenize(expression)
    if not tokens:
        raise SpdxParseError("empty expression")
    return _Parser(tokens).parse()


def render(node: Expr) -> str:
    if isinstance(node, LicenseId):
        suffix = f" WITH {node.exception}" if node.exception else ""
        return node.id + suffix
    left = render(node.left)
    right = render(node.right)
    if isinstance(node.left, BinaryOp) and node.left.op != node.op:
        left = f"({left})"
    if isinstance(node.right, BinaryOp) and node.right.op != node.op:
        right = f"({right})"
    return f"{left} {node.op} {right}"


def _base_and_or_later(license_id: str) -> tuple[str, bool]:
    """Split ``GPL-2.0-or-later`` / ``GPL-2.0+`` / ``GPL-2.0-only`` into a base id."""
    lowered = license_id.lower()
    if lowered.endswith("+"):
        return lowered[:-1], True
    if lowered.endswith("-or-later"):
        return lowered[: -len("-or-later")], True
    if lowered.endswith("-only"):
        return lowered[: -len("-only")], False
    return lowered, False


def ids_match(declared: str, observed: str) -> bool:
    """Compare two license ids on their base id, ignoring only/or-later nuance."""
    declared_base, _ = _base_and_or_later(declared)
    observed_base, _ = _base_and_or_later(observed)
    return declared_base == observed_base


def evaluate(node: Expr, observed: Iterable[str]) -> bool:
    """Evaluate an expression tree against the ids a detector observed."""
    seen = tuple(observed)
    if isinstance(node, LicenseId):
        return any(ids_match(node.id, obs) for obs in seen)
    if node.op == "AND":
        return evaluate(node.left, seen) and evaluate(node.right, seen)
    return evaluate(node.left, seen) or evaluate(node.right, seen)


def matches(declared: str, observed: Iterable[str]) -> bool:
    """True when ``declared`` (an SPDX expression) accepts the observed ids.

    ``MIT OR Apache-2.0`` matches when either license is observed;
    ``MIT AND Apache-2.0`` requires both.
    """
    return evaluate(parse(declared), observed)


def _split_dual(text: str) -> str | None:
    parts = [part.strip() for part in re.split(r"\s+or\s+|\s*/\s*", text, flags=re.IGNORECASE)]
    if len(parts) < 2:
        return None
    normalized = [_ALIASES.get(p.lower()) for p in parts]
    if all(normalized):
        return " OR ".join(n for n in normalized if n)
    return None


def _ids_recognized(node: Expr) -> bool:
    if isinstance(node, LicenseId):
        return _recognized_id(node.id) is not None
    return _ids_recognized(node.left) and _ids_recognized(node.right)


def declared_expression(text: str | None) -> str | None:
    """Normalize a registry's declared license text to an SPDX expression.

    Returns None when the text cannot be understood as a license expression, or
    when it names a license MetaAudit does not recognize (an ambiguous "BSD"
    must not turn into a mismatch).
    """
    if text is None:
        return None
    cleaned = " ".join(text.strip().split())
    if not cleaned:
        return None
    if "::" in cleaned and cleaned.lower().startswith("license ::"):
        cleaned = cleaned.split("::")[-1].strip()
    try:
        node = parse(cleaned)
        if _ids_recognized(node):
            return render(node)
    except SpdxParseError:
        pass
    alias = _ALIASES.get(cleaned.lower())
    if alias:
        return alias
    dual = _split_dual(cleaned)
    if dual:
        return dual
    return None
