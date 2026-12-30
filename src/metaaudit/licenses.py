"""License detection on LICENSE file text.

The built-in detector matches distinctive phrases of the most common
licenses. It is deliberately conservative: when no signature matches it
reports nothing, and the license check then records ``unavailable`` (never
a mismatch, because an unrecognized file is not evidence of a wrong claim).

A ScanCode backend can be selected with ``backend="scancode"`` when the
optional ``scancode`` extra is installed.
"""

from __future__ import annotations

import re
import tempfile
from dataclasses import dataclass
from pathlib import Path

__all__ = [
    "DetectedLicense",
    "DetectionResult",
    "ScannerUnavailable",
    "detect_licenses",
    "is_license_filename",
    "MAX_LICENSE_BYTES",
]

MAX_LICENSE_BYTES = 256 * 1024

_LICENSE_NAME_RE = re.compile(r"^(?:licen[cs]es?|copying|unlicense)(?:[-._].*)?$", re.IGNORECASE)
_CODE_EXTENSIONS = {
    "py", "pyi", "js", "mjs", "cjs", "ts", "tsx", "jsx", "go", "rs", "java", "kt", "rb", "c", "h", "cc",
    "cpp", "hpp", "cs", "php", "sh", "ps1", "json", "toml", "yaml", "yml", "cfg", "ini", "xml", "html",
    "css", "sql", "lock",
}


def is_license_filename(name: str) -> bool:
    """True for names that conventionally hold license text."""
    base = name.rsplit("/", 1)[-1]
    if not _LICENSE_NAME_RE.match(base):
        return False
    if "." in base:
        extension = base.rsplit(".", 1)[1].lower()
        if extension in _CODE_EXTENSIONS:
            return False
    return True


@dataclass(frozen=True)
class DetectedLicense:
    spdx_id: str
    confidence: float
    evidence: str


@dataclass(frozen=True)
class DetectionResult:
    licenses: tuple[DetectedLicense, ...]
    backend: str

    @property
    def ids(self) -> tuple[str, ...]:
        return tuple(license.spdx_id for license in self.licenses)

    @property
    def confidence(self) -> float:
        """Lowest per-license confidence, 0.0 when nothing was detected."""
        if not self.licenses:
            return 0.0
        return min(license.confidence for license in self.licenses)


class ScannerUnavailable(RuntimeError):
    """The requested detection backend is not installed."""


@dataclass(frozen=True)
class _Rule:
    spdx_id: str
    groups: tuple[tuple[str, ...], ...]
    confidence: float
    excludes: tuple[str, ...] = ()


_RULES: tuple[_Rule, ...] = (
    _Rule(
        "MIT",
        (("permission is hereby granted, free of charge",), ("to deal in the software without restriction",)),
        0.95,
    ),
    _Rule(
        "Apache-2.0",
        (("apache license",), ("version 2.0",)),
        0.95,
    ),
    _Rule(
        "BSD-3-Clause",
        (
            ("redistribution and use in source and binary forms",),
            ("neither the name of",),
        ),
        0.95,
    ),
    _Rule(
        "BSD-2-Clause",
        (
            ("redistribution and use in source and binary forms",),
            ("redistributions in binary form must reproduce",),
        ),
        0.9,
        excludes=("neither the name of",),
    ),
    _Rule(
        "ISC",
        (
            ("permission to use, copy, modify, and/or distribute this software",),
            ('provided "as is"',),
        ),
        0.95,
    ),
    _Rule(
        "AGPL-3.0-only",
        (("gnu affero general public license",), ("version 3",)),
        0.95,
    ),
    _Rule(
        "LGPL-2.1-only",
        (("gnu lesser general public license",), ("version 2.1",)),
        0.95,
    ),
    _Rule(
        "LGPL-3.0-only",
        (("gnu lesser general public license",), ("version 3",)),
        0.95,
    ),
    _Rule(
        "GPL-3.0-only",
        (("gnu general public license",), ("version 3",)),
        0.95,
        excludes=("gnu lesser general public license", "gnu affero general public license"),
    ),
    _Rule(
        "GPL-2.0-only",
        (("gnu general public license",), ("version 2",)),
        0.95,
        excludes=("gnu lesser general public license", "gnu affero general public license"),
    ),
    _Rule(
        "MPL-2.0",
        (("mozilla public license",), ("2.0",)),
        0.9,
    ),
    _Rule(
        "Unlicense",
        (("this is free and unencumbered software released into the public domain",),),
        0.95,
    ),
    _Rule(
        "CC0-1.0",
        (("cc0 1.0 universal",),),
        0.95,
    ),
)


def _normalize(text: str) -> str:
    text = text.lower()
    for fancy, plain in (("\u201c", '"'), ("\u201d", '"'), ("\u201e", '"'), ("\u2019", "'"), ("\u2018", "'")):
        text = text.replace(fancy, plain)
    return re.sub(r"\s+", " ", text)


def _match_rule(rule: _Rule, text: str) -> str | None:
    if any(phrase in text for phrase in rule.excludes):
        return None
    hits: list[str] = []
    for alternatives in rule.groups:
        found = next((phrase for phrase in alternatives if phrase in text), None)
        if found is None:
            return None
        hits.append(found)
    return "; ".join(hits)


def _detect_builtin(text: str) -> DetectionResult:
    normalized = _normalize(text)
    found: list[DetectedLicense] = []
    for rule in _RULES:
        evidence = _match_rule(rule, normalized)
        if evidence:
            found.append(DetectedLicense(rule.spdx_id, rule.confidence, evidence))
    return DetectionResult(tuple(found), "builtin")


def _detect_scancode(text: str) -> DetectionResult:
    try:
        from scancode.api import get_licenses
    except ImportError as exc:  # pragma: no cover - depends on optional extra
        raise ScannerUnavailable(
            "the scancode backend requires the 'scancode' extra: pip install 'metaaudit[scancode]'"
        ) from exc
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "LICENSE"
        path.write_text(text, encoding="utf-8", errors="replace")
        result = get_licenses(location=str(path), license_score=0, license_text=True)
    detected: list[DetectedLicense] = []
    for match in result.get("licenses", []):
        spdx_id = match.get("spdx_license_key") or match.get("key")
        if not spdx_id:
            continue
        score = float(match.get("score", 0)) / 100.0
        matched_rule = match.get("matched_rule") or {}
        evidence = matched_rule.get("identifier") or match.get("matched_text", "")[:80]
        detected.append(DetectedLicense(str(spdx_id), max(0.0, min(1.0, score)), str(evidence)))
    return DetectionResult(tuple(detected), "scancode")


def detect_licenses(text: str, *, backend: str = "builtin") -> DetectionResult:
    """Detect licenses in ``text`` using the requested backend."""
    if backend == "builtin":
        return _detect_builtin(text)
    if backend == "scancode":
        return _detect_scancode(text)
    raise ValueError(f"unknown license detection backend: {backend!r}")
