"""Parsing of package targets such as ``pypi:requests@2.32.3`` or ``npm:lodash``."""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["Target", "TargetError", "parse_target", "ECOSYSTEM_ALIASES"]


class TargetError(ValueError):
    """Raised when a target string cannot be parsed."""


ECOSYSTEM_ALIASES: dict[str, str] = {
    "pypi": "pypi",
    "pip": "pypi",
    "npm": "npm",
    "crates": "crates",
    "crates.io": "crates",
    "cargo": "crates",
}


@dataclass(frozen=True)
class Target:
    ecosystem: str
    package: str
    version: str | None = None

    @property
    def spec(self) -> str:
        base = f"{self.ecosystem}:{self.package}"
        return f"{base}@{self.version}" if self.version else base

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.spec


def parse_target(text: str) -> Target:
    """Parse ``<ecosystem>:<package>[@<version>]``.

    Scoped npm packages keep their ``@scope/`` prefix: ``npm:@babel/core@7.24.0``.
    """
    raw = text.strip()
    if ":" not in raw:
        raise TargetError(f"target must look like <ecosystem>:<package>[@<version>]: {text!r}")
    ecosystem_raw, rest = raw.split(":", 1)
    ecosystem = ECOSYSTEM_ALIASES.get(ecosystem_raw.strip().lower())
    if ecosystem is None:
        known = ", ".join(sorted(set(ECOSYSTEM_ALIASES.values())))
        raise TargetError(f"unknown ecosystem {ecosystem_raw!r} in {text!r} (known: {known})")
    rest = rest.strip()
    if not rest:
        raise TargetError(f"missing package name in {text!r}")
    if rest.startswith("@"):
        # Scoped npm package: the version separator is the next '@' after the scope.
        separator = rest.find("@", 1)
    else:
        separator = rest.find("@")
    if separator == -1:
        package, version = rest, None
    else:
        package, version = rest[:separator], rest[separator + 1 :]
        if not version or "/" in version:
            raise TargetError(f"invalid version in {text!r}")
    if not package or package.startswith("@") and "/" not in package:
        raise TargetError(f"invalid package name in {text!r}")
    return Target(ecosystem=ecosystem, package=package, version=version)
