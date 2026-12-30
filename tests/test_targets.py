from __future__ import annotations

import pytest

from metaaudit.targets import TargetError, parse_target


def test_parse_simple_targets() -> None:
    target = parse_target("pypi:requests@2.32.3")
    assert (target.ecosystem, target.package, target.version) == ("pypi", "requests", "2.32.3")
    assert target.spec == "pypi:requests@2.32.3"


def test_parse_target_without_version() -> None:
    target = parse_target("npm:lodash")
    assert (target.ecosystem, target.package, target.version) == ("npm", "lodash", None)
    assert target.spec == "npm:lodash"


def test_parse_scoped_npm_target() -> None:
    target = parse_target("npm:@babel/core@7.24.0")
    assert (target.ecosystem, target.package, target.version) == ("npm", "@babel/core", "7.24.0")


def test_parse_scoped_npm_target_without_version() -> None:
    target = parse_target("npm:@babel/core")
    assert (target.package, target.version) == ("@babel/core", None)


@pytest.mark.parametrize(
    ("alias", "ecosystem"),
    [("pip:requests", "pypi"), ("cargo:serde", "crates"), ("crates.io:serde", "crates"), ("PYPI:requests", "pypi")],
)
def test_ecosystem_aliases(alias: str, ecosystem: str) -> None:
    assert parse_target(alias).ecosystem == ecosystem


@pytest.mark.parametrize("bad", ["requests", "gem:rails", "pypi:", "pypi:requests@", "npm:@scope"])
def test_invalid_targets_raise(bad: str) -> None:
    with pytest.raises(TargetError):
        parse_target(bad)
