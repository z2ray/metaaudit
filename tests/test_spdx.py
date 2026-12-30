from __future__ import annotations

import pytest

from metaaudit import spdx


@pytest.mark.parametrize(
    ("expression", "expected"),
    [
        ("MIT", "MIT"),
        ("mit", "MIT"),
        ("MIT OR Apache-2.0", "MIT OR Apache-2.0"),
        ("MIT or Apache-2.0", "MIT OR Apache-2.0"),
        ("(MIT OR Apache-2.0) AND BSD-3-Clause", "(MIT OR Apache-2.0) AND BSD-3-Clause"),
        ("Apache-2.0 WITH LLVM-exception", "Apache-2.0 WITH LLVM-exception"),
        ("GPL-2.0+", "GPL-2.0-or-later"),
        ("GPL-3.0", "GPL-3.0-only"),
    ],
)
def test_parse_and_render_round_trip(expression: str, expected: str) -> None:
    assert spdx.render(spdx.parse(expression)) == expected


@pytest.mark.parametrize("expression", ["", "MIT OR", "MIT Apache-2.0", "(MIT", "OR MIT"])
def test_invalid_expressions_raise(expression: str) -> None:
    with pytest.raises(spdx.SpdxParseError):
        spdx.parse(expression)


def test_or_expression_matches_either_license() -> None:
    assert spdx.matches("MIT OR Apache-2.0", ["Apache-2.0"])
    assert spdx.matches("MIT OR Apache-2.0", ["MIT"])
    assert spdx.matches("MIT OR Apache-2.0", ["MIT", "Apache-2.0"])
    assert not spdx.matches("MIT OR Apache-2.0", ["GPL-3.0-only"])


def test_and_expression_requires_both_licenses() -> None:
    assert spdx.matches("MIT AND Apache-2.0", ["MIT", "Apache-2.0"])
    assert not spdx.matches("MIT AND Apache-2.0", ["MIT"])


def test_precedence_and_parentheses() -> None:
    assert spdx.matches("MIT OR Apache-2.0 AND BSD-3-Clause", ["MIT"])
    assert not spdx.matches("MIT OR Apache-2.0 AND BSD-3-Clause", ["Apache-2.0"])
    assert spdx.matches("(MIT OR Apache-2.0) AND BSD-3-Clause", ["Apache-2.0", "BSD-3-Clause"])


def test_or_later_and_only_match_on_base_id() -> None:
    assert spdx.matches("GPL-2.0-or-later", ["GPL-2.0-only"])
    assert spdx.matches("GPL-2.0-only", ["GPL-2.0-or-later"])
    assert not spdx.matches("GPL-2.0-only", ["GPL-3.0-only"])


@pytest.mark.parametrize(
    ("declared", "expected"),
    [
        ("MIT", "MIT"),
        ("MIT License", "MIT"),
        ("The MIT License (MIT)", None),
        ("Apache 2.0", "Apache-2.0"),
        ("Apache License, Version 2.0", "Apache-2.0"),
        ("License :: OSI Approved :: Apache Software License", "Apache-2.0"),
        ("License :: OSI Approved :: MIT License", "MIT"),
        ("License :: OSI Approved :: GNU General Public License v3 (GPLv3)", "GPL-3.0-only"),
        ("BSD-3-Clause", "BSD-3-Clause"),
        ("BSD", None),
        ("MIT/Apache-2.0", "MIT OR Apache-2.0"),
        ("MIT OR Apache-2.0", "MIT OR Apache-2.0"),
        ("SEE LICENSE IN LICENSE.txt", None),
        ("", None),
        (None, None),
    ],
)
def test_declared_expression_normalization(declared: str | None, expected: str | None) -> None:
    assert spdx.declared_expression(declared) == expected
