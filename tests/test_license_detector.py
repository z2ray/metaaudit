from __future__ import annotations

import license_texts as texts
import pytest

from metaaudit.licenses import detect_licenses, is_license_filename


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (texts.MIT, ["MIT"]),
        (texts.APACHE_2, ["Apache-2.0"]),
        (texts.BSD_3, ["BSD-3-Clause"]),
        (texts.BSD_2, ["BSD-2-Clause"]),
        (texts.ISC, ["ISC"]),
        (texts.GPL_3, ["GPL-3.0-only"]),
        (texts.GPL_2, ["GPL-2.0-only"]),
        (texts.LGPL_2_1, ["LGPL-2.1-only"]),
        (texts.LGPL_3, ["LGPL-3.0-only"]),
        (texts.AGPL_3, ["AGPL-3.0-only"]),
        (texts.MPL_2, ["MPL-2.0"]),
        (texts.UNLICENSE, ["Unlicense"]),
        (texts.CC0, ["CC0-1.0"]),
    ],
)
def test_builtin_detector_identifies_common_licenses(text: str, expected: list[str]) -> None:
    result = detect_licenses(text)
    assert result.ids == tuple(expected)
    assert result.confidence >= 0.9


def test_builtin_detector_reports_nothing_for_unknown_text() -> None:
    result = detect_licenses(texts.PROPRIETARY)
    assert result.ids == ()
    assert result.confidence == 0.0


def test_builtin_detector_finds_two_licenses_in_one_dual_license_file() -> None:
    result = detect_licenses(texts.MIT + "\n\n" + texts.APACHE_2)
    assert set(result.ids) == {"MIT", "Apache-2.0"}


def test_builtin_detector_is_case_and_whitespace_insensitive() -> None:
    screaming = " ".join(texts.ISC.upper().split())
    assert detect_licenses(screaming).ids == ("ISC",)


def test_curly_quotes_in_isc_text_are_normalized() -> None:
    text = texts.ISC.replace('"AS IS"', "\u201cAS IS\u201d")
    assert detect_licenses(text).ids == ("ISC",)


def test_unknown_backend_is_rejected() -> None:
    with pytest.raises(ValueError):
        detect_licenses(texts.MIT, backend="magic")


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("LICENSE", True),
        ("LICENSE.txt", True),
        ("LICENCE.md", True),
        ("LICENSE-MIT", True),
        ("LICENSE-APACHE", True),
        ("COPYING", True),
        ("COPYING.LESSER", True),
        ("UNLICENSE", True),
        ("package/LICENSE", True),
        ("README.md", False),
        ("licenses.py", False),
        ("NOTICE", False),
    ],
)
def test_license_filename_detection(name: str, expected: bool) -> None:
    assert is_license_filename(name) is expected
