"""Command line interface: ``metaaudit audit``, ``metaaudit sbom``, ``metaaudit bundle fetch``, ``metaaudit checks``."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from metaaudit import __version__
from metaaudit.audit import run_audit
from metaaudit.bundle import fetch_bundle, open_bundle
from metaaudit.checks import CHECKS, resolve_checks
from metaaudit.emitters import SPECS, emit_sbom
from metaaudit.http import HttpClient, default_cache_dir
from metaaudit.model import EvidenceRecord
from metaaudit.store import ResponseStore
from metaaudit.targets import Target, TargetError, parse_target

EXIT_OK = 0
EXIT_MISMATCH = 1
EXIT_ERROR = 2

_TABLE_LIMIT = 48


class CliError(RuntimeError):
    """A problem with the command line or its inputs (exit code 2)."""


def _add_target_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "targets",
        nargs="*",
        metavar="TARGET",
        help="package target: pypi:requests@2.32.3, npm:lodash, crates:serde@1.0.219",
    )
    parser.add_argument("--input", metavar="FILE", help="file with one target per line (# comments allowed)")
    parser.add_argument(
        "--checks",
        metavar="LIST",
        help="comma-separated checks to run (default: all; see `metaaudit checks`)",
    )
    parser.add_argument(
        "--license-detector",
        choices=("builtin", "scancode"),
        default="builtin",
        help="license detection backend (default: builtin; scancode needs the optional extra)",
    )
    parser.add_argument("--timeout", type=float, default=30.0, metavar="SECONDS", help="HTTP timeout (default: 30)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="metaaudit",
        description="Evidence-first auditor of package registry metadata (PyPI, npm, crates.io).",
    )
    parser.add_argument("--version", action="version", version=f"metaaudit {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    audit_parser = subparsers.add_parser("audit", help="audit targets and emit evidence records")
    _add_target_options(audit_parser)
    audit_parser.add_argument(
        "--format", choices=("jsonl", "json", "table"), default="jsonl", help="output format (default: jsonl)"
    )
    audit_parser.add_argument(
        "--offline", metavar="BUNDLE_DIR", help="read responses from a bundle instead of the network"
    )
    audit_parser.add_argument(
        "--cache-dir", metavar="DIR", help="HTTP cache directory (default: platform cache directory)"
    )
    audit_parser.add_argument("--no-cache", action="store_true", help="do not read or write the HTTP cache")
    audit_parser.set_defaults(handler=_cmd_audit)

    bundle_parser = subparsers.add_parser("bundle", help="offline bundles")
    bundle_sub = bundle_parser.add_subparsers(dest="bundle_command", required=True)
    fetch_parser = bundle_sub.add_parser("fetch", help="fetch all responses for targets and write a bundle directory")
    _add_target_options(fetch_parser)
    fetch_parser.add_argument("-o", "--output", required=True, metavar="DIR", help="bundle directory to write")
    fetch_parser.set_defaults(handler=_cmd_bundle_fetch)

    checks_parser = subparsers.add_parser("checks", help="list available checks")
    checks_parser.set_defaults(handler=_cmd_checks)

    sbom_parser = subparsers.add_parser("sbom", help="audit targets and emit a CycloneDX or SPDX SBOM")
    _add_target_options(sbom_parser)
    sbom_parser.add_argument(
        "--spec",
        choices=SPECS,
        default="cyclonedx-1.6",
        help="SBOM specification (default: cyclonedx-1.6)",
    )
    sbom_parser.add_argument("-o", "--out", metavar="FILE", help="write the SBOM to FILE (default: stdout)")
    sbom_parser.add_argument(
        "--offline", metavar="BUNDLE_DIR", help="read responses from a bundle instead of the network"
    )
    sbom_parser.add_argument(
        "--cache-dir", metavar="DIR", help="HTTP cache directory (default: platform cache directory)"
    )
    sbom_parser.add_argument("--no-cache", action="store_true", help="do not read or write the HTTP cache")
    sbom_parser.set_defaults(handler=_cmd_sbom)
    return parser


def _collect_targets(args: argparse.Namespace) -> list[Target]:
    specs = list(args.targets)
    if args.input:
        try:
            content = Path(args.input).read_text(encoding="utf-8")
        except OSError as exc:
            raise CliError(f"cannot read {args.input}: {exc}") from exc
        for line in content.splitlines():
            stripped = line.split("#", 1)[0].strip()
            if stripped:
                specs.append(stripped)
    targets: list[Target] = []
    for spec in specs:
        try:
            targets.append(parse_target(spec))
        except TargetError as exc:
            raise CliError(str(exc)) from exc
    return targets


def _select_checks(raw: str | None):
    names = [name.strip() for name in raw.split(",") if name.strip()] if raw else None
    try:
        return resolve_checks(names)
    except ValueError as exc:
        raise CliError(str(exc)) from exc


def _clip(text: str, limit: int = _TABLE_LIMIT) -> str:
    flat = " ".join(text.split())
    return flat if len(flat) <= limit else flat[: limit - 1] + "\u2026"


def format_table(records: Sequence[EvidenceRecord]) -> str:
    headers = ("claim_id", "state", "claimed", "observed")
    rows = [
        [record.claim_id, record.state, _clip(record.claimed_value or "-"), _clip(record.observed_value or "-")]
        for record in records
    ]
    widths = [max([len(headers[i])] + [len(row[i]) for row in rows]) for i in range(len(headers))]
    lines = ["  ".join(headers[i].ljust(widths[i]) for i in range(len(headers))).rstrip()]
    lines.append("  ".join("-" * widths[i] for i in range(len(headers))))
    for row in rows:
        lines.append("  ".join(row[i].ljust(widths[i]) for i in range(len(headers))).rstrip())
    return "\n".join(lines) + "\n"


def format_records(records: Sequence[EvidenceRecord], fmt: str) -> str:
    if fmt == "jsonl":
        return "".join(json.dumps(record.to_dict(), ensure_ascii=False) + "\n" for record in records)
    if fmt == "json":
        return json.dumps([record.to_dict() for record in records], indent=2, ensure_ascii=False) + "\n"
    return format_table(records)


def _exit_code(records: Sequence[EvidenceRecord], errors: Sequence[str]) -> int:
    if errors:
        return EXIT_ERROR
    if any(record.state == "mismatch" for record in records):
        return EXIT_MISMATCH
    return EXIT_OK


def _summary(records: Sequence[EvidenceRecord]) -> str:
    counts = {"match": 0, "mismatch": 0, "unavailable": 0}
    for record in records:
        counts[record.state] = counts.get(record.state, 0) + 1
    return (
        f"{len(records)} claims checked: {counts['match']} match, "
        f"{counts['mismatch']} mismatch, {counts['unavailable']} unavailable"
    )


def _cmd_audit(args: argparse.Namespace) -> int:
    targets = _collect_targets(args)
    if not targets:
        raise CliError("no targets given: pass e.g. pypi:requests@2.32.3 or --input targets.txt")
    checks = _select_checks(args.checks)
    offline: ResponseStore | None = None
    if args.offline:
        try:
            offline = open_bundle(Path(args.offline))
        except (FileNotFoundError, ValueError) as exc:
            raise CliError(str(exc)) from exc
    cache: ResponseStore | None = None
    if offline is None and not args.no_cache:
        try:
            cache = ResponseStore.open(Path(args.cache_dir) if args.cache_dir else default_cache_dir(), create=True)
        except (OSError, ValueError) as exc:
            raise CliError(f"cannot use cache directory: {exc}") from exc
    http = HttpClient(timeout=args.timeout, cache=cache, offline=offline)
    records, errors = run_audit(targets, checks, http=http, detector=args.license_detector)
    sys.stdout.write(format_records(records, args.format))
    for error in errors:
        print(f"metaaudit: error: {error.target}: {error.message}", file=sys.stderr)
    if records:
        print(_summary(records), file=sys.stderr)
    return _exit_code(records, [error.target for error in errors])


def _cmd_bundle_fetch(args: argparse.Namespace) -> int:
    targets = _collect_targets(args)
    if not targets:
        raise CliError("no targets given: pass e.g. pypi:requests@2.32.3 or --input targets.txt")
    checks = _select_checks(args.checks)
    result = fetch_bundle(
        Path(args.output), targets, checks, detector=args.license_detector, timeout=args.timeout
    )
    for error in result.errors:
        print(f"metaaudit: error: {error.target}: {error.message}", file=sys.stderr)
    print(
        f"wrote bundle {result.path} ({result.responses} responses for {len(targets)} target(s))",
        file=sys.stderr,
    )
    if result.records:
        print(_summary(result.records), file=sys.stderr)
    return _exit_code(result.records, [error.target for error in result.errors])


def _cmd_sbom(args: argparse.Namespace) -> int:
    targets = _collect_targets(args)
    if not targets:
        raise CliError("no targets given: pass e.g. pypi:requests@2.32.3 or --input targets.txt")
    checks = _select_checks(args.checks)
    offline: ResponseStore | None = None
    if args.offline:
        try:
            offline = open_bundle(Path(args.offline))
        except (FileNotFoundError, ValueError) as exc:
            raise CliError(str(exc)) from exc
    cache: ResponseStore | None = None
    if offline is None and not args.no_cache:
        try:
            cache = ResponseStore.open(Path(args.cache_dir) if args.cache_dir else default_cache_dir(), create=True)
        except (OSError, ValueError) as exc:
            raise CliError(f"cannot use cache directory: {exc}") from exc
    http = HttpClient(timeout=args.timeout, cache=cache, offline=offline)
    records, errors = run_audit(targets, checks, http=http, detector=args.license_detector)
    for error in errors:
        print(f"metaaudit: error: {error.target}: {error.message}", file=sys.stderr)
    if errors and not records:
        return EXIT_ERROR
    document = emit_sbom(records, args.spec)
    rendered = json.dumps(document, indent=2, ensure_ascii=False) + "\n"
    if args.out:
        try:
            Path(args.out).write_text(rendered, encoding="utf-8", newline="\n")
        except OSError as exc:
            raise CliError(f"cannot write {args.out}: {exc}") from exc
        print(f"wrote {args.spec} SBOM to {args.out}", file=sys.stderr)
    else:
        sys.stdout.write(rendered)
    if records:
        print(_summary(records), file=sys.stderr)
    return _exit_code(records, [error.target for error in errors])


def _cmd_checks(args: argparse.Namespace) -> int:
    width = max(len(name) for name in CHECKS)
    for name, check in CHECKS.items():
        print(f"{name.ljust(width)}  {check.description}")
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.handler(args))
    except CliError as exc:
        print(f"metaaudit: error: {exc}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
