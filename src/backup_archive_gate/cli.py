"""Read-only Backup Archive Gate command-line interface."""
from __future__ import annotations

import argparse
from pathlib import Path
import sys
import json

from . import __version__
from .common import Budget, GateError, Limits, canonical_path, digest_stream, limit, open_regular, unsupported
from .manifest import compare_files, manifest_bytes, read_manifest
from .tar_scan import scan_tar
from .zip_scan import scan_zip


class SafeParser(argparse.ArgumentParser):
    def __init__(self, *args, **kw):
        kw["allow_abbrev"] = False
        super().__init__(*args, **kw)

    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(2, "ARGUMENT_ERROR: Invalid arguments. Use --help for supported syntax.\n")


def positive(value: str) -> int:
    try:
        i = int(value, 10)
        if not 0 < i <= (1 << 63) - 1:
            raise ValueError()
        return i
    except ValueError:
        raise argparse.ArgumentTypeError("Expected a positive bounded integer.") from None


def entry_limit(value: str) -> int:
    i = positive(value)
    if i > 50_000:
        raise argparse.ArgumentTypeError("At most 50,000 entries can be admitted.")
    return i


def add_limits(parser):
    defaults = Limits()
    parser.add_argument("--max-archive-bytes", type=positive, default=defaults.max_archive_bytes)
    parser.add_argument("--max-expanded-bytes", type=positive, default=defaults.max_expanded_bytes)
    parser.add_argument("--max-member-bytes", type=positive, default=defaults.max_member_bytes)
    parser.add_argument("--max-entries", type=entry_limit, default=defaults.max_entries)
    parser.add_argument("--max-ratio", type=positive, default=defaults.max_ratio)
    parser.add_argument("--max-seconds", type=positive, default=defaults.max_seconds)


def parser():
    p = SafeParser(prog="backup-archive-gate", description="Offline, read-only archive integrity and path preflight.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="action", required=True)
    check = sub.add_parser("check", help="Verify an archive against a trusted external SHA-256 manifest.")
    check.add_argument("archive", type=Path, help="Explicit .tar/.tar.gz/.tgz/.zip archive.")
    check.add_argument("--manifest", type=Path, required=True, help="Trusted external manifest JSON.")
    check.add_argument("--expect", action="append", default=[], help="Require an additional exact regular-file path (repeatable).")
    check.add_argument("--json", action="store_true", help="Print the machine-readable verification report.")
    add_limits(check)
    inventory = sub.add_parser("manifest", help="Print a baseline for a known-good archive; not an integrity proof.")
    inventory.add_argument("archive", type=Path, help="Explicit .tar/.tar.gz/.tgz/.zip archive.")
    add_limits(inventory)
    return p


def _report():
    return {"schema_version": 1, "status": "INCOMPLETE", "format": None,
            "archive_bytes": None, "archive_sha256": None, "files_checked": 0,
            "directories_checked": 0, "file_bytes_checked": 0,
            "checks": {"archive_sha256": "not_checked", "structure": "not_checked",
                       "manifest": "not_checked", "expected_files": "not_checked"},
            "issues": []}


def _format(path: Path):
    name = path.name.casefold()
    if name.endswith((".tar.gz", ".tgz")):
        return "tar.gz"
    if name.endswith(".tar"):
        return "tar"
    if name.endswith(".zip"):
        return "zip"
    raise unsupported("Choose an explicit .tar, .tar.gz, .tgz, or .zip file.")


def _scan(stream, fmt, budget):
    if fmt == "zip":
        return scan_zip(stream, budget)
    return scan_tar(stream, budget, compressed=fmt == "tar.gz")


def _limits(args):
    return Limits(args.max_archive_bytes, args.max_expanded_bytes, args.max_member_bytes,
                  args.max_entries, args.max_ratio, args.max_seconds)


def _print_report(report, json_mode: bool):
    if json_mode:
        print(json.dumps(report, ensure_ascii=True, indent=2))
        return
    print(report["status"] + ": Backup Archive Gate")
    if report["archive_sha256"] is not None:
        print("Archive SHA-256: " + report["archive_sha256"])
    print(f"Regular files checked: {report['files_checked']}; directories: {report['directories_checked']}; file bytes: {report['file_bytes_checked']}")
    for name, state in report["checks"].items():
        print(f"  {name}: {state}")
    for issue in report["issues"]:
        print(f"  {issue['code']}: {issue['message']}")
    print("This is not a functional restore, application, or database test.")


def _check(args, report) -> int:
    limits = _limits(args)
    try:
        required = []
        for name in args.expect:
            if len(required) >= limits.max_entries:
                raise limit("Too many expected file paths.")
            try:
                path = canonical_path(name, directory=False)
            except GateError:
                raise GateError("ARGUMENT_ERROR", "An expected regular-file path is invalid.", exit_code=2) from None
            if path != name:
                raise GateError("ARGUMENT_ERROR", "Expected paths must use canonical relative member spelling.", exit_code=2)
            required.append(path)
        with open_regular(args.archive) as (stream, size):
            report["archive_bytes"] = size
            if size > limits.max_archive_bytes:
                raise limit("Input archive exceeds the configured byte limit.")
            budget = Budget(limits, size)
            fmt = _format(args.archive)
            report["format"] = fmt
            baseline = read_manifest(args.manifest)
            budget.tick()
            if size != baseline.archive_bytes:
                report["checks"]["archive_sha256"] = "mismatch"
                raise GateError("ARCHIVE_SIZE_MISMATCH", "Archive length differs from the trusted external manifest.")
            actual_sha = digest_stream(stream, size, budget)
            report["archive_sha256"] = actual_sha
            if actual_sha != baseline.archive_sha256:
                report["checks"]["archive_sha256"] = "mismatch"
                raise GateError("ARCHIVE_HASH_MISMATCH", "Archive SHA-256 does not match the external manifest.")
            report["checks"]["archive_sha256"] = "match"
            found = _scan(stream, fmt, budget)
            report["checks"]["structure"] = "checked"
            report["files_checked"] = len(found.files)
            report["directories_checked"] = found.directories
            report["file_bytes_checked"] = found.file_bytes
            try:
                compare_files(found.files, baseline.files)
            except GateError:
                report["checks"]["manifest"] = "mismatch"
                raise
            report["checks"]["manifest"] = "match"
            if any(path not in found.files for path in required):
                report["checks"]["expected_files"] = "missing"
                raise GateError("EXPECTED_FILE_MISSING", "An explicitly required regular file is absent.")
            report["checks"]["expected_files"] = "match" if required else "not_requested"
            budget.tick()
        # A stable descriptor/path check must also succeed before PASS.
        report["status"] = "PASS"
        return 0
    except GateError as error:
        report["status"] = "FAIL" if error.exit_code == 1 else "INCOMPLETE"
        report["issues"].append({"code": error.code, "message": error.message})
        return error.exit_code


def _make_manifest(args) -> int:
    limits = _limits(args)
    with open_regular(args.archive) as (stream, size):
        if size > limits.max_archive_bytes:
            raise limit("Input archive exceeds the configured byte limit.")
        budget = Budget(limits, size)
        fmt = _format(args.archive)
        digest = digest_stream(stream, size, budget)
        found = _scan(stream, fmt, budget)
        data = manifest_bytes(size, digest, found.files)
        budget.tick()
    print("BASELINE ONLY: this is not proof of historical integrity. Use only with a known-good archive; keep filenames and hashes private.", file=sys.stderr)
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()
    return 0


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.action == "check":
            report = _report()
            outcome = _check(args, report)
            _print_report(report, args.json)
            return outcome
        return _make_manifest(args)
    except GateError as error:
        print(f"{error.code}: {error.message}", file=sys.stderr)
        return error.exit_code
    except BrokenPipeError:
        return 3
    except KeyboardInterrupt:
        print("Interrupted; verification is incomplete.", file=sys.stderr)
        return 130
