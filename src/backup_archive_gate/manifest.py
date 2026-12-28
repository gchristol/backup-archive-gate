"""Strict external SHA-256 manifest schema, generated only on explicit request."""
from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path

from .common import (FileRecord, GateError, MAX_MANIFEST_BYTES, SHA256,
                     PathTree, canonical_path, open_regular, limit)

MANIFEST_FILE_LIMIT = 50_000
MAX_INTEGER = (1 << 63) - 1


@dataclass(frozen=True)
class Manifest:
    archive_bytes: int
    archive_sha256: str
    files: dict[str, FileRecord]


def _bad() -> GateError:
    return GateError("INVALID_MANIFEST", "External manifest is invalid or outside the supported schema.", exit_code=2)


def _unique(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise _bad()
        result[k] = v
    return result


def _constant(_):
    raise _bad()


def _integer(v) -> bool:
    return type(v) is int and 0 <= v <= MAX_INTEGER


def _hash(v) -> bool:
    return isinstance(v, str) and SHA256.fullmatch(v) is not None


def parse_manifest(data: bytes) -> Manifest:
    if len(data) > MAX_MANIFEST_BYTES:
        raise limit("External manifest exceeds 32 MiB.")
    try:
        root = json.loads(data.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_constant)
    except (ValueError, UnicodeError, RecursionError):
        raise _bad() from None
    if (not isinstance(root, dict) or set(root) != {"schema_version","archive_bytes","archive_sha256","files"}
            or type(root["schema_version"]) is not int or root["schema_version"] != 1
            or not _integer(root["archive_bytes"]) or not _hash(root["archive_sha256"])
            or not isinstance(root["files"], dict)):
        raise _bad()
    if len(root["files"]) > MANIFEST_FILE_LIMIT:
        raise limit("External manifest contains too many regular-file records.")
    files: dict[str, FileRecord] = {}
    tree = PathTree()
    for path, obj in root["files"].items():
        try:
            canonical = canonical_path(path, directory=False)
            if canonical != path:
                raise _bad()
            tree.add(canonical, False)
        except GateError:
            raise _bad() from None
        if (not isinstance(obj, dict) or set(obj) != {"size","sha256"}
                or not _integer(obj["size"]) or not _hash(obj["sha256"])):
            raise _bad()
        files[canonical] = FileRecord(obj["size"], obj["sha256"].lower())
    return Manifest(root["archive_bytes"], root["archive_sha256"].lower(), files)


def read_manifest(path: Path) -> Manifest:
    with open_regular(path) as (stream, size):
        if size > MAX_MANIFEST_BYTES:
            raise limit("External manifest exceeds 32 MiB.")
        return parse_manifest(stream.read(MAX_MANIFEST_BYTES + 1))


def manifest_bytes(archive_bytes: int, archive_sha256: str, files: dict[str, FileRecord]) -> bytes:
    data = (json.dumps({
        "schema_version": 1,
        "archive_bytes": archive_bytes,
        "archive_sha256": archive_sha256,
        "files": {name: {"size": f.size, "sha256": f.sha256} for name, f in sorted(files.items())},
    }, ensure_ascii=True, indent=2) + "\n").encode("ascii")
    # Never emit a baseline that the checker itself refuses.
    parsed = parse_manifest(data)
    if parsed != Manifest(archive_bytes, archive_sha256, files):
        raise GateError("INVALID_MANIFEST", "Generated baseline did not preserve the intended records.", exit_code=3)
    return data


def compare_files(files: dict[str, FileRecord], expected: dict[str, FileRecord]):
    for name, actual in files.items():
        if name not in expected:
            raise GateError("UNEXPECTED_FILE", "A regular archive member is absent from the external manifest.")
        if actual.size != expected[name].size:
            raise GateError("FILE_SIZE_MISMATCH", "A regular archive member has the wrong size.")
        if actual.sha256 != expected[name].sha256:
            raise GateError("FILE_HASH_MISMATCH", "A regular archive member does not match its SHA-256.")
    if len(files) != len(expected):
        raise GateError("MISSING_FILE", "One or more external-manifest files are absent from the archive.")
