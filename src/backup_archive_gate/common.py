"""Untrusted input handling, stable diagnostics, and bounded path tracking."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import stat
import time
import unicodedata

CHUNK = 1024 * 1024
MAX_PATH_BYTES = 1024
MAX_COMPONENT_BYTES = 255
MAX_DEPTH = 32
MAX_PATH_NODES = 80_000
MAX_MANIFEST_BYTES = 32 * 1024 * 1024
MAX_ZIP_DIRECTORY_BYTES = 16 * 1024 * 1024
SHA256 = re.compile(r"[0-9a-fA-F]{64}\Z")
WINDOWS_DEVICE = re.compile(r"(?i)(?:CON|PRN|AUX|NUL|CLOCK\$|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³])\Z")


class GateError(Exception):
    def __init__(self, code: str, message: str, *, exit_code: int = 1):
        self.code = code
        self.message = message
        self.exit_code = exit_code
        super().__init__(message)


def invalid(message: str = "Archive structure or integrity is invalid.") -> GateError:
    return GateError("INVALID_ARCHIVE", message)


def unsupported(message: str) -> GateError:
    return GateError("UNSUPPORTED_ARCHIVE", message, exit_code=3)


def limit(message: str) -> GateError:
    return GateError("LIMIT_EXCEEDED", message, exit_code=3)


@dataclass(frozen=True)
class Limits:
    max_archive_bytes: int = 16 * 1024**3
    max_expanded_bytes: int = 32 * 1024**3
    max_member_bytes: int = 8 * 1024**3
    max_entries: int = 20_000
    max_ratio: int = 200
    max_seconds: int = 1800


class Budget:
    def __init__(self, limits: Limits, archive_bytes: int):
        self.limits = limits
        self.archive_bytes = archive_bytes
        self.deadline = time.monotonic() + limits.max_seconds
        self.expanded = 0
        self.entries = 0

    def tick(self):
        if time.monotonic() > self.deadline:
            raise limit("The verification time budget was exceeded.")

    def count_entry(self):
        self.tick()
        self.entries += 1
        if self.entries > self.limits.max_entries:
            raise limit("Archive entry count exceeds the configured limit.")

    def expanded_bytes(self, size: int, *, ratio: bool = False):
        self.tick()
        self.expanded += size
        if self.expanded > self.limits.max_expanded_bytes:
            raise limit("Decoded archive bytes exceed the configured limit.")
        if ratio and self.expanded > max(1, self.archive_bytes) * self.limits.max_ratio:
            raise limit("Archive compression ratio exceeds the configured limit.")

    def member(self, size: int, compressed: int | None = None):
        self.tick()
        if size < 0:
            raise invalid("A member declares an invalid negative size.")
        if size > self.limits.max_member_bytes:
            raise limit("A member exceeds the configured size limit.")
        if compressed is not None and size > max(1, compressed) * self.limits.max_ratio:
            raise limit("A ZIP member exceeds the configured compression ratio.")


def _signature(st: os.stat_result) -> tuple:
    # Compare observations made with the same API throughout verification.
    return (st.st_dev, st.st_ino, st.st_mode, st.st_size,
            st.st_mtime_ns, st.st_ctime_ns,
            getattr(st, "st_birthtime_ns", None),
            getattr(st, "st_file_attributes", None),
            getattr(st, "st_reparse_tag", None))


def _same_open_identity(path_stat: os.stat_result, fd_stat: os.stat_result, *, windows: bool) -> bool:
    if not windows:
        # Preserve the full POSIX cross-API comparison as before.
        return _signature(path_stat) == _signature(fd_stat)
    # On Windows, CPython lstat and fstat may report different meanings for
    # st_ctime_ns (creation versus change time) on the same file; see
    # https://github.com/python/cpython/issues/157671.
    # Keep ctime in each API's same-view before/after signature instead.
    if not (path_stat.st_dev and path_stat.st_ino and fd_stat.st_dev and fd_stat.st_ino):
        return False  # No usable volume/file identity: do not guess.
    def cross(st):
        return (st.st_dev, st.st_ino, stat.S_IFMT(st.st_mode),
                st.st_size, st.st_mtime_ns, getattr(st, "st_birthtime_ns", None))
    return cross(path_stat) == cross(fd_stat)


def _plain_file(st: os.stat_result) -> bool:
    attr = getattr(st, "st_file_attributes", 0)
    reparse = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return stat.S_ISREG(st.st_mode) and not (attr & reparse)


@contextmanager
def open_regular(path: Path):
    """Read a regular explicit file; reject final symlinks/reparse points/races."""
    stream = None
    fd = None
    try:
        initial = path.lstat()
        if not _plain_file(initial):
            raise GateError("IO_ERROR", "Input must be an explicit regular file, not a link or device.", exit_code=3)
        flags = (os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) |
                 getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
        fd = os.open(path, flags)
        current = os.fstat(fd)
        if not _plain_file(current) or not _same_open_identity(initial, current, windows=os.name == "nt"):
            raise GateError("INPUT_CHANGED", "Input changed before reading; retry with a stable copy.", exit_code=3)
        stream = os.fdopen(fd, "rb")
        fd = None
        yield stream, current.st_size
        final_fd = os.fstat(stream.fileno())
        final_path = path.lstat()
        if (not _plain_file(final_fd) or not _plain_file(final_path)
                or _signature(final_fd) != _signature(current)
                or _signature(final_path) != _signature(initial)
                or not _same_open_identity(final_path, final_fd, windows=os.name == "nt")):
            raise GateError("INPUT_CHANGED", "Input changed during verification; retry with a stable copy.", exit_code=3)
    except OSError:
        raise GateError("IO_ERROR", "Unable to read the explicit input or verify its stability.", exit_code=3) from None
    finally:
        if stream is not None:
            stream.close()
        elif fd is not None:
            os.close(fd)


def digest_stream(stream, size: int, budget: Budget) -> str:
    stream.seek(0)
    digest = hashlib.sha256()
    read = 0
    while True:
        budget.tick()
        block = stream.read(CHUNK)
        if not block:
            break
        read += len(block)
        if read > size or read > budget.limits.max_archive_bytes:
            raise GateError("INPUT_CHANGED", "Input size changed during hashing.", exit_code=3)
        digest.update(block)
    if read != size:
        raise GateError("INPUT_CHANGED", "Input size changed during hashing.", exit_code=3)
    stream.seek(0)
    return digest.hexdigest()


def canonical_path(name: str, *, directory: bool) -> str:
    """Canonical POSIX relative path; no ambiguous cross-platform aliases."""
    def unsafe():
        return GateError("UNSAFE_PATH", "Archive path is absolute, ambiguous, or unsafe for a portable restore.")

    if not isinstance(name, str) or not name:
        raise unsafe()
    try:
        if len(name.encode("utf-8")) > MAX_PATH_BYTES:
            raise limit("An archive path exceeds the UTF-8 path limit.")
    except UnicodeError:
        raise unsafe() from None
    if any(unicodedata.category(ch).startswith("C") or ch in '\\<>:"|?*' for ch in name):
        raise unsafe()
    if name in (".", "./") and directory:
        return ""
    if name.startswith("./"):
        name = name[2:]
    if directory and name.endswith("/"):
        name = name[:-1]
    if not name or name.startswith("/") or name.endswith("/"):
        raise unsafe()
    parts = name.split("/")
    if len(parts) > MAX_DEPTH:
        raise limit("An archive path exceeds the directory depth limit.")
    for component in parts:
        if (component in ("", ".", "..") or component.endswith((" ", "."))
                or WINDOWS_DEVICE.fullmatch(component.split(".", 1)[0].rstrip(" "))):
            raise unsafe()
        if len(component.encode("utf-8")) > MAX_COMPONENT_BYTES:
            raise limit("An archive path component exceeds the UTF-8 byte limit.")
    return "/".join(parts)


class PathTree:
    """Track explicit + implicit parents with casefold/NFC collision checks."""
    def __init__(self):
        self.nodes: dict[str, tuple[str, bool, bool]] = {}
        self.root_seen = False

    @staticmethod
    def _collision():
        return GateError("PATH_COLLISION", "Duplicate, aliased, or file/directory-conflicting archive paths.")

    def add(self, name: str, directory: bool):
        if not name:
            if self.root_seen:
                raise self._collision()
            self.root_seen = True
            return
        pieces = name.split("/")
        # Every implicit parent has one unambiguous spelling and kind.
        for i in range(1, len(pieces) + 1):
            raw = "/".join(pieces[:i])
            key = unicodedata.normalize("NFC", unicodedata.normalize("NFC", raw).casefold())
            leaf = i == len(pieces)
            is_dir = directory if leaf else True
            if key in self.nodes:
                spelling, previous_dir, explicit = self.nodes[key]
                if spelling != raw or previous_dir != is_dir or (leaf and explicit):
                    raise self._collision()
                if leaf:
                    self.nodes[key] = (raw, True, True)
            else:
                if len(self.nodes) >= MAX_PATH_NODES:
                    raise limit("Archive path tree exceeds the implicit-node limit.")
                self.nodes[key] = (raw, is_dir, leaf)


@dataclass(frozen=True)
class FileRecord:
    size: int
    sha256: str


class Inventory:
    def __init__(self):
        self.files: dict[str, FileRecord] = {}
        self.tree = PathTree()
        self.directories = 0
        self.file_bytes = 0

    def register(self, raw: str, directory: bool) -> str:
        name = canonical_path(raw, directory=directory)
        self.tree.add(name, directory)
        if directory:
            self.directories += 1
        return name

    def add_file(self, name: str, size: int, sha256: str):
        self.files[name] = FileRecord(size, sha256)
        self.file_bytes += size
