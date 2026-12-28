"""Strict streaming regular-file tar verifier; no extraction APIs."""
from __future__ import annotations

import gzip
import hashlib
import stat
import tarfile
import zlib

from .common import (Budget, CHUNK, GateError, Inventory, invalid, limit,
                     unsupported)

BLOCK = 512
ZERO = b"\0" * BLOCK


class TimedRaw:
    # gzip may read optional header fields byte by byte before any output.
    # Apply the same deadline on raw reads as on every decoded chunk.
    def __init__(self, stream, budget: Budget):
        self.stream = stream
        self.budget = budget

    def read(self, size=-1):
        self.budget.tick()
        if size < 0:
            raise limit("An unbounded gzip input read was refused.")
        return self.stream.read(size)

    def seek(self, offset, whence=0):
        self.budget.tick()
        return self.stream.seek(offset, whence)

    def tell(self):
        return self.stream.tell()

    def seekable(self):
        return True


class TarReader:
    def __init__(self, stream, budget: Budget, compressed: bool):
        self.stream = stream
        self.budget = budget
        self.compressed = compressed

    def read(self, size: int) -> bytes:
        self.budget.tick()
        block = self.stream.read(size)
        # For tar this includes headers, payloads, and all trailing padding.
        self.budget.expanded_bytes(len(block), ratio=self.compressed)
        return block

    def exact(self, size: int) -> bytes:
        pieces = bytearray()
        while len(pieces) < size:
            block = self.read(size - len(pieces))
            if not block:
                raise GateError("TRUNCATED_ARCHIVE", "TAR ended before the declared data or two end blocks.")
            pieces.extend(block)
        return bytes(pieces)


def _text_field(raw: bytes) -> str:
    # The field is fixed-width, NUL-padded. Reject nonzero text concealed
    # after a terminator rather than silently inspecting only a prefix.
    head, sep, suffix = raw.partition(b"\0")
    if sep and suffix.strip(b"\0"):
        raise invalid("TAR name field contains data after a terminator.")
    try:
        return head.decode("utf-8")
    except UnicodeError:
        raise GateError("UNSAFE_PATH", "TAR name is not valid UTF-8.") from None


def _parse_header(block: bytes):
    magic = block[257:265]
    if magic not in (b"ustar\x0000", b"ustar  \0"):
        raise unsupported("Only simple POSIX USTAR and GNU tar headers are supported.")
    kind = block[156:157]
    try:
        info = tarfile.TarInfo.frombuf(block, "utf-8", "strict")
    except (tarfile.HeaderError, ValueError, UnicodeError, OverflowError):
        raise invalid("TAR header checksum or metadata is invalid.") from None
    if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.CHRTYPE,
                tarfile.BLKTYPE, tarfile.FIFOTYPE):
        raise GateError("UNSAFE_MEMBER_TYPE", "TAR links, devices, and special members are not accepted.")
    if info.mode & (stat.S_ISUID | stat.S_ISGID):
        raise GateError("UNSAFE_MEMBER_TYPE", "TAR privileged permission bits are not accepted.")
    if kind not in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE):
        raise unsupported("TAR extensions, sparse files, and unknown member types are not supported.")
    if block[124] & 0x80:
        raise unsupported("TAR base-256 size fields are not supported in this version.")
    name = _text_field(block[:100])
    if magic == b"ustar\x0000":
        prefix = _text_field(block[345:500])
        if prefix:
            name = prefix + "/" + name
    if block[157:257].strip(b"\0"):
        # A regular file/directory may not carry a link target.
        raise invalid("TAR regular member unexpectedly declares a link target.")
    directory = kind == tarfile.DIRTYPE
    if info.size < 0 or (directory and info.size != 0):
        raise invalid("TAR directory or member size is invalid.")
    return name, directory, info.size


def _scan(reader: TarReader, budget: Budget) -> Inventory:
    inventory = Inventory()
    while True:
        block = reader.exact(BLOCK)
        if block == ZERO:
            if reader.exact(BLOCK) != ZERO:
                raise invalid("TAR requires two consecutive zero end blocks.")
            # The entire logical stream must finish in zero record padding.
            # Reading gzip to EOF also forces full trailer CRC/ISIZE checks.
            while True:
                trailing = reader.read(CHUNK)
                if not trailing:
                    break
                if trailing.strip(b"\0"):
                    raise GateError("TRAILING_DATA", "Nonzero bytes follow the TAR end marker.")
            if budget.expanded % BLOCK:
                raise invalid("TAR stream is not 512-byte aligned.")
            return inventory
        budget.count_entry()
        name, directory, size = _parse_header(block)
        budget.member(size)
        name = inventory.register(name, directory)
        if directory:
            continue
        digest = hashlib.sha256()
        remaining = size
        while remaining:
            data = reader.exact(min(remaining, CHUNK))
            digest.update(data)
            remaining -= len(data)
        padding = (-size) % BLOCK
        if padding and reader.exact(padding).strip(b"\0"):
            raise invalid("TAR file padding is not zero-filled.")
        inventory.add_file(name, size, digest.hexdigest())


def scan_tar(stream, budget: Budget, compressed: bool) -> Inventory:
    stream.seek(0)
    if not compressed:
        return _scan(TarReader(stream, budget, False), budget)
    try:
        with gzip.GzipFile(filename="", fileobj=TimedRaw(stream, budget), mode="rb") as decoded:
            return _scan(TarReader(decoded, budget, True), budget)
    except (gzip.BadGzipFile, EOFError, zlib.error):
        raise invalid("Gzip framing, CRC, or uncompressed-size trailer is invalid or truncated.") from None
