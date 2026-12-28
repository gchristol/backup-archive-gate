"""Strict classic ZIP verifier (stored/deflate), with bounded metadata and decoding.

This deliberately supports a narrow, documented ZIP subset. It never constructs
an extracted path or delegates to a native archiver.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import stat
import struct
import zlib

from .common import (Budget, CHUNK, GateError, Inventory, MAX_PATH_BYTES,
                     MAX_ZIP_DIRECTORY_BYTES, invalid, limit, unsupported)

EOCD = struct.Struct("<4s4H2IH")
CENTRAL = struct.Struct("<4s6H3I5H2I")
LOCAL = struct.Struct("<4s5H3I2H")


@dataclass(frozen=True)
class Member:
    raw: bytes
    name: str
    directory: bool
    needed: int
    flags: int
    method: int
    mtime: int
    mdate: int
    crc: int
    compressed: int
    size: int
    offset: int


def _exact(stream, size: int, budget: Budget) -> bytes:
    budget.tick()
    data = stream.read(size)
    if len(data) != size:
        raise invalid("ZIP bytes are truncated.")
    return data


def _extras(data: bytes):
    # Permit only metadata that cannot override names, links, encryption,
    # sizes, disk locations, or file type. Unknown extensions fail closed.
    pos = 0
    seen: set[int] = set()
    while pos < len(data):
        if len(data) - pos < 4:
            raise invalid("ZIP extra field header is truncated.")
        kind, size = struct.unpack_from("<HH", data, pos)
        pos += 4
        if size > len(data) - pos or kind in seen:
            raise invalid("ZIP extra field is malformed or duplicated.")
        seen.add(kind)
        if kind not in (0x5455, 0x7875):
            raise unsupported("Only timestamp and Unix UID/GID ZIP extra fields are supported.")
        # These fields are not interpreted; their type cannot replace a path.
        pos += size


def _zip_directory(stream, budget: Budget) -> tuple[list[Member], int]:
    archive_bytes = budget.archive_bytes
    if archive_bytes < EOCD.size:
        raise invalid("ZIP end-of-central-directory record is missing.")
    length = min(archive_bytes, EOCD.size + 65535)
    stream.seek(archive_bytes - length)
    tail = _exact(stream, length, budget)
    # A comment can contain an EOCD signature. Consider only candidate
    # records whose declared comment runs exactly to the physical EOF.
    candidates = []
    cursor = 0
    while True:
        pos = tail.find(b"PK\x05\x06", cursor)
        if pos < 0:
            break
        cursor = pos + 1
        budget.tick()
        if pos + EOCD.size <= len(tail):
            record = EOCD.unpack_from(tail, pos)
            if pos + EOCD.size + record[-1] == len(tail):
                candidates.append((pos, record))
                if len(candidates) > 1:
                    raise invalid("ZIP has ambiguous end-of-central-directory records.")
    if not candidates:
        raise invalid("ZIP end-of-central-directory record is missing, truncated, or has invalid trailing bytes.")
    start, record = candidates[0]
    _, disk, cd_disk, disk_count, count, cd_size, cd_offset, comment_size = record
    end_offset = archive_bytes - length + start
    if (disk == 0xffff or cd_disk == 0xffff or disk_count == 0xffff or count == 0xffff
            or cd_size == 0xffffffff or cd_offset == 0xffffffff):
        raise unsupported("ZIP64 is not supported in this version.")
    if disk or cd_disk or disk_count != count:
        raise unsupported("Multi-disk and split ZIP archives are not supported.")
    if count > budget.limits.max_entries:
        raise limit("ZIP directory count exceeds the configured entry limit.")
    if cd_size > MAX_ZIP_DIRECTORY_BYTES:
        raise limit("ZIP directory metadata exceeds 16 MiB.")
    if cd_offset + cd_size != end_offset or count * CENTRAL.size > cd_size:
        raise invalid("ZIP central-directory boundaries are inconsistent.")

    stream.seek(cd_offset)
    members: list[Member] = []
    for _ in range(count):
        budget.count_entry()
        if stream.tell() + CENTRAL.size > end_offset:
            raise invalid("ZIP central-directory entry is truncated.")
        fields = CENTRAL.unpack(_exact(stream, CENTRAL.size, budget))
        (sig, made, needed, flags, method, mtime, mdate, crc, compressed,
         size, name_size, extra_size, entry_comment, disk_start, _internal,
         external, offset) = fields
        if sig != b"PK\x01\x02":
            raise invalid("ZIP central-directory record signature is invalid.")
        if (compressed == 0xffffffff or size == 0xffffffff or offset == 0xffffffff
                or disk_start == 0xffff):
            raise unsupported("ZIP64 member fields are not supported.")
        if disk_start or needed > 20:
            raise unsupported("ZIP member requires a newer version or another disk.")
        if flags & ~0x0806 or method not in (0, 8):
            raise unsupported("Encrypted, descriptor-based, or unsupported ZIP member encoding.")
        if method == 0 and (flags & 6):
            raise invalid("Stored ZIP member carries deflate compression flags.")
        if method == 0 and compressed != size:
            raise invalid("Stored ZIP member has unequal compressed and decoded sizes.")
        if not name_size or name_size > MAX_PATH_BYTES:
            raise limit("ZIP member name length exceeds the supported path limit.")
        if stream.tell() + name_size + extra_size + entry_comment > end_offset:
            raise invalid("ZIP central-directory variable fields are truncated.")
        raw = _exact(stream, name_size, budget)
        try:
            name = raw.decode("utf-8" if flags & 0x800 else "cp437")
        except UnicodeError:
            raise GateError("UNSAFE_PATH", "ZIP path encoding is invalid.") from None
        _extras(_exact(stream, extra_size, budget))
        _exact(stream, entry_comment, budget)
        directory = name.endswith("/")
        platform = made >> 8
        if platform not in (0, 3, 10):
            raise unsupported("ZIP external attributes use an unsupported host format.")
        # A mismatched host marker must not disguise Unix-like link or privileged bits.
        mode = external >> 16
        mode_type = stat.S_IFMT(mode)
        if (mode_type not in (0, stat.S_IFREG, stat.S_IFDIR) or external & 0x408
                or mode & (stat.S_ISUID | stat.S_ISGID)):
            raise GateError("UNSAFE_MEMBER_TYPE", "ZIP link, device, volume label, or special member is not accepted.")
        if ((mode_type == stat.S_IFDIR or external & 0x10) and not directory
                or (mode_type == stat.S_IFREG and directory)):
            raise invalid("ZIP filename and directory attributes disagree.")
        if directory and size:
            raise invalid("ZIP directory unexpectedly carries file data.")
        budget.member(size, compressed)
        if offset >= cd_offset:
            raise invalid("ZIP local header offset is outside the member area.")
        members.append(Member(raw, name, directory, needed, flags, method,
                              mtime, mdate, crc, compressed, size, offset))
    if stream.tell() != end_offset:
        raise invalid("ZIP directory count or extent does not match the end record.")
    return members, cd_offset


def _local(stream, member: Member, end: int, budget: Budget):
    stream.seek(member.offset)
    if end - member.offset < LOCAL.size:
        raise invalid("ZIP local member records overlap or are truncated.")
    (sig, needed, flags, method, mtime, mdate, crc, compressed,
     size, name_size, extra_size) = LOCAL.unpack(_exact(stream, LOCAL.size, budget))
    if (sig != b"PK\x03\x04" or
            (needed, flags, method, mtime, mdate, crc, compressed, size) !=
            (member.needed, member.flags, member.method, member.mtime,
             member.mdate, member.crc, member.compressed, member.size)):
        raise invalid("ZIP local and central metadata disagree.")
    if (name_size != len(member.raw)
            or stream.tell() + name_size + extra_size + compressed != end):
        raise invalid("ZIP local member boundaries overlap, contain a gap, or are truncated.")
    if _exact(stream, name_size, budget) != member.raw:
        raise invalid("ZIP local and central member names disagree.")
    _extras(_exact(stream, extra_size, budget))


def _payload(stream, member: Member, budget: Budget) -> str:
    digest = hashlib.sha256()
    checksum = 0
    produced = 0

    def emit(data: bytes):
        nonlocal checksum, produced
        produced += len(data)
        if produced > member.size:
            raise invalid("ZIP decoded member is larger than its declared size.")
        budget.expanded_bytes(len(data), ratio=True)
        checksum = zlib.crc32(data, checksum)
        digest.update(data)

    remaining = member.compressed
    if member.method == 0:
        while remaining:
            data = _exact(stream, min(CHUNK, remaining), budget)
            emit(data)
            remaining -= len(data)
    else:
        decoder = zlib.decompressobj(-zlib.MAX_WBITS)
        try:
            while remaining:
                budget.tick()
                data = _exact(stream, min(CHUNK, remaining), budget)
                remaining -= len(data)
                while data:
                    budget.tick()
                    if decoder.eof:
                        raise invalid("ZIP deflate stream has trailing compressed bytes.")
                    before = len(data)
                    # Bounded even if the attacker lied about the uncompressed size.
                    block = decoder.decompress(data, min(CHUNK, member.size - produced + 1))
                    emit(block)
                    if decoder.unused_data:
                        raise invalid("ZIP deflate stream has trailing compressed bytes.")
                    data = decoder.unconsumed_tail
                    if not block and len(data) == before:
                        raise invalid("ZIP deflate decoder made no progress.")
            # A bounded decompress() may have pending decoded bytes after
            # consuming all raw input. Never use unbounded flush().
            while not decoder.eof:
                budget.tick()
                block = decoder.decompress(b"", min(CHUNK, member.size - produced + 1))
                emit(block)
                if not block:
                    break
            if not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
                raise invalid("ZIP deflate stream did not end cleanly.")
        except zlib.error:
            raise invalid("ZIP deflate stream is corrupt.") from None
    if produced != member.size or checksum & 0xffffffff != member.crc:
        raise invalid("ZIP member CRC or decoded size differs from its metadata.")
    return digest.hexdigest()


def scan_zip(stream, budget: Budget) -> Inventory:
    members, central_offset = _zip_directory(stream, budget)
    inventory = Inventory()
    # Establish the full local layout: no self-extracting prefixes, gap,
    # hidden local members, overlapping offsets, or extra archive records.
    members.sort(key=lambda m: m.offset)
    if members and members[0].offset != 0 or not members and central_offset != 0:
        raise unsupported("ZIP prefixes and unindexed local data are not supported.")
    for i, member in enumerate(members):
        name = inventory.register(member.name, member.directory)
        end = members[i + 1].offset if i + 1 != len(members) else central_offset
        _local(stream, member, end, budget)
        digest = _payload(stream, member, budget)
        if stream.tell() != end:
            raise invalid("ZIP local member region was not read exactly.")
        if not member.directory:
            inventory.add_file(name, member.size, digest)
    return inventory
