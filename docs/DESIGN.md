# Design and limitations

## Threat model

Goal: detect changed archive bytes, missing or changed regular member contents, corrupt supported encodings, and common unsafe or ambiguous names/types in a local read-only workflow. The archive and manifest are untrusted input; the user must independently trust the manifest's provenance and independently decide which files must exist. If an adversary replaces both archive and manifest, a matching check can pass. Neither output is a cryptographic attestation or timestamp.

No extraction (including no temporary restoration), subprocess/network runtime, application/database startup, antivirus, recursion into nested archives, user-directory discovery, automatic backup generation or deletion. File bodies pass through bounded hash/CRC functions; no content is rendered or interpreted. We don't verify permission preservation, UID/GID, timestamps, ACLs, xattrs, platform-specific metadata, dependency completeness, confidentiality or functional restorability. We reject known ambiguous metadata and privileged bits, not all possible adverse restore semantics. Use a separate controlled restore rehearsal for application acceptance.

## Format parsing

- TAR: stream 512-byte headers and exact payload/padding. The stdlib TarInfo header parser verifies checksums and sizes; accept simple USTAR/GNU only, explicitly refuse extensions and unsupported objects before reading their payload. Require two all-zero end blocks, then all-zero 512-byte-aligned padding to actual EOF. With gzip, read the full decoded stream to force gzip CRC and ISIZE checks; raw and decoded reads consult soft time limits. Concatenated gzip members are accepted only when their combined decoded bytes constitute the single valid TAR stream (no second nonzero archive after its end marker).
- ZIP: read a bounded end-of-central-directory search window and require an unambiguous record ending at physical EOF; check single-disk layout, central directory size/count cap and exact metadata consumption. Strict classic central/local record parser, accepted flags/methods and known metadata-only extra types. Compare names and structural fields with local headers, sort local offsets and require contiguous nonoverlapping extents. Store and raw deflate decoded via bounded chunks, enforce actual size, CRC and end-of-stream, and reject trailing compressed data. Do not allocate the entire decompressed member or trust declared size alone. ZIP64, streaming data descriptors, self-extracting prefixes and unknown metadata are out of scope.
- Portable paths: check canonical components, UTF-8 bounds, control/format characters, Windows aliases, traversal and slash rules. Strict casefold/Unicode NFC keys for every explicit and implicit parent reject collisions, including file-vs-directory aliases. A regular-file name cannot be an ancestor of another member. Directory entries may arrive after an implicit parent but cannot repeat.
- Manifest: explicit UTF-8 JSON object, duplicate keys/unknown fields rejected, version exact, full archive byte length/digest and map of every regular member. Each path is canonical and unique by the same tree check; size is a bounded integer and SHA-256 is exactly 64 hexadecimal characters. Verify exact full regular-file set. Additional required regular-file checks are explicit.
- Verification: open explicit regular file descriptors read-only, check last-component symlinks/reparse points and descriptor/path metadata stability before/after. Hash archive first, check baseline, then scan the same open descriptor. Windows path-stat and descriptor-stat can report different meanings for ctime ([CPython issue #157671](https://github.com/python/cpython/issues/157671)). Require nonzero volume/file IDs and matching identity/type/size/mtime/birthtime across views; compare each API's full signature including ctime, mode and reparse attributes to the same API's later observation. POSIX retains its full cross-view comparison. This is not a filesystem snapshot or protection against an attacker who can deliberately mutate data or filesystem metadata concurrently. Soft deadlines do not interrupt stalled OS-level disk/network filesystem operations.
- Failure semantics: fail closed on first incompatible/corrupt member or resource failure; not a full forensic defect inventory. PASS is emitted only after valid shape, archive SHA-256 equality, full payload scan, manifest set/size/hash equality, expected member presence and stability checks. A baseline generated from an already-corrupt file might still match later; generation is not proof.

## Primary references

- [Python tarfile documentation](https://docs.python.org/3/library/tarfile.html), supported archive dialects and extraction caution. This implementation uses header verification rather than extraction.
- [PKWARE ZIP Application Note](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT), reference for ZIP records, fields and flags; no specification text is redistributed.
- [Python zipfile documentation](https://docs.python.org/3/library/zipfile.html), standard-format scope and integrity methods.
- [Python gzip documentation](https://docs.python.org/3/library/gzip.html) and [zlib documentation](https://docs.python.org/3/library/zlib.html), incremental reading and decompression.

## Naming and alternatives

The provisional RestoreProof name collided with an existing [commercial restore-verification service](https://restoreproof.io/) and other similarly named work. The distinct Backup Archive Gate name was chosen after exact-name search did not identify a matching project on 2026-12-28. This is a naming check, not a trademark clearance or claim of uniqueness.

The goal differs from application/database restoration frameworks such as RestoreProof, and from repository integrity checks in [Borg](https://borgbackup.readthedocs.io/en/stable/usage/check.html) and [Restic](https://github.com/restic/restic/blob/master/doc/045_working_with_repos.rst). Prefer their native checks for their backup formats. A dedicated standalone archive manifest gate fills a narrower, easily auditable workflow.

## Further work (not implemented)

ZIP64 and descriptors, PAX with bounded extension parsing, process-level resource isolation, manifest signing, and isolated restore rehearsal require additional design and adversarial testing. v0.1 is intentionally read-only and not a restoration system.
