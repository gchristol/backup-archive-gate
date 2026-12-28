# Backup Archive Gate

**Check the bytes before trusting a backup archive.**

A small offline, read-only CLI for local TAR, TAR.GZ and classic ZIP archives. It checks actual archive bytes, streams each regular member, compares SHA-256 with a trusted external manifest, and rejects unsupported or unsafe archive structure. There is no extraction, restore, upload, server, network client or runtime dependency beyond a standard Python 3.11+ build with zlib.

A PASS means the checked archive agrees with the supplied manifest and meets this tool's deliberately narrow structural rules. **It does not prove that a database restores, an application starts, an archive is malware-free, or a backup is complete or current.** Schedule real isolated restore tests separately.

## Quick start

Use the release archive when available, or build it locally from source:

~~~sh
python tools/build_zipapp.py --output dist/backup-archive-gate.pyz
python dist/backup-archive-gate.pyz --help
~~~

On a Windows installation that exposes the launcher, use py -3 instead of python. The built archive includes the complete MIT LICENSE verbatim. The same Python archive is intended to run on Linux, macOS and Windows. See CI results for the tested runtime/platform combinations.

### 1. Record a baseline when the backup is known good

Run these examples in a **fresh empty scratch directory**, using the full path of the downloaded/built backup-archive-gate.pyz. The first command creates a synthetic example ZIP exclusively:

~~~sh
python -c "from zipfile import ZipFile; z=ZipFile('demo.zip','x'); z.writestr('app/data.txt','synthetic demo'); z.close()"
python /path/to/backup-archive-gate.pyz manifest demo.zip > demo.manifest.json
~~~

The second command reads the archive and prints an external JSON manifest; the shell's output redirection can overwrite an existing file, so use a new name. The command emits a baseline-only warning. This is **not evidence that the archive agreed with a trusted prior source**. Generate a baseline only at backup creation time after deciding the archive is good; preferably compare file hashes to the original source first. Keep the manifest separate from its archive and protect it against changes. An independent backup process can also create the same schema.

The exact version 1 manifest schema is:

~~~json
{
  "schema_version": 1,
  "archive_bytes": 123,
  "archive_sha256": "<64 hex characters>",
  "files": {
    "app/data.txt": {
      "size": 14,
      "sha256": "<64 hex characters>"
    }
  }
}
~~~

These are illustrative placeholders, not usable hashes or actual archive sizes. The manifest command generates valid values.

Every regular file is listed once by its canonical path and decoded byte size and SHA-256. Directories are not listed separately (the archive-wide hash still covers their encoded metadata). Missing, unexpected, or changed regular files fail. A single leading ./ on a TAR or ZIP member is canonicalized; the manifest and expected file paths use canonical spelling without ./ and without a trailing slash. Duplicate keys and ambiguous names are rejected.

### 2. Verify a completed archive, read-only

~~~sh
python /path/to/backup-archive-gate.pyz check demo.zip --manifest demo.manifest.json
python /path/to/backup-archive-gate.pyz check demo.zip --manifest demo.manifest.json --expect app/data.txt --json
~~~

Supply --expect multiple times for required regular files. No globs, directory inference, or recursive filesystem walking. The tool never writes either input, follows member links, runs commands from an archive, or extracts files. JSON check reports are stable-schema summaries with fixed diagnostic codes, archive SHA-256 and counts; they omit member names and payloads. The manifest command explicitly emits names and member hashes, so treat that output as sensitive. Even the check hash and counts can be sensitive.

Representative human output for a matching synthetic baseline:

~~~text
PASS: Backup Archive Gate
Archive SHA-256: <verified digest>
Regular files checked: 1; directories: 0; file bytes: 14
  archive_sha256: match
  structure: checked
  manifest: match
  expected_files: match
This is not a functional restore, application, or database test.
~~~

## Scope and format compatibility

| Input | Supported v0.1 subset | Deliberate refusals |
|---|---|---|
| .tar | Simple UTF-8 POSIX USTAR and GNU headers, regular files and directory entries; strict checksums, extents, padding and two end blocks | PAX and GNU long-name extensions, sparse/multi-volume files, old V7 headers, binary size fields, links, devices, FIFOs and unknown types |
| .tar.gz / .tgz | Same TAR subset, streamed through gzip; read to decoded EOF to force gzip integrity checks | Nonzero data after TAR end, corrupt/truncated gzip, unbounded expansion |
| .zip | Classic single-disk ZIP, stored/deflate only, UTF-8 or CP437 names, contiguous local records, matching local/central metadata, decoded size and CRC | ZIP64, split/self-extracting, encryption, descriptors, unsupported compression/flags, ambiguous metadata or unknown extra fields |

ZIP metadata accepts DOS/Unix/NTFS host markers and only timestamp (0x5455) and Unix UID/GID (0x7875) extra field types. Their values are not restored. Directory markers must be consistent. Classic ZIP size limits apply even if the configured raw-byte cap is higher. A streaming ZIP writer may use a data descriptor: that valid but unsupported format is reported INCOMPLETE, never PASS.

Both archive kinds reject absolute paths, parent traversal, backslashes, Windows device aliases and forbidden characters, ambiguous path components, case/Unicode-normalization aliases, duplicate destinations, regular-file/parent-directory conflicts, links, special types and setuid/setgid permission bits. Portability policy is intentionally strict; it can refuse legitimate archives and does not certify extraction safety. Regular file content is opaque and isn't recursively parsed (including nested archives or database dumps).

## Resource limits

| Limit | Default |
|---|---:|
| --max-archive-bytes | 16 GiB |
| --max-expanded-bytes | 32 GiB |
| --max-member-bytes | 8 GiB |
| --max-entries | 20,000 (up to 50,000) |
| --max-ratio | 200:1 |
| --max-seconds | 1,800 seconds |

All six take positive integer values. Expanded bytes count the full decoded TAR stream (headers/padding included), or decoded ZIP member bytes. Ratio checks constrain gzip/ZIP expansion against encoded archive bytes and each ZIP member against its own encoded extent. The tool reads raw bytes once for SHA-256 and then verifies the structure/payload through the same open descriptor. It uses bounded chunks, with fixed caps of 16 MiB ZIP central metadata, 32 MiB external manifest, 80,000 explicit/implicit path nodes, depth 32, paths 1,024 UTF-8 bytes and components 255 UTF-8 bytes. Time is checked between reads/decode steps; it is not an OS-enforced timeout for blocking I/O. Raising limits on untrusted files increases resource exposure. Highly compressible legitimate backups can exceed ratio limits.

## Exit codes and evidence

| Exit | Meaning |
|---:|---|
| 0 | PASS (check); baseline generated (manifest); help/version |
| 1 | FAIL: malformed, unsafe or differs from trusted manifest/expected files |
| 2 | INCOMPLETE: invalid arguments or external manifest schema |
| 3 | INCOMPLETE: unsupported format, resource limit, input change or I/O failure |
| 130 | Interrupted; no successful verdict |

A check that fails past any stage does not claim later stages passed. On successful scan, the report records checked file/dir counts and bytes. Unsupported or resource-limited inputs are never silently skipped. Use exit status, report status and the checked archive digest together; don't treat a generated baseline as PASS. The reports are not signed and don't prove authenticity of the external manifest.

Use local non-changing regular files, not special devices or streams. The final input symlink/reparse point is refused, and normal changes/replacements are checked using descriptor/path metadata. On Windows, volume/file identity must be available; cross-API comparison uses identity, file type, size, modification time and birth time when present, while path and descriptor change times are each checked against their own subsequent observations ([CPython issue #157671](https://github.com/python/cpython/issues/157671)). This is not an immutable OS snapshot or a sandbox against a malicious local writer. Filesystems, shared folders, parent-directory aliases and OS-level networking are outside the verifier's control. For hostile data, use patched Python inside a low-privilege isolated environment with additional OS limits.

## Alternatives and intent

[Restic's repository checks](https://github.com/restic/restic/blob/master/doc/045_working_with_repos.rst) and [Borg's consistency check](https://borgbackup.readthedocs.io/en/stable/usage/check.html) are appropriate for their own backup repository formats. [Python zipfile](https://docs.python.org/3/library/zipfile.html) offers ZIP validation primitives, and archive tools can check or compare archives. Backup Archive Gate targets the smaller workflow of a stand-alone TAR/ZIP plus an independent full-file SHA-256 manifest and conservative portable-path preflight. It is not a replacement for these tools or a restore-testing service.

Read [design and specification references](docs/DESIGN.md), [security](SECURITY.md), [development](CONTRIBUTING.md), and [release verification](docs/RELEASE.md). This independent project is not affiliated with the format maintainers or backup products cited. MIT license.
