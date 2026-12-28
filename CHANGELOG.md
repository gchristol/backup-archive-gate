# Changelog

## 0.1.0 - 2026-12-28

- Read-only local TAR, TAR.GZ/TGZ and narrowly supported classic ZIP archive verification.
- Explicit external full-archive and regular-file SHA-256 manifest; baseline-only manifest generation; required member paths.
- Bounded member decoding, CRC/extent/EOF checks, unsafe-path/type and duplicate/collision detection.
- JSON or human verification reports; fail-closed unsupported formats and resource limits.
- Windows path/descriptor identity comparison retains change detection while handling CPython's different ctime semantics between APIs.
- Reproducible zipapp, synthetic test fixtures, documented limitations and read-only cross-platform CI.

No extraction, automatic restore, application/database execution, malware scanning, network service, manifest signing, or complete archive-format support.
