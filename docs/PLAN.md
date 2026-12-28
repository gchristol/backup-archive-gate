# Implementation and verification plan

Goal: standalone read-only archive verification, not restoration.

- [x] Define strict manifest schema, failure/INCOMPLETE exit codes and bounded path safety policy.
- [x] Write CLI tests first and verify RED against an unimplemented entry point (exit 99), then implement runtime and verify GREEN.
- [x] Add adversarial cases for hidden bytes, malformed boundaries, deflate size lies, ZIP symlink disguise, privileged members, Windows names and EOCD signatures in comments. Correct failures and rerun.
- [x] Write developer-tool tests before adding deterministic builder and historical/index pattern scanner.
- [x] Document supported subset, limits and no functional-restore claims; define pinned cross-platform CI.
- [x] Pre-release CI exposed Windows Python 3.14 path-stat versus fstat ctime mismatch (CPython #157671); add identity regression and retain same-API change checks, rerun locally and on actual Windows.
- [x] Verify the complete embedded MIT LICENSE against the tracked source and assert fixed ZIP metadata in a dedicated regression test.
- [ ] Independent code/security review and maintainer publication approval.

## Windows pre-release regression evidence

- Initial hosted run 52270141586: Windows/Python 3.14 failed on path/fstat identity comparison; Linux 3.11/3.14 and Windows 3.11 passed. Both macOS jobs remained queued; the superseded run was cancelled. No release was made.
- A synthetic rewritten file on actual Windows/Python 3.14.6 reproduced distinct path/fstat ctime, while volume ID, file ID, mode, size, mtime and birthtime agreed.
- Revised tests on Python 3.14.4 Linux: 43 passed. Actual Windows Python 3.14.6 and 3.11.9: 42 passed, one skipped on each because Windows denied replacement of an open fixture. The mutation and stable rewritten-file tests passed; the replacement test passed on Linux.
- Hosted validation of the revised commit remains separate.
