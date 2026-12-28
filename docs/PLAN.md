# Implementation and verification plan

Goal: standalone read-only archive verification, not restoration.

- [x] Define strict manifest schema, failure/INCOMPLETE exit codes and bounded path safety policy.
- [x] Write CLI tests first and verify RED against an unimplemented entry point (exit 99), then implement runtime and verify GREEN.
- [x] Add adversarial cases for hidden bytes, malformed boundaries, deflate size lies, ZIP symlink disguise, privileged members, Windows names and EOCD signatures in comments. Correct failures and rerun.
- [x] Write developer-tool tests before adding deterministic builder and historical/index pattern scanner.
- [x] Document supported subset, limits and no functional-restore claims; define pinned cross-platform CI.
- [ ] Independent code/security review and maintainer publication approval.
