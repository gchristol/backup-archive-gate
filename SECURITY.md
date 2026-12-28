# Security policy

Supported release: 0.1.x.

Backup Archive Gate is a static, read-only verification gate for an explicitly provided local archive and its independent manifest. It is not an extraction sandbox, malware scanner or functional restore test. A verifier PASS says that supported archive structure and bytes agree with the supplied manifest, not that the manifest is authentic or that recovery will succeed.

Treat untrusted archives as hostile. Run current patched Python under a low-privilege account, ideally in an isolated environment with OS-enforced memory/CPU/disk/time limits. Soft limits are not guaranteed to stop blocking OS reads. Keep inputs on stable local storage, protect external baseline manifests and redact any file names or hashes before sharing. Manifest generation prints paths and member digests; check reports omit paths/payloads but disclose the archive digest and counts.

Report vulnerabilities privately through GitHub private vulnerability reporting if enabled. If unavailable, ask for a private channel in a minimal issue; do not include real archive data, credentials, private manifests, private filenames or exploitable payloads in public reports. Supply the version, fixed diagnostic code and a minimal synthetic reproduction when safe.

The tool does not extract, run archive commands, access remote endpoints, inspect environment secrets, modify input files, or provide an authenticity/signature guarantee. Use separate application restore tests and a trusted manifest storage process.
