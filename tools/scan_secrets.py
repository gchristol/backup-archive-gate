"""Limited developer-only pattern scan of index and reachable historical Git blobs.

Does not inspect any backup, workspace outside the repo, Git credentials,
or global Git configuration. Reports rule names and object ordinals only.
"""
from __future__ import annotations

import pathlib
import re
import subprocess

ROOT = pathlib.Path(__file__).resolve().parents[1]
MAX_BLOB = 4 * 1024 * 1024
PATTERNS = (
    ("private-key", rb"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"),
    ("github-token", rb"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})"),
    ("openai-key", rb"(?<![A-Za-z0-9_])sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{25,}"),
    ("aws-access-key", rb"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])"),
    ("slack-token", rb"(?<![A-Za-z0-9_])xox[baprs]-[A-Za-z0-9-]{20,}"),
    ("jwt-like", rb"(?<![A-Za-z0-9_])eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{12,}"),
    ("stripe-live-key", rb"(?<![A-Za-z0-9_])(?:sk|rk)_live_[A-Za-z0-9]{20,}"),
)
OBJECT_ID = re.compile(rb"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")


def scan_bytes(data: bytes):
    return [name for name, pattern in PATTERNS if re.search(pattern, data)]


def git(*args: str) -> bytes:
    return subprocess.check_output(["git", *args], cwd=ROOT, stderr=subprocess.DEVNULL)


def object_id(v: bytes) -> str:
    if not OBJECT_ID.fullmatch(v):
        raise ValueError()
    return v.decode("ascii")


def all_blobs() -> set[str]:
    blobs: set[str] = set()
    # Scan exactly the staged contents, not an arbitrary file tree.
    for item in git("ls-files", "--stage", "-z").split(b"\0"):
        if not item:
            continue
        meta = item.split(b"\t",1)[0].split()
        if len(meta)!=3 or meta[0] not in (b"100644",b"100755") or meta[2]!=b"0":
            raise ValueError()
        blobs.add(object_id(meta[1]))
    # Check every reachable commit's tree, including previously deleted files.
    for commit in git("rev-list", "--all").splitlines():
        for item in git("ls-tree", "-r", "-z", object_id(commit)).split(b"\0"):
            if not item:
                continue
            meta=item.split(b"\t",1)[0].split()
            if len(meta)!=3 or meta[0] not in (b"100644",b"100755") or meta[1]!=b"blob":
                raise ValueError()
            blobs.add(object_id(meta[2]))
    return blobs


def main():
    try:
        blobs=all_blobs()
        if not blobs:
            print("No staged or reachable blobs; scan incomplete.")
            return 2
        matches=0
        for index, oid in enumerate(sorted(blobs),1):
            if int(git("cat-file","-s",oid))>MAX_BLOB:
                print(f"Blob #{index} exceeds the developer scan size limit; scan incomplete.")
                return 2
            for name in scan_bytes(git("cat-file","blob",oid)):
                print(f"Potential {name}: blob #{index}. Values omitted.")
                matches+=1
        print(f"Scanned {len(blobs)} unique index/history blobs; {matches} recognizable credential-pattern findings.")
        return 1 if matches else 0
    except (OSError,ValueError,subprocess.CalledProcessError):
        print("Git index/history scan incomplete.")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
