"""Reproducible, dependency-free release ZIP application builder."""
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import zipfile

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ("__init__.py", "__main__.py", "cli.py", "common.py",
           "manifest.py", "tar_scan.py", "zip_scan.py")


def build(destination: Path):
    # Distribute the complete tracked MIT notice byte-for-byte in every zipapp.
    payload = {
        "__main__.py": b"from backup_archive_gate.cli import main\nraise SystemExit(main())\n",
        "LICENSE": (ROOT / "LICENSE").read_bytes(),
    }
    for name in RUNTIME:
        payload["backup_archive_gate/" + name] = (ROOT/"src"/"backup_archive_gate"/name).read_bytes()
    destination.parent.mkdir(parents=True, exist_ok=True)
    # No directory crawling, source data or credentials are bundled.
    with destination.open("xb") as out:
        with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_STORED) as zf:
            for name, data in sorted(payload.items()):
                item = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
                item.create_system = 3
                item.external_attr = 0o100644 << 16
                zf.writestr(item, data, compress_type=zipfile.ZIP_STORED)
    print(hashlib.sha256(destination.read_bytes()).hexdigest() + "  " + destination.name)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    try:
        build(args.output)
    except FileExistsError:
        p.exit(2, "Output already exists; choose a fresh filename.\n")
