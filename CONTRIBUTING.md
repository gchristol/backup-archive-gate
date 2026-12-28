# Contributing

Keep the code small, offline and read-only. No extraction APIs, network requests, executing commands from archive fields, automatic file discovery, or silently skipping unsupported records. New supported archive features require primary-format documentation and adversarial regression tests. Keep diagnostics fixed-text; never log raw input names, contents or credentials. Use only synthetic archives/manifests in this repository.

Development (Python 3.11+ with standard zlib):

~~~sh
PYTHONPATH=src python -m unittest discover -s tests -v
python tools/build_zipapp.py --output dist/backup-archive-gate.pyz
git add <explicit source paths>
python tools/scan_secrets.py
~~~

On PowerShell, set $env:PYTHONPATH = "src" first. The developer scanner checks recognizable secret formats in index and reachable history, not arbitrary private data or authenticity. Never stage real backups, manifests, keys, or personal paths. The CI workflow checks Linux/macOS/Windows and Python 3.11/3.14 with read-only permissions and pinned official actions. See SECURITY.md for reporting vulnerabilities.
