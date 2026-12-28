# Release verification

From a clean source checkout, use Python 3.11 or newer with zlib. The runtime uses only the standard library. No dependency installation or registry deployment is required.

~~~sh
PYTHONPATH=src python -m unittest discover -s tests -v
python tools/scan_secrets.py
python tools/build_zipapp.py --output dist/backup-archive-gate.pyz
python tools/build_zipapp.py --output dist/rebuild.pyz
python -c "from pathlib import Path; assert Path('dist/backup-archive-gate.pyz').read_bytes() == Path('dist/rebuild.pyz').read_bytes(); print('Byte-identical')"
python dist/backup-archive-gate.pyz --version
~~~

Run in a clean checkout; output files must not already exist. The zipapp file list is explicit, ordered and uses ZIP_STORED, fixed ZIP dates, Unix mode bits and LF source line endings. Intended release assets: the .pyz file and its SHA256SUMS.txt. No backup data or examples are embedded in the zipapp.

Compare the downloaded release asset to the published checksum, independently review the source, and run synthetic smoke tests before handling private archives. The checksum does not prove authorship. CI must be inspected separately; do not report OS combinations that have not actually run.
