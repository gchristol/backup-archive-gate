import hashlib
import importlib.util
import pathlib
import subprocess
import sys
import tempfile
import unittest
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[1]


class ToolTests(unittest.TestCase):
    def test_reproducible_zipapp_and_allowlist(self):
        with tempfile.TemporaryDirectory() as dirpath:
            a,b = [pathlib.Path(dirpath)/name for name in ("one.pyz","two.pyz")]
            for path in (a,b):
                p=subprocess.run([sys.executable,str(ROOT/"tools/build_zipapp.py"),"--output",str(path)],
                                 capture_output=True,timeout=20,cwd=ROOT)
                self.assertEqual(p.returncode,0,p.stdout+p.stderr)
            self.assertEqual(hashlib.sha256(a.read_bytes()).digest(),hashlib.sha256(b.read_bytes()).digest())
            with zipfile.ZipFile(a) as zf:
                self.assertEqual(set(zf.namelist()),{"LICENSE","__main__.py",
                    "backup_archive_gate/__init__.py","backup_archive_gate/__main__.py",
                    "backup_archive_gate/cli.py","backup_archive_gate/common.py",
                    "backup_archive_gate/manifest.py","backup_archive_gate/tar_scan.py",
                    "backup_archive_gate/zip_scan.py"})
            p=subprocess.run([sys.executable,str(a),"--version"],capture_output=True,timeout=10)
            self.assertEqual(p.returncode,0,p.stderr)
            self.assertIn(b"0.1.0",p.stdout)
            before=a.read_bytes()
            p=subprocess.run([sys.executable,str(ROOT/"tools/build_zipapp.py"),"--output",str(a)],
                             capture_output=True,timeout=10,cwd=ROOT)
            self.assertNotEqual(p.returncode,0)
            self.assertEqual(a.read_bytes(),before)

    def test_embedded_mit_license_matches_complete_source_and_fixed_metadata(self):
        # A name-only check would miss a truncated or substituted notice.
        source=(ROOT/"LICENSE").read_bytes()
        self.assertIn(b"MIT License",source)
        self.assertIn(b"THE SOFTWARE IS PROVIDED",source)
        with tempfile.TemporaryDirectory() as dirpath:
            archive=pathlib.Path(dirpath)/"license-check.pyz"
            p=subprocess.run([sys.executable,str(ROOT/"tools/build_zipapp.py"),"--output",str(archive)],
                             capture_output=True,timeout=20,cwd=ROOT)
            self.assertEqual(p.returncode,0,p.stdout+p.stderr)
            with zipfile.ZipFile(archive) as zf:
                embedded=zf.read("LICENSE")
                self.assertEqual(embedded,source)
                self.assertEqual(hashlib.sha256(embedded).digest(),hashlib.sha256(source).digest())
                meta=zf.getinfo("LICENSE")
                self.assertEqual(meta.date_time,(2026,1,1,0,0,0))
                self.assertEqual(meta.create_system,3)
                self.assertEqual(meta.external_attr>>16,0o100644)
                self.assertEqual(meta.compress_type,zipfile.ZIP_STORED)

    def test_secret_scanner_synthetic_pattern(self):
        path=ROOT/"tools/scan_secrets.py"
        self.assertTrue(path.is_file())
        spec=importlib.util.spec_from_file_location("scan_secrets",path)
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        synthetic=b"gh"+b"p_"+b"A"*36
        self.assertEqual(module.scan_bytes(synthetic),["github-token"])
        self.assertNotIn(synthetic.decode(),repr(module.scan_bytes(synthetic)))
        self.assertEqual(module.scan_bytes(b"No real credential here."),[])


if __name__=="__main__":
    unittest.main()
