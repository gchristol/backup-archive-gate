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
