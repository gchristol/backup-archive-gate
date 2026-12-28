import os
import pathlib
import tempfile
import time
from types import SimpleNamespace
import unittest
from backup_archive_gate import common
from backup_archive_gate.common import Budget, GateError, Limits, open_regular


class BoundsTests(unittest.TestCase):
    def test_mutated_explicit_input_never_completes(self):
        with tempfile.TemporaryDirectory() as temp:
            path=pathlib.Path(temp)/"data.zip"
            path.write_bytes(b"synthetic")
            entered=False
            with self.assertRaises(GateError) as failure:
                with open_regular(path) as (stream,size):
                    entered=True
                    self.assertEqual(stream.read(),b"synthetic")
                    try:
                        path.write_bytes(b"changed length")
                    except PermissionError:
                        self.skipTest("Filesystem prevented concurrent overwrite of the open fixture.")
            self.assertTrue(entered)
            self.assertEqual(failure.exception.code,"INPUT_CHANGED")

    def test_existing_file_rewritten_before_open_is_stable(self):
        with tempfile.TemporaryDirectory() as temp:
            path=pathlib.Path(temp)/"stable.zip"
            path.write_bytes(b"one")
            time.sleep(0.03)
            path.write_bytes(b"two")
            with open_regular(path) as (stream,size):
                self.assertEqual(size,3)
                self.assertEqual(stream.read(),b"two")

    def test_replacement_during_read_is_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            path=pathlib.Path(temp)/"target.zip"
            other=pathlib.Path(temp)/"replacement.zip"
            path.write_bytes(b"original")
            other.write_bytes(b"alternate")
            with self.assertRaises(GateError) as failure:
                with open_regular(path) as (stream,size):
                    self.assertEqual(stream.read(),b"original")
                    try:
                        os.replace(other,path)
                    except PermissionError:
                        self.skipTest("Filesystem prevented replacement of the open fixture.")
            self.assertEqual(failure.exception.code,"INPUT_CHANGED")

    def test_windows_cross_api_ctime_is_not_equivalent_but_identity_is_required(self):
        # CPython issue #157671: Windows lstat and fstat may expose creation
        # time versus change time via st_ctime_ns for the same actual file.
        compare=getattr(common,"_same_open_identity",None)
        self.assertIsNotNone(compare)
        fields={"st_dev":77,"st_ino":123,"st_mode":0o100644,"st_size":4,
                "st_mtime_ns":200,"st_ctime_ns":100,"st_birthtime_ns":100}
        by_path=SimpleNamespace(**fields)
        by_fd=SimpleNamespace(**dict(fields,st_ctime_ns=201))
        self.assertTrue(compare(by_path,by_fd,windows=True))
        self.assertFalse(compare(by_path,by_fd,windows=False))
        # Compare each API's own subsequent view including ctime.
        self.assertNotEqual(common._signature(by_fd),common._signature(SimpleNamespace(**dict(vars(by_fd),st_ctime_ns=202))))
        # A discrepancy in a cross-API identity field must not be ignored.
        for field,value in (("st_dev",78),("st_ino",124),("st_mode",0o040755),
                            ("st_size",5),("st_mtime_ns",203),("st_birthtime_ns",101)):
            with self.subTest(field=field):
                self.assertFalse(compare(by_path,SimpleNamespace(**dict(vars(by_fd),**{field:value})),windows=True))
        for field in ("st_dev","st_ino"):
            with self.subTest(unavailable=field):
                a=SimpleNamespace(**dict(fields,**{field:0}))
                b=SimpleNamespace(**dict(vars(by_fd),**{field:0}))
                self.assertFalse(compare(a,b,windows=True))
        legacy_a=SimpleNamespace(**{k:v for k,v in fields.items() if k!="st_birthtime_ns"})
        legacy_b=SimpleNamespace(**{k:v for k,v in vars(by_fd).items() if k!="st_birthtime_ns"})
        self.assertTrue(compare(legacy_a,legacy_b,windows=True))

    def test_expired_budget_refuses_next_step(self):
        budget=Budget(Limits(),10)
        budget.deadline-=10**9
        with self.assertRaises(GateError) as failure:
            budget.tick()
        self.assertEqual(failure.exception.code,"LIMIT_EXCEEDED")
        self.assertEqual(failure.exception.exit_code,3)


if __name__=="__main__":
    unittest.main()
