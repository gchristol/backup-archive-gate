import pathlib
import tempfile
import unittest
from backup_archive_gate.common import Budget, GateError, Limits, open_regular


class BoundsTests(unittest.TestCase):
    def test_mutated_explicit_input_never_completes(self):
        with tempfile.TemporaryDirectory() as temp:
            path=pathlib.Path(temp)/"data.zip"
            path.write_bytes(b"synthetic")
            with self.assertRaises(GateError) as failure:
                with open_regular(path) as (stream,size):
                    self.assertEqual(stream.read(),b"synthetic")
                    path.write_bytes(b"changed length")
            self.assertEqual(failure.exception.code,"INPUT_CHANGED")

    def test_expired_budget_refuses_next_step(self):
        budget=Budget(Limits(),10)
        budget.deadline-=10**9
        with self.assertRaises(GateError) as failure:
            budget.tick()
        self.assertEqual(failure.exception.code,"LIMIT_EXCEEDED")
        self.assertEqual(failure.exception.exit_code,3)


if __name__=="__main__":
    unittest.main()
