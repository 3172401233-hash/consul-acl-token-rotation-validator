import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from consul_acl_token_rotation_validator.acceptance import run_acceptance
from consul_acl_token_rotation_validator.cli import main


class AcceptanceCLITests(unittest.TestCase):
    def test_acceptance_gate_passes_and_writes_reports(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            report = run_acceptance(output_dir=temp_dir, write=True)
            self.assertEqual(report.status, "PASS")
            self.assertGreaterEqual(len(report.checks), 45)
            self.assertTrue(all(check.passed for check in report.checks))

            root = Path(temp_dir)
            for filename in (
                "consul-acl-rotation-report.json",
                "acceptance-summary.json",
                "slo-report.json",
                "memory-pressure-report.json",
                "consul-acl-trace.jsonl",
                "result.json",
            ):
                self.assertTrue((root / filename).is_file(), filename)

            summary = json.loads((root / "acceptance-summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["status"], "PASS")
            self.assertEqual(summary["failed_count"], 0)
            trace = (root / "consul-acl-trace.jsonl").read_text(encoding="utf-8").strip().splitlines()
            self.assertGreater(len(trace), 20)
            for line in trace:
                json.loads(line)

    def test_demo_cli_returns_zero(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            exit_code = main(["demo"])
        self.assertEqual(exit_code, 0)
        payload = json.loads(output.getvalue())
        self.assertTrue(payload["status"] == "PASS")
        self.assertLessEqual(payload["convergence_ms"], 3000)

    def test_pressure_cli_writes_json(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            output_path = Path(temp_dir) / "pressure.json"
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                exit_code = main(["pressure", "--output", str(output_path)])
            self.assertEqual(exit_code, 0)
            report = json.loads(output_path.read_text(encoding="utf-8"))
            self.assertTrue(report["all_passed"])
            printed = json.loads(stdout.getvalue())
            self.assertEqual(printed["case_count"], report["case_count"])


if __name__ == "__main__":
    unittest.main()
