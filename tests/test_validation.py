from pathlib import Path
import json
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import awig_mxc as app


class ValidationTests(unittest.TestCase):
    def test_authentication_report_refuses_changed_results(self):
        row = {"mode": "direct", "lineage": "direct parent", "decisions": list(app.DECISIONS),
               "initial": "denied", "grant_reopened": 2, "withdrawal_reopened": 3,
               "authenticated": 4, "verified_replies": 4, "retired": True}
        pin = app.LOCK["validation"]
        report = {"schema": pin["result_schema"], "client": pin["client_sha256"],
                  "pilot": pin["pilot_receipt_sha256"], "executor": None, "observations": [row]}
        app.verify_validation_report(report, connected=False)
        for field, value in (("lineage", "executor parent"), ("decisions", ["allowed"]),
                             ("grant_reopened", 3), ("withdrawal_reopened", 2),
                             ("authenticated", 6), ("verified_replies", 3), ("retired", False)):
            with self.subTest(field=field), patch.dict(row, {field: value}):
                with self.assertRaisesRegex(ValueError, "unexpected authenticated fixture"):
                    app.verify_validation_report(report, connected=False)
        with patch.dict(report, pilot="wrong receipt"):
            with self.assertRaisesRegex(ValueError, "unexpected authenticated fixture report"):
                app.verify_validation_report(report, connected=False)

    def test_validation_stages_reviewed_source_and_checked_client(self):
        with TemporaryDirectory() as temp:
            stage = Path(temp) / "stage"
            app.prepare(stage, authenticated=True)
            self.assertEqual((stage / "tools/authenticated_trial.py").read_bytes(),
                             (ROOT / "host/authenticated_trial.py").read_bytes())
            client = stage / "work/awig-client-01.exe"
            self.assertTrue(app.checked_bytes(client, app.LOCK["validation"]["client_sha256"], 2**20))
            self.assertFalse((stage / "tools/continuity_mxc.py").exists())

    def test_dependency_status_checks_bundled_demo_without_executor(self):
        command = [sys.executable, "-I", "-B", str(ROOT / "awig_mxc.py"), "--check"]
        for flags, expected in (([], "bundled"), (["--demo"], "digest verified")):
            with self.subTest(flags=flags):
                process = subprocess.run([*command, *flags], capture_output=True, check=True)
                status = json.loads(process.stdout)
                self.assertEqual(status["release"], "Awig-MXC 0.1 (Release 1)")
                self.assertEqual(status["seed_revision"], app.LOCK["core"]["source_revision"])
                self.assertEqual(status["mxc"]["status"], "not supplied")
                self.assertEqual(status["demo"], expected)

    def test_existing_output_is_rejected_before_launch(self):
        with TemporaryDirectory() as temp:
            report = Path(temp) / "report.json"
            report.write_text("existing", encoding="utf-8")
            command = [sys.executable, "-I", "-B", str(ROOT / "awig_mxc.py"), "--demo",
                       "--output", str(report)]
            process = subprocess.run(command, capture_output=True)
            self.assertEqual(process.returncode, 2)
            self.assertIn(b"--output needs a new path", process.stderr)
            self.assertEqual(report.read_text(encoding="utf-8"), "existing")
