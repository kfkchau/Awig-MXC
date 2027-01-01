from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT),str(ROOT/"host")]
import awig_mxc as app
import mxc_trial


class PreviewTests(unittest.TestCase):
    def test_wrong_native_result(self):
        with patch.object(app.subprocess,"run") as launch:
            launch.return_value.stdout = b'{"source_pin":"wrong"}'
            launch.return_value.stderr = b""
            with self.assertRaisesRegex(ValueError,"unexpected native"):
                app.snapshot(ROOT)

    def test_signed_executor_pin_and_local_policy(self):
        self.assertEqual(mxc_trial.HASH,app.LOCK["mxc"]["member_sha256"])
        self.assertIn(mxc_trial.HASH.upper(),(ROOT/"Assert-Mxc.ps1").read_text())
        self.assertIn("$lock.mxc.asset",(ROOT/"Invoke-AwigMxc.ps1").read_text())
        with patch.object(mxc_trial,"windows_root",return_value=ROOT), \
                patch.object(mxc_trial,"system_directory",return_value=ROOT):
            policy = mxc_trial.base_policy(ROOT,["cmd","/d"])
        self.assertEqual(policy["version"],app.LOCK["mxc"]["policy"])
        self.assertFalse(policy["fallback"]["allowDaclMutation"])
        self.assertFalse(policy["process"]["inheritDefaultEnv"])
        self.assertTrue(policy["ui"]["disable"])
        for direction in ("ingress","egress"):
            self.assertEqual(policy["network"][direction]["default"],"deny")
