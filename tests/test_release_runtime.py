from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from io import BytesIO, StringIO
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "host")]
import awig_mxc as app
import broker_profiles
import continuity_mxc
import mxc_trial
import windows_runtime as runtime


class ReleaseRuntimeTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "win32", "Windows cmd diagnostics")
    def test_expected_access_denial_is_localized_and_exact(self):
        message = "Accès refusé."
        formatted = Mock(return_value=message + "\r\n")
        process = SimpleNamespace(returncode=0, wait=Mock())
        transcript = b"DENIED\r\nSTEP1-VALUE\r\nKEPT-VALUE\r\nDONE\r\n"
        with patch.object(runtime.c, "FormatError", formatted):
            localized = message.encode("oem", errors="replace")
            continuity_mxc.verify_client((process, BytesIO(transcript), BytesIO(localized+b"\r\n")), [b"VALUE"])
            formatted.assert_called_once_with(5)
            for invalid in (b"", b"File not found.", localized+b"\r\n"+localized):
                with self.assertRaisesRegex(ValueError, "denial mismatch"):
                    continuity_mxc.verify_client((process, BytesIO(transcript), BytesIO(invalid)), [b"VALUE"])
            with self.assertRaisesRegex(ValueError, "denial mismatch"):
                continuity_mxc.verify_client((process, BytesIO(transcript.replace(b"DENIED", b"OPEN")),
                                              BytesIO(localized)), [b"VALUE"])

    def test_system_paths_are_used_in_policy_and_signature_check(self):
        system = Path("X:/Alternate/Windows/System32")
        windows = system.parent
        with patch.object(mxc_trial, "windows_root", return_value=windows), \
                patch.object(mxc_trial, "system_directory", return_value=system):
            cmd = system / "cmd.exe"
            policy = mxc_trial.base_policy(ROOT, [str(mxc_trial.cmd_path()), "/d"])
        self.assertEqual(policy["process"]["env"][:2], [f"SystemRoot={windows}", f"ComSpec={cmd}"])
        self.assertEqual(policy["process"]["commandLine"], subprocess.list2cmdline([str(cmd), "/d"]))
        with patch.object(app, "executor_bytes", return_value=Path("wxc-exec.exe")), \
                patch.object(app, "system_directory", return_value=system), \
                patch.object(app.subprocess, "run") as invoke:
            app.verify_executor(Path("wxc-exec.exe"))
        self.assertEqual(invoke.call_args.args[0][0], str(system / "WindowsPowerShell/v1.0/powershell.exe"))
        self.assertIs(invoke.call_args.kwargs["stdout"], sys.stderr)

    def test_continuity_stdio_keeps_progress_out_of_report(self):
        pin = app.LOCK["core"]["source_revision"]
        grids = [broker_profiles.expected_grid(profile) for profile in broker_profiles.profiles()]
        receipt = sha256(broker_profiles.packet(pin, "gate-" + "0"*24, grids)).hexdigest()
        proof = dict(source_pin=pin, grids=[dict(grid=grid) for grid in grids], receipt_sha256=receipt)

        def complete(script, args, *, cwd, **options):
            _, pin, batch, digest = args
            report = dict(schema="awig.continuity/2", pin=pin, batch=batch, receipt_sha256=digest,
                          results=[{} for _ in range(6)])
            directory = cwd / "evidence/lite"
            directory.mkdir()
            (directory / f"continuity-{batch}.json").write_text(json.dumps(report), encoding="ascii")

        with patch.object(app, "require_windows"), patch.object(app, "snapshot", return_value=proof), \
                patch.object(app, "verify_executor", return_value=Path("wxc-exec.exe")), \
                patch.object(app, "run_worker", side_effect=complete), \
                patch.object(sys, "argv", ["awig_mxc.py", "--demo-core", "--executor", "wxc-exec.exe"]), \
                redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
            app.main()
        self.assertEqual(json.loads(stdout.getvalue())["schema"], "awig.continuity/2")
        self.assertIn("PASS native core", stderr.getvalue())

    @unittest.skipUnless(sys.platform == "win32", "Windows worker jobs")
    def test_coordinator_timeout_terminates_owned_descendant(self):
        with TemporaryDirectory() as path:
            root = Path(path)
            worker = root / "coordinator.py"
            worker.write_text(
                "from pathlib import Path\n"
                "import subprocess,sys,time\n"
                "child = subprocess.Popen([sys.executable, '-I', '-B', '-c', 'import time;time.sleep(60)'])\n"
                "Path('child.pid').write_text(str(child.pid))\n"
                "time.sleep(60)\n", encoding="ascii"
            )
            with self.assertRaises(subprocess.TimeoutExpired):
                runtime.run_worker(worker, cwd=root, timeout=2)
            pid = int((root / "child.pid").read_text())
            open_process = runtime.kernel_call("OpenProcess", runtime.w.HANDLE, runtime.w.DWORD,
                                               runtime.w.BOOL, runtime.w.DWORD)
            handle = open_process(0x100000, False, pid)
            if handle:
                try:
                    wait = runtime.kernel_call("WaitForSingleObject", runtime.w.DWORD,
                                               runtime.w.HANDLE, runtime.w.DWORD)
                    self.assertEqual(wait(handle, 2000), 0)
                finally:
                    runtime.close_handle(handle)
            else:
                self.assertEqual(runtime.c.get_last_error(), 87)

    @unittest.skipUnless(sys.platform == "win32", "Windows x64 lifetime proof")
    def test_full_n05_cli(self):
        report = subprocess.run([sys.executable, "-I", "-B", str(ROOT / "awig_mxc.py"), "--demo-n05"],
                                capture_output=True, check=True, timeout=100)
        self.assertFalse(report.stderr)
        self.assertIn(b"PASS Windows virtual unwind 41 instruction boundaries", report.stdout)
        self.assertIn(b"PASS Windows open-reader comparisons 132", report.stdout)
        self.assertIn(b"PASS 5 Windows children, 15 requests, 5 policy checks", report.stdout)
