from io import BytesIO
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import awig_mxc as app


class BundledDemoTests(unittest.TestCase):
    def test_public_assets_stage_for_both_modes(self):
        for authenticated in (False, True):
            with self.subTest(authenticated=authenticated), TemporaryDirectory() as tmp:
                folder = Path(tmp)
                app.prepare(folder, authenticated=authenticated)
                self.assertTrue((folder / app.DEMO_NATIVE / "n03.json").is_file())
                self.assertTrue((folder / app.DEMO_NATIVE / "awig-n05.dll").is_file())
                self.assertEqual((folder / "work/awig-client-01.exe").exists(), authenticated)

    def test_public_bundle_rejects_unexpected_members(self):
        raw = BytesIO()
        with ZipFile(raw, "w") as archive:
            archive.writestr("unexpected", b"unused fixture")
        with TemporaryDirectory() as tmp, patch.object(app, "demo_inputs", return_value=(raw.getvalue(), b"")):
            with self.assertRaisesRegex(ValueError, "unexpected demo bundle members"):
                app.prepare(Path(tmp), authenticated=True)

    def test_public_inputs_reject_changed_bytes_before_extraction(self):
        for asset in ("member", "frames"):
            with self.subTest(asset=asset), TemporaryDirectory() as tmp:
                root = Path(tmp)
                pin = app.LOCK["demo"]
                checked = {key: (ROOT / pin[key]).read_bytes() for key in ("member", "frames")}
                checked[asset] += b"changed bytes"
                for key, data in checked.items():
                    path = root / pin[key]
                    path.parent.mkdir(exist_ok=True)
                    path.write_bytes(data)
                with patch.object(app, "ROOT", root), patch.object(app, "ZipFile") as unzip:
                    with self.assertRaisesRegex(ValueError, "unrecognized dependency bytes"):
                        app.prepare(root / "stage")
                    unzip.assert_not_called()
