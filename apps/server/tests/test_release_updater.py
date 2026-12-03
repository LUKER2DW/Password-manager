"""Host updater regressions. Docker and HTTP are simulated."""

import importlib.util
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

if sys.platform == "win32":
    sys.modules.setdefault("fcntl", types.ModuleType("fcntl"))

spec = importlib.util.spec_from_file_location(
    "release_updater", Path(__file__).resolve().parents[1] / "update-release.py",
)
updater = importlib.util.module_from_spec(spec)
spec.loader.exec_module(updater)


class ReleaseUpdateTest(unittest.TestCase):
    def test_unsigned_release_is_refused_before_image_verification(self):
        metadata = json.dumps({"tag_name": "v1.2.3", "draft": False, "prerelease": False}).encode()
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(updater, "fetch", side_effect=[metadata, b"{}", b"bad signature"]):
                with patch.object(updater.subprocess, "run", return_value=types.SimpleNamespace(returncode=1)):
                    with self.assertRaisesRegex(ValueError, "no trusted signature"):
                        updater.latest(Path(directory))

    def test_failed_health_check_reinstalls_previous_compose(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "compose.yaml"
            path.write_text("previous\n")
            commands = []

            def run(*args):
                if "up" in args:
                    commands.append(path.read_text())
                    self.assertIn("--no-deps", args)
                    self.assertIn("never", args)

            def write(file, text, _metadata):
                file.write_text(text)

            with patch.object(updater, "run", side_effect=run):
                with patch.object(updater, "write_compose", side_effect=write):
                    with patch.object(updater, "verify_health", side_effect=[RuntimeError("unhealthy"), None]):
                        with self.assertRaisesRegex(RuntimeError, "previous image passed"):
                            updater.compose_update(path, "previous\n", "candidate\n", "vault-server", 8750)
            self.assertEqual(commands, ["candidate\n", "previous\n"])
            self.assertEqual(path.read_text(), "previous\n")


if __name__ == "__main__":
    unittest.main()
