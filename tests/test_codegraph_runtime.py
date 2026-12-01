from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from codegraph_runtime import cli_environment, download_bundle


class CodeGraphInstallerTest(unittest.TestCase):
    def test_mismatched_archive_is_rejected(self):
        with TemporaryDirectory() as root, patch("urllib.request.urlopen", return_value=BytesIO(b"bad archive")):
            with self.assertRaisesRegex(ValueError, "integrity"):
                download_bundle("linux-x64", Path(root) / "bundle.tgz", lambda: None)

    def test_checkout_path_and_relative_helpers_are_excluded(self):
        with TemporaryDirectory() as root:
            project = Path(root).resolve()
            alias = project.parent / (project.name + "-alias")
            alias.symlink_to(project, target_is_directory=True)
            try:
                with patch("os.get_exec_path", return_value=[".", "", "bin", str(project), str(alias), "/usr/bin"]):
                    env = cli_environment(project, root)
                self.assertEqual(env["PATH"], "/usr/bin")
                self.assertEqual(env["CODEGRAPH_TELEMETRY"], "0")
            finally:
                alias.unlink()
