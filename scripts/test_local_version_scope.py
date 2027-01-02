"""Only local manifests participate in the version policy."""
import json
import runpy
import tempfile
import unittest
from pathlib import Path


check = runpy.run_path(str(Path(__file__).with_name("check-version-policy.py")))["check"]


class VersionScope(unittest.TestCase):
    def test_dependency_can_advance_independently(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / ".github").mkdir()
            (root / "VERSION").write_text("0.1")
            config = {"schema": 1, "versions": {"pyproject.toml": "0.2.0"}}
            (root / ".github/version-policy.json").write_text(json.dumps(config))
            manifest = root / "pyproject.toml"
            manifest.write_text('[project]\nname = "local"\nversion = "0.2.0"\n')
            (root / "uv.lock").write_text(
                '[[package]]\nname = "controlplane-identity"\nversion = "1.2.3"\n'
            )
            check(root)
            manifest.write_text('[project]\nname = "local"\nversion = "0.2.1"\n')
            with self.assertRaisesRegex(ValueError, "differs from frozen"):
                check(root)


if __name__ == "__main__":
    unittest.main()
