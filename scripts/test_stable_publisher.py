"""Exercise the stable publisher with synthetic image and registry responses."""

import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
from textwrap import dedent
import unittest

WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/release-publish.yml"
REPOSITORY = "ghcr.io/hyperme-sh/hypermesh-gateway/runtime"
REVISION = "a" * 40
SOURCE = f"{REPOSITORY}:sha-{REVISION}"
TARGET = f"{REPOSITORY}:v0.2.1"
MANIFEST = '{"schemaVersion":2}'
DIGEST = "sha256:" + hashlib.sha256(MANIFEST.encode()).hexdigest()
OTHER = "sha256:" + "b" * 64

DOCKER = r"""#!/bin/bash
set -euo pipefail
case "$1 ${2:-}" in
  "manifest inspect")
    case "$TARGET_STATE" in
      present) exit 0 ;;
      absent) echo "no such manifest: $3" >&2 ;;
      denied) echo 'denied' >&2 ;;
    esac
    exit 1
    ;;
  "buildx imagetools")
    printf '%s\n' "$TARGET_DIGEST"
    ;;
  *) exit 2 ;;
esac
"""

SKOPEO = r"""#!/bin/bash
set -euo pipefail
case "$*" in
  "login --authfile $DOCKER_CONFIG/config.json --username fixture --password-stdin ghcr.io")
    cat >/dev/null
    ;;
  "copy --authfile $DOCKER_CONFIG/config.json --all --preserve-digests docker://"*" dir:$DOCKER_CONFIG/qualified")
    printf 'fetch %s\n' "$6" >> "$COPY_LOG"
    printf '%s' "$SOURCE_MANIFEST" > "${7#dir:}/manifest.json"
    ;;
  "copy --authfile $DOCKER_CONFIG/config.json --all --preserve-digests dir:$DOCKER_CONFIG/qualified docker://"*)
    printf 'publish %s\n' "$7" >> "$COPY_LOG"
    ;;
  "--override-os linux --override-arch amd64 inspect --config dir:$DOCKER_CONFIG/qualified")
    printf '{"os":"linux","architecture":"amd64","config":{"Labels":{"org.opencontainers.image.revision":"%s"}}}' "$IMAGE_REVISION"
    ;;
  *) exit 2 ;;
esac
"""


class GatewayPublisher(unittest.TestCase):
    def run_publisher(self, **overrides):
        block = dedent(WORKFLOW.read_text().split("        run: |\n", 1)[1])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, script in [("docker", DOCKER), ("skopeo", SKOPEO)]:
                path = root / name
                path.write_text(script)
                path.chmod(0o700)
            log = root / "copies"
            log.touch()
            summary = root / "summary"
            summary.touch()
            result = subprocess.run(
                ["bash", "-c", block],
                env={
                    **os.environ,
                    "PATH": f"{root}:{os.environ['PATH']}",
                    "RUNNER_TEMP": directory,
                    "GITHUB_STEP_SUMMARY": str(summary),
                    "GITHUB_ACTOR": "fixture",
                    "GH_TOKEN": "fixture",
                    "COPY_LOG": str(log),
                    "VERSION_TAG": "v0.2.1",
                    "EXPECTED_DIGEST": "",
                    "ADMITTED_IMAGE_REFERENCE": SOURCE,
                    "ADMITTED_IMAGE_DIGEST": DIGEST,
                    "SOURCE_REVISION": REVISION,
                    "SOURCE_MANIFEST": MANIFEST,
                    "IMAGE_REVISION": REVISION,
                    "TARGET_STATE": "absent",
                    "TARGET_DIGEST": DIGEST,
                    **overrides,
                },
                capture_output=True, text=True, check=False, timeout=5,
            )
            return result, log.read_text().splitlines(), summary.read_text()

    def test_publishes_verified_snapshot_of_qualified_tag(self):
        for expected in ("", DIGEST):
            with self.subTest(expected=expected):
                result, copies, summary = self.run_publisher(EXPECTED_DIGEST=expected)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(copies, [f"fetch docker://{SOURCE}", f"publish docker://{TARGET}"])
                self.assertEqual(summary, f"{TARGET} identifies {DIGEST} from {REVISION}\n")

    def test_rejects_invalid_admission_outputs_before_fetch(self):
        for overrides in (
            {"ADMITTED_IMAGE_REFERENCE": f"{REPOSITORY}@{DIGEST}"},
            {"ADMITTED_IMAGE_REFERENCE": f"{REPOSITORY}:sha-{'b' * 40}"},
            {"ADMITTED_IMAGE_REFERENCE": f"ghcr.io/example/runtime:sha-{REVISION}"},
            {"ADMITTED_IMAGE_DIGEST": ""},
            {"EXPECTED_DIGEST": OTHER},
        ):
            with self.subTest(**overrides):
                result, copies, _ = self.run_publisher(**overrides)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(copies, [])

    def test_rejects_unverified_source_before_publish(self):
        for overrides in ({"SOURCE_MANIFEST": "{}"}, {"IMAGE_REVISION": "b" * 40}):
            with self.subTest(**overrides):
                result, copies, _ = self.run_publisher(**overrides)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(copies, [f"fetch docker://{SOURCE}"])

    def test_verifies_existing_tag_without_replacing_it(self):
        for digest, allowed in ((DIGEST, True), (OTHER, False)):
            with self.subTest(digest=digest):
                result, copies, _ = self.run_publisher(TARGET_STATE="present", TARGET_DIGEST=digest)
                self.assertEqual(result.returncode == 0, allowed, result.stderr)
                self.assertEqual(copies, [f"fetch docker://{SOURCE}"])

    def test_lookup_error_does_not_trigger_publish(self):
        result, copies, _ = self.run_publisher(TARGET_STATE="denied")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(copies, [f"fetch docker://{SOURCE}"])

    def test_verifies_digest_after_publish(self):
        result, copies, _ = self.run_publisher(TARGET_DIGEST=OTHER)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(copies, [f"fetch docker://{SOURCE}", f"publish docker://{TARGET}"])
