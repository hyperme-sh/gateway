"""Exercise the release workflow's digest contract with synthetic qualification data."""

import os
from pathlib import Path
import subprocess
from textwrap import dedent
import unittest

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github/workflows"
DIGEST = "sha256:" + "a" * 64
OTHER = "sha256:" + "b" * 64


def workflow_block(filename, start, end):
    text = (WORKFLOWS / filename).read_text()
    position = text.index(start)
    return dedent(text[position:text.index(end, position)])


class GatewayPublisher(unittest.TestCase):
    def test_optional_digest_verifies_the_admitted_manifest(self):
        block = workflow_block("release-publish.yml", '          digest=', '          export DOCKER_CONFIG')
        repository = "ghcr.io/hyperme-sh/hypermesh-gateway/runtime"
        for image, expected, allowed in [
            (f"{repository}@{DIGEST}", "", True),
            (f"{repository}@{DIGEST}", DIGEST, True),
            (f"{repository}@{DIGEST}", OTHER, False),
            ("ghcr.io/example/runtime@" + DIGEST, "", False),
        ]:
            with self.subTest(image=image, expected=expected):
                result = subprocess.run(
                    ["bash", "-euc", 'repository="$REPOSITORY"\n' + block + 'printf "%s" "$digest"'],
                    env={**os.environ, "EXPECTED_DIGEST": expected, "ADMITTED_IMAGE": image,
                         "SOURCE_REVISION": "a" * 40, "REPOSITORY": repository},
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(result.returncode == 0, allowed, result.stderr)
                if allowed:
                    self.assertEqual(result.stdout, DIGEST)
