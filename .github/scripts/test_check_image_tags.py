"""Contract tests for literal image selection rules."""

from pathlib import Path
import runpy
import unittest


CHECKER = runpy.run_path(str(Path(__file__).with_name("check-image-tags.py")))
DIGEST = "sha256:" + "a" * 64


def matching_lines(selector, text):
    return sorted(number for number, value in CHECKER[selector](text.splitlines())
                  if CHECKER["DIGEST"].search(value))


class ImageSelectorTests(unittest.TestCase):
    def test_verified_uv_pin_is_only_allowed_for_copy(self):
        uv = CHECKER["UV_COPY_SOURCE"]
        lines = [
            f"COPY --from={uv} /uv /usr/local/bin/uv",
            f"FROM {uv}",
            f"COPY --from={uv.split('@')[0]}@{DIGEST} /uv /bin/uv",
            f"COPY --from={uv.replace('0.13.17', '0.11.26')} /uv /bin/uv",
            f"COPY --from={uv.replace('astral-sh', 'hyperme-sh')} /uv /bin/uv",
            f"ADD --from={uv} /uv /bin/uv",
        ]
        self.assertEqual(matching_lines("docker_selectors", "\n".join(lines)), [2, 3, 4, 5, 6])
        self.assertEqual(matching_lines("yaml_selectors", f"image: {uv}"), [1])

    def test_dockerfile_selectors(self):
        lines = [
            "FROM python:3.13-slim-bookworm AS build",
            f"# FROM python@{DIGEST}",
            f"LABEL org.opencontainers.image.base.digest={DIGEST}",
            f"ARG BASE=python:3.13@{DIGEST}",
            f"ARG RECORDED_DIGEST={DIGEST}",
            "FROM ${BASE}",
            "FROM --platform=$TARGETPLATFORM \\",
            f"    python@{DIGEST}",
            f"COPY --from=registry.example/uv@{DIGEST} /uv /bin/uv",
            "COPY --from=build /app /app",
            f"RUN --mount=type=cache,target=/temp echo {DIGEST}",
        ]
        self.assertEqual(matching_lines("docker_selectors", "\n".join(lines)), [4, 7, 9])

    def test_yaml_selectors(self):
        lines = [
            "services:",
            "  postgres:",
            "    image: postgres:17",
            f"    recorded_digest: {DIGEST}",
            f"    image: ${{POSTGRES_IMAGE:-postgres:17@{DIGEST}}}",
            f"    # image: postgres@{DIGEST}",
            "  job:",
            "    container: >-",
            f"      'python:3.13@{DIGEST}'",
            f"    container: {{ image: 'python:3.13@{DIGEST}', options: --init }}",
            f"    - uses: docker://alpine@{DIGEST}",
            "    - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567",
            f"    image: {DIGEST}",
            f"    container: {{ image: python:3.13, env: {{ RECORD: '{DIGEST}' }} }}",
            "    image: ghcr.io/${{ format('{0}/{1}', github.repository_owner, 'runtime') }}@" + DIGEST,
        ]
        self.assertEqual(matching_lines("yaml_selectors", "\n".join(lines)), [5, 8, 10, 11, 13, 15])


if __name__ == "__main__":
    unittest.main()
