# Exercise registry version creation without any registry or Azure access.

from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = (ROOT / '.github/workflows/package.yml').read_text()
PUBLISH = (ROOT / '.github/workflows/publish-azure-runtime.yml').read_text()


class AzureRuntimeContract(unittest.TestCase):
    def test_registry_is_required(self):
        workflow = PUBLISH
        self.assertIn('ACR_NAME: ${{ vars.ACR_NAME }}', workflow)
        self.assertIn(': "${ACR_NAME:?}"', workflow)

    def test_publication_runs_only_for_main_push_and_leaves_deploy_to_infra(self):
        trigger = WORKFLOW.split("permissions:", 1)[0]
        self.assertIn("branches: [main]", trigger)
        self.assertNotIn("tags:", trigger)
        self.assertNotIn("workflow_run:", trigger)
        self.assertIn("queue: max", WORKFLOW)
        self.assertIn("needs: [tag, publish]", WORKFLOW)
        self.assertNotIn("INFRA_TEST_DISPATCH_TOKEN", WORKFLOW + PUBLISH)
        self.assertNotIn("service-tag-published", WORKFLOW + PUBLISH)
        self.assertIn("scripts/mirror-test-image.sh", PUBLISH)
        self.assertNotIn("gh release", WORKFLOW + PUBLISH)

    def test_release_line_numbers_and_retry(self):
        select_tag = runpy.run_path(ROOT / "scripts/allocate-test-tag.py")["select_tag"]
        tags = ["v0.1.2", "v0.1.9", "v0.1.10", "v0.1.11-rc.1", "v0.2.20", "v0.1.099"]
        self.assertEqual(select_tag("0.1", tags, []), ("v0.1.11", True))
        self.assertEqual(select_tag("0.1", tags, ["v0.1.9"]), ("v0.1.9", False))
        self.assertEqual(select_tag("0.3", tags, []), ("v0.3.0", True))
        with self.assertRaises(ValueError):
            select_tag("0.1.5", tags, [])
        with self.assertRaises(ValueError):
            select_tag("0.1", tags, ["v0.1.2", "v0.1.9"])

    def test_version_copy_distinguishes_missing_drift_and_provider_failure(self):
        script = (ROOT / "scripts/mirror-test-image.sh").read_text()
        definitions = script.split('\nensure_version "$source_ref:$version"', 1)[0]
        definitions = definitions[definitions.index("digest_of()"):]
        mock = r'''
docker() {
  case "$1 $2 $3" in
    'buildx imagetools inspect')
      [[ "$6" == '{{.Manifest.Digest}}' ]] || return 8
      if [[ -f "$CALLS" ]]; then printf '%s\n' "$DIGEST"; return; fi
      case "$STATUS" in
        exact) printf '%s\n' "$DIGEST";;
        drift) printf 'sha256:%064d\n' 2;;
        missing) printf 'ERROR: %s: not found\n' "$4" >&2; return 1;;
        unauthorized) printf 'ERROR: authentication required\n' >&2; return 1;;
      esac ;;
    'buildx imagetools create') printf '%s\n' "$*" > "$CALLS";;
    *) return 9;;
  esac
}
'''
        with tempfile.TemporaryDirectory() as temp:
            for status, success, copy in (
                    ('exact', True, False), ('drift', False, False),
                    ('missing', True, True), ('unauthorized', False, False)):
                with self.subTest(status=status):
                    calls = Path(temp) / status
                    result = subprocess.run(
                        ['bash', '-euo', 'pipefail', '-c',
                         mock + definitions + '\nensure_version "fixture.azurecr.io/test:v1.2.3"'],
                        env={'STATUS': status, 'DIGEST': 'sha256:' + 'a' * 64,
                             'DOCKER_CONFIG': temp, 'digest': 'sha256:' + 'a' * 64,
                             'source_ref': 'fixture.example.org/image', 'CALLS': str(calls)},
                        capture_output=True, text=True, check=False,
                    )
                    self.assertEqual(result.returncode == 0, success, result.stderr)
                    self.assertEqual(calls.exists(), copy)


if __name__ == '__main__':
    unittest.main()
