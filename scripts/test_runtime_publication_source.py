"""Contract fixtures for owner-side Gateway image publication."""

import hashlib
import json
import unittest
from unittest.mock import Mock

import verify_runtime_publication_source as policy


class RuntimePublicationSourceTest(unittest.TestCase):
    def setUp(self):
        self.tag = 'v0.2.1'
        self.revision = 'a' * 40
        self.digest = 'sha256:' + 'b' * 64
        self.record = {'schema_version': 1, 'repository': policy.REPOSITORY, 'revision': self.revision,
                       'version': '0.2.1', 'artifact': {'kind': 'container', 'sha256': self.digest[7:],
                                                      'uri': f'{policy.IMAGE}@{self.digest}'}}
        self.asset = {'name': 'runtime-provenance.json'}
        self.release = {'tag_name': self.tag, 'draft': False, 'prerelease': False, 'immutable': True,
                        'assets': [self.asset]}
        self.bind_asset()
        self.source = self.revision
        self.changes = b''
        self.project = b'[project]\nversion = "0.2.1"\n'
        self.run = {
            'id': 42, 'run_attempt': 2, 'head_sha': self.revision, 'event': 'push', 'head_branch': 'main',
            'repository': {'full_name': policy.REPOSITORY}, 'head_repository': {'full_name': policy.REPOSITORY},
            'path': '.github/workflows/package.yml', 'status': 'completed', 'conclusion': 'success',
        }
        self.runs = {'total_count': 1, 'workflow_runs': [self.run]}
        self.jobs = {'total_count': 3, 'jobs': [
            {'name': name, 'head_sha': self.revision, 'status': 'completed', 'conclusion': 'success',
             'run_id': 42, 'run_attempt': 2}
            for name in ('package', 'publish', f'Qualified OCI {self.digest}')
        ]}
        self.read_git = Mock(side_effect=self.fake_git)
        self.fetch = Mock(side_effect=self.fake_fetch)

    def fake_git(self, *args):
        return {'rev-parse': self.revision.encode(), 'show': self.project, 'merge-base': b'', 'diff': self.changes}[args[0]]

    def bind_asset(self):
        self.payload = json.dumps(self.record).encode()
        self.asset['digest'] = 'sha256:' + hashlib.sha256(self.payload).hexdigest()

    def fake_fetch(self, path):
        return {f'releases/tags/{self.tag}': self.release,
                f'actions/workflows/package.yml/runs?event=push&branch=main&head_sha={self.source}&per_page=100':
                self.runs,
                'actions/runs/42/attempts/2/jobs?per_page=100': self.jobs}[path]

    def verify(self, tag=None):
        return policy.verify(tag or self.tag, read_git=self.read_git, fetch=self.fetch,
                             download=lambda _: self.payload, image_source=self.read_source)

    def read_source(self, digest):
        self.assertEqual(digest, self.digest)
        return self.source

    def test_requires_immutable_verified_release_provenance(self):
        self.release['immutable'] = False
        with self.assertRaisesRegex(ValueError, 'immutable published'):
            self.verify()
        self.release['immutable'] = True
        self.release['assets'].append(self.asset)
        with self.assertRaisesRegex(ValueError, 'ambiguous Gateway release'):
            self.verify()
        self.release['assets'].pop()
        self.payload += b' '
        with self.assertRaisesRegex(ValueError, 'checksum differs'):
            self.verify()
        self.record['revision'] = 'f' * 40
        self.bind_asset()
        with self.assertRaisesRegex(ValueError, 'does not match'):
            self.verify()

    def test_refuses_ambiguous_run_and_wrong_qualified_manifest(self):
        self.runs['total_count'] = 2
        with self.assertRaisesRegex(ValueError, 'ambiguous Gateway owner package run'):
            self.verify()
        self.runs['total_count'] = 1
        self.jobs['jobs'][2]['name'] = 'Qualified OCI sha256:' + 'c' * 64
        with self.assertRaisesRegex(ValueError, 'differs from the immutable'):
            self.verify()

    def test_binds_an_exact_version_tag_to_its_owner_run(self):
        self.assertEqual(self.verify(), (self.revision, self.digest))
        self.read_git.assert_any_call('rev-parse', '--verify', f'refs/tags/{self.tag}^{{commit}}')
        self.read_git.assert_any_call('merge-base', '--is-ancestor', self.revision, 'HEAD')
        self.read_git.assert_any_call('show', f'{self.revision}:pyproject.toml')

    def test_refuses_moving_tags_and_wrong_source_version(self):
        with self.assertRaisesRegex(ValueError, 'exact Gateway version'):
            self.verify('test')
        with self.assertRaisesRegex(ValueError, 'source version differs'):
            self.verify('v0.2.2')
        self.fetch.assert_not_called()

    def test_refuses_wrong_run_or_ambiguous_qualification(self):
        for field, value in (('event', 'pull_request'), ('head_sha', 'invalid'), ('id', 0)):
            with self.subTest(field=field):
                original = self.run[field]
                self.run[field] = value
                with self.assertRaisesRegex(ValueError, 'successful Gateway main package run'):
                    self.verify()
                self.run[field] = original
        self.jobs['jobs'][0]['name'] = self.jobs['jobs'][1]['name']
        with self.assertRaisesRegex(ValueError, 'Missing or ambiguous'):
            self.verify()

    def test_refuses_jobs_from_a_different_attempt(self):
        self.jobs['jobs'][1]['run_attempt'] = 1
        with self.assertRaisesRegex(ValueError, 'exact package run attempt'):
            self.verify()

    def test_qualified_ancestor_can_differ_only_in_release_metadata(self):
        source = 'd' * 40
        self.source = source
        self.run['head_sha'] = source
        for job in self.jobs['jobs']:
            job['head_sha'] = source
        self.changes = b'docs/releasing.md\0'
        self.assertEqual(self.verify(), (source, self.digest))
        self.read_git.assert_any_call('merge-base', '--is-ancestor', source, self.revision)
        self.changes = b'pyproject.toml\0'
        with self.assertRaisesRegex(ValueError, 'outside release metadata'):
            self.verify()
