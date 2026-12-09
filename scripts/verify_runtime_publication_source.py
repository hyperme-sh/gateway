"""Find the image qualified by this Gateway repository's package workflow."""

import argparse
import hashlib
import json
import re
import subprocess
import tomllib

REPOSITORY = 'hyperme-sh/gateway'
IMAGE = 'ghcr.io/hyperme-sh/hypermesh-gateway/runtime'
DIGEST = re.compile(r'sha256:[0-9a-f]{64}')
RELEASE_METADATA = {
    '.github/workflows/release-admission.yml',
    '.github/workflows/release-publish.yml',
    'docs/releasing.md',
}
SHA = re.compile(r'[0-9a-f]{40}')
VERSION_TAG = re.compile(r'v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)')
QUALIFIED_JOB = re.compile(r'Qualified OCI (sha256:[0-9a-f]{64})')


def command(*arguments):
    return subprocess.run(arguments, check=True, capture_output=True, timeout=30).stdout


def github(path):
    return json.loads(command('gh', 'api', f'repos/{REPOSITORY}/{path}'))


def git(*arguments):
    return command('git', *arguments)


def release_digest(tag, revision, fetch, download):
    release = fetch(f'releases/tags/{tag}')
    if (release['tag_name'] != tag or release['immutable'] is not True
            or release['prerelease'] is not False or release['draft'] is not False):
        raise ValueError('Expected an immutable published stable release')
    assets = [asset for asset in release['assets'] if asset['name'] == 'runtime-provenance.json']
    if len(assets) != 1:
        raise ValueError('Missing or ambiguous Gateway release provenance')
    payload = download(tag)
    if assets[0]['digest'] != 'sha256:' + hashlib.sha256(payload).hexdigest():
        raise ValueError('Gateway provenance asset checksum differs from the release')
    record = json.loads(payload)
    artifact = record['artifact']
    digest = 'sha256:' + artifact['sha256']
    if (record['schema_version'] != 1 or record['version'] != tag[1:]
            or record['repository'] != REPOSITORY or record['revision'] != revision
            or artifact['kind'] != 'container' or not DIGEST.fullmatch(digest)
            or artifact['uri'] != f'{IMAGE}@{digest}'):
        raise ValueError('Gateway provenance does not match the version and owner image')
    return digest


def download_provenance(tag):
    return command('gh', 'release', 'download', tag, '--repo', REPOSITORY,
                   '--pattern', 'runtime-provenance.json', '--output', '-')


def image_revision(digest):
    config = json.loads(command('skopeo', '--override-os', 'linux', '--override-arch', 'amd64',
                                'inspect', '--config', f'docker://{IMAGE}@{digest}'))
    if config['os'] != 'linux' or config['architecture'] != 'amd64':
        raise ValueError('Unexpected Gateway platform')
    return config['config']['Labels']['org.opencontainers.image.revision']


def verify(tag, *, read_git=git, fetch=github, download=download_provenance, image_source=image_revision):
    if not VERSION_TAG.fullmatch(tag):
        raise ValueError('Expected an exact Gateway version tag')

    revision = read_git('rev-parse', '--verify', f'refs/tags/{tag}^{{commit}}').decode().strip()
    if not SHA.fullmatch(revision):
        raise ValueError('Expected an immutable Gateway tag revision')
    read_git('merge-base', '--is-ancestor', revision, 'HEAD')
    project = tomllib.loads(read_git('show', f'{revision}:pyproject.toml').decode())
    if project['project']['version'] != tag[1:]:
        raise ValueError('Gateway source version differs from the requested tag')

    expected = release_digest(tag, revision, fetch, download)
    source = image_source(expected)
    if not SHA.fullmatch(source):
        raise ValueError('Expected a qualified Gateway image source revision')
    runs = fetch(f'actions/workflows/package.yml/runs?event=push&branch=main&head_sha={source}&per_page=100')
    if runs['total_count'] != 1 or len(runs['workflow_runs']) != 1:
        raise ValueError('Missing or ambiguous Gateway owner package run')
    run = runs['workflow_runs'][0]
    run_id, attempt = run['id'], run['run_attempt']
    if (type(run_id) is not int or run_id <= 0 or type(attempt) is not int or attempt <= 0 or run['head_sha'] != source
            or run['head_branch'] != 'main' or run['event'] != 'push'
            or run['path'] != '.github/workflows/package.yml'
            or run['repository']['full_name'] != REPOSITORY or run['head_repository']['full_name'] != REPOSITORY
            or run['status'] != 'completed' or run['conclusion'] != 'success'):
        raise ValueError('Expected a successful Gateway main package run for the tagged revision')
    read_git('merge-base', '--is-ancestor', source, revision)
    changes = read_git('diff', '--name-only', '-z', '--no-renames', source, revision, '--').decode().split('\0')
    if set(changes) - RELEASE_METADATA - {''}:
        raise ValueError('Gateway tag differs from the owner build outside release metadata')

    response = fetch(f'actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100')
    jobs = response['jobs']
    if response['total_count'] != len(jobs):
        raise ValueError('Incomplete owner build job list')
    qualification = [job for job in jobs if QUALIFIED_JOB.fullmatch(job['name'])]
    package = [job for job in jobs if job['name'] == 'package']
    published = [job for job in jobs if job['name'] == 'publish']
    if any(len(matches) != 1 for matches in (qualification, package, published)):
        raise ValueError('Missing or ambiguous Gateway publication job')
    for job in (*qualification, *package, *published):
        if (job['head_sha'] != source or job['run_id'] != run_id or job['run_attempt'] != attempt
                or job['status'] != 'completed' or job['conclusion'] != 'success'):
            raise ValueError('Expected successful publication jobs for the exact package run attempt')
    digest = QUALIFIED_JOB.fullmatch(qualification[0]['name'])[1]
    if digest != expected:
        raise ValueError('Owner qualification differs from the immutable release manifest')
    return source, digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('tag')
    args = parser.parse_args()
    try:
        revision, digest = verify(args.tag)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        parser.exit(1, f'Gateway publication source rejected: {error}\n')
    print(f'source-revision={revision}\nimage-digest={digest}')


if __name__ == '__main__':
    main()
