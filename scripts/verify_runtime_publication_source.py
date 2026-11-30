"""Find the image qualified by this Gateway repository's package workflow."""

import argparse
import json
import re
import subprocess
import tomllib

REPOSITORY = 'hyperme-sh/gateway'
RELEASE_METADATA = {
    '.github/workflows/release-admission.yml',
    '.github/workflows/release-publish.yml',
    'docs/releasing.md',
    'releases/candidate/contract.json',
    'releases/candidate/oci-source.json',
    'releases/candidate/release.json',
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


def verify(tag, run_id, *, read_git=git, fetch=github):
    if not VERSION_TAG.fullmatch(tag):
        raise ValueError('Expected an exact Gateway version tag')
    if type(run_id) is not int or run_id <= 0:
        raise ValueError('Expected a positive owner qualification run ID')

    revision = read_git('rev-parse', '--verify', f'refs/tags/{tag}^{{commit}}').decode().strip()
    if not SHA.fullmatch(revision):
        raise ValueError('Expected an immutable Gateway tag revision')
    read_git('merge-base', '--is-ancestor', revision, 'HEAD')
    project = tomllib.loads(read_git('show', f'{revision}:pyproject.toml').decode())
    if project['project']['version'] != tag[1:]:
        raise ValueError('Gateway source version differs from the requested tag')

    run = fetch(f'actions/runs/{run_id}')
    attempt, source = run['run_attempt'], run['head_sha']
    if (run['id'] != run_id or type(attempt) is not int or attempt <= 0 or not SHA.fullmatch(source)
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
    return source, digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('tag')
    parser.add_argument('run_id', type=int)
    args = parser.parse_args()
    try:
        revision, digest = verify(args.tag, args.run_id)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        parser.exit(1, f'Gateway publication source rejected: {error}\n')
    print(f'source-revision={revision}\nimage-digest={digest}')


if __name__ == '__main__':
    main()
