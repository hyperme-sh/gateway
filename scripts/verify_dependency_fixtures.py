"""Verify the complete locked private dependency graph without fetching Git."""
import email.parser
import hashlib
import json
from pathlib import Path
import re
import sys
import tomllib
import zipfile

_PACKAGE = r'(controlplane-[a-z-]+|operator-ban-store|auth-service|spanopticon-models|spanopticon-tests|hypermesh-ticket|user-service)'
_REV = r'(?:v\d+\.\d+\.\d+|[0-9a-f]{40})'
_REPO_ALIASES = {
    'hypermesh-ticket': 'ticket',
    'operator-ban-store': 'user-service',
    'spanopticon-models': 'controlplane-models',
    'spanopticon-tests': 'controlplane-tests',
    'controlplane-legacy-auth-bridge': 'controlplane-identity',
}
_SUFFIX_ALIASES = {
    'operator-ban-store': '#subdirectory=core/user-service/contracts',
    'user-service': '#subdirectory=core/user-service',
    'controlplane-legacy-auth-bridge': '#subdirectory=compatibility',
}


def parse_pin(requirement):
    match = re.fullmatch(
        rf'{_PACKAGE} @ git\+https://github.com/hyperme-sh/([a-z-]+)\.git@({_REV})'
        r'(#subdirectory=(?:core/user-service/contracts|core/user-service|compatibility))?',
        requirement,
    )
    if not match:
        raise ValueError('Unsupported dependency pin')
    name, repo, revision, subdirectory = match.groups()
    expected_repo = _REPO_ALIASES.get(name, name)
    expected_suffix = _SUFFIX_ALIASES.get(name)
    if repo != expected_repo or subdirectory != expected_suffix:
        raise ValueError('Unexpected dependency owner or subdirectory')
    return name, revision


def lock_commit(entry):
    git = entry['source']['git']
    return git.rsplit('#', 1)[-1]


def verify(root):
    root = Path(root)
    directory = root / 'tests_artifacts/dependencies'
    records = json.loads((directory / 'manifest.json').read_text())['dependencies']
    project = tomllib.loads((root / 'pyproject.toml').read_text())
    lock = tomllib.loads((root / 'uv.lock').read_text())
    locked = {}
    for entry in lock['package']:
        if 'git' in entry['source']:
            if entry['name'] in locked:
                raise ValueError('Ambiguous locked dependency')
            locked[entry['name']] = entry
    if not locked or len(records) != len(locked) or {r['distribution'] for r in records} != set(locked):
        raise ValueError('Fixture inventory differs from locked dependencies')

    def references(requirements, *, transitive=False):
        children = set()
        for requirement in requirements:
            if 'git+' not in requirement:
                continue
            base, separator, marker = requirement.partition(' ; ')
            if separator:
                if not re.fullmatch(r"extra == (['\"])[a-z0-9-]+\1", marker):
                    raise ValueError('Unsupported conditional dependency')
                continue
            name, revision = parse_pin(base)
            if name not in locked:
                raise ValueError('Declared dependency differs from locked dependency')
            git_url = locked[name]['source']['git']
            locked_tag = git_url.split('rev=')[1].split('#')[0]
            override = f"{name} @ git+https://github.com/hyperme-sh/{name}.git@{locked_tag}"
            if (transitive and name == 'controlplane-identity' and locked_tag == lock_commit(locked[name])
                    and override in project['tool']['uv'].get('override-dependencies', [])):
                revision = locked_tag
            if revision not in {locked_tag, lock_commit(locked[name])}:
                raise ValueError('Declared dependency differs from locked dependency')
            children.add(name)
        return children

    roots = references(
        project['project']['dependencies'] + project.get('dependency-groups', {}).get('dev', [])
    )
    graph, wheels = {}, []
    for record in records:
        name = record['distribution']
        commit = lock_commit(locked[name])
        if not re.fullmatch('[0-9a-f]{40}', record['dependency_revision']) or record['artifact_revision'] != commit:
            raise ValueError('Fixture does not match dependency revision')
        if locked[name]['version'] != record['version']:
            raise ValueError('Fixture does not match locked dependency')
        filename = record['wheel']
        if Path(filename).name != filename or not filename.endswith('.whl'):
            raise ValueError('Fixture must stay in its directory')
        wheel = directory / filename
        if not wheel.resolve().is_relative_to(directory.resolve()):
            raise ValueError('Fixture escapes directory')
        if hashlib.sha256(wheel.read_bytes()).hexdigest() != record['sha256']:
            raise ValueError('Fixture digest mismatch')
        with zipfile.ZipFile(wheel) as archive:
            names = archive.namelist()
            metadata = [n for n in names if n.endswith('.dist-info/METADATA')]
            if len(names) != len(set(names)) or len(metadata) != 1:
                raise ValueError('Ambiguous wheel metadata')
            info = email.parser.BytesParser().parsebytes(archive.read(metadata[0]))
            if info.get_all('Name') != [name] or info.get_all('Version') != [record['version']]:
                raise ValueError('Fixture metadata differs from dependency')
            requirements = info.get_all('Requires-Dist', [])
            if sorted(value for value in requirements if 'git+' in value) != record.get('declared_git_requirements'):
                raise ValueError('Fixture declared dependency metadata differs from manifest')
            graph[name] = references(requirements, transitive=True)
        wheels.append(wheel.resolve())
    reached, pending = set(), list(roots)
    while pending:
        name = pending.pop()
        if name not in reached:
            reached.add(name)
            pending.extend(graph[name])
    if reached != set(locked):
        raise ValueError('Unreachable private dependency fixture')
    return wheels


if __name__ == '__main__':
    print('\n'.join(str(p) for p in verify(sys.argv[1])))