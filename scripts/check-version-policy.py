#!/usr/bin/env python3
"""Offline owner-authorized version freeze; no prior release is required."""
import argparse,json,os,pathlib,re,tomllib

def check(root):
    policy=json.loads((root/'.github/version-policy.json').read_text())
    if policy.get('schema') != 1:
        raise ValueError('Unsupported version policy schema')
    for file,expected in policy['versions'].items():
        p=root/file
        data=json.loads(p.read_text()) if p.suffix=='.json' else tomllib.loads(p.read_text())
        actual=data.get('version') if p.suffix=='.json' else data.get('project',data.get('package',{})).get('version')
        if actual!=expected: raise ValueError(f'{file}: version {actual} differs from frozen {expected}; explicit owner authorization required')
        m=re.fullmatch(r'0\.(\d+)\.(\d+)',actual)
        if not m or int(m[1])>=24: raise ValueError(f'{file}: version is outside pre-0.24.0 policy')
    return policy

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root',type=pathlib.Path,default=pathlib.Path(__file__).resolve().parents[1])
    args=parser.parse_args()
    check(args.root)
    print('Local version policy verified.')
