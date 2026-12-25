#!/usr/bin/env python3
"""Conservative prepublication check; reports locations, never matched values."""
import argparse
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent
PRIVATE_KEY_RE = re.compile(rb'-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----')
PATTERNS = {
    'private-key': PRIVATE_KEY_RE,
    'age-identity': re.compile(rb'AGE-SECRET-KEY-1[A-Z0-9]{40,}', re.IGNORECASE),
    'github-token': re.compile(rb'(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})'),
    'cloudflare-token': re.compile(rb'cfut_[A-Za-z0-9_-]{25,}'),
    'personal-windows-path': re.compile(
        rb'(?:[A-Za-z]:(?:[\\/]{1,2})|/mnt/[a-z]/)Users(?:[\\/]{1,2})(?!Public(?:[\\/]|$)|USER(?:[\\/]|$)|<|example)[^\s"\n]+'
    ),
}
SKIP = {'.git', '__pycache__', '.venv', 'site', 'dist'}


def is_reparse_point(path):
    if path.is_symlink():
        return True
    checker = getattr(path, 'is_junction', None)
    return bool(checker and checker())


def _byte_variants(data):
    yield data
    if data.startswith((b'\xff\xfe\x00\x00', b'\x00\x00\xfe\xff')):
        try:
            yield data.decode('utf-32').encode('utf-8')
        except UnicodeDecodeError:
            pass
    elif data.startswith((b'\xff\xfe', b'\xfe\xff')):
        try:
            yield data.decode('utf-16').encode('utf-8')
        except UnicodeDecodeError:
            pass


def findings(path, data, denied=()):
    matched = set()
    for variant in _byte_variants(data):
        for name, pattern in PATTERNS.items():
            if pattern.search(variant):
                matched.add(name)
        if any(value.encode('utf-8') in variant for value in denied if value):
            matched.add('private-denylist')
    return [{'file': path, 'rule': name} for name in sorted(matched)]


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--deny-file', help='Private JSON array of values; must be outside repository')
    args = p.parse_args()
    denied = []
    if args.deny_file:
        path = Path(args.deny_file).resolve()
        if ROOT in path.parents:
            raise ValueError('Private denylist must be outside repository')
        denied = json.loads(path.read_text(encoding='utf-8'))
    result = []
    for path in ROOT.rglob('*'):
        rel = path.relative_to(ROOT)
        if rel.parts and rel.parts[0] in SKIP:
            continue
        if '__pycache__' in rel.parts:
            continue
        if is_reparse_point(path):
            result.append({'file': rel.as_posix(), 'rule': 'symlink-not-publishable'})
        elif path.is_file():
            resolved = path.resolve()
            if ROOT not in resolved.parents:
                result.append({'file': rel.as_posix(), 'rule': 'path-outside-root'})
                continue
            result += findings(rel.as_posix(), path.read_bytes(), denied)
    print(json.dumps({'status': 'failed' if result else 'passed', 'findings': result}, indent=2))
    return bool(result)


if __name__ == '__main__':
    sys.exit(main())
