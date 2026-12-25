#!/usr/bin/env python3
"""Build an upload ZIP from an allowlist; private state is never included."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parent.parent
ARCHIVE_PREFIX = 'personal-proxy-setup/'
PRIVATE_KEY_RE = re.compile(rb'-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----')
ALLOWED_DIRS = {'jp', 'scripts', 'tests', 'templates', 'docs', 'reports', 'lab', 'ci', 'portal'}
ALLOWED_EXT = {'.py', '.sh', '.md', '.json', '.yaml', '.yml', '.service', '.timer', '.svg', '.css', '.js'}
ROOT_FILES = {'README.md', 'LICENSE', 'SECURITY.md', 'THIRD_PARTY.md', '.gitignore', '.gitattributes',
              'install.sh', 'requirements-docs.txt', 'compose.local.yaml', 'compose.prod.yaml',
              'compose.subscription.yaml', 'compose.bench.yaml', 'compose.failover.yaml', 'versions.lock.json',
              'README.zh-CN.md', 'README.ru.md', 'requirements-portal.txt'}


def _load_scanner():
    spec = importlib.util.spec_from_file_location('scan_secrets', ROOT / 'scripts/scan-secrets.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _is_reparse(path):
    if path.is_symlink():
        return True
    checker = getattr(path, 'is_junction', None)
    return bool(checker and checker())


def has_private_key_marker(data):
    if isinstance(data, str):
        data = data.encode('utf-8', errors='replace')
    if PRIVATE_KEY_RE.search(data):
        return True
    return False


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', required=True)
    parser.add_argument('--deny-file', help='Optional private JSON array of denied values outside repo')
    args = parser.parse_args()
    scanner = _load_scanner()
    denied = []
    if args.deny_file:
        deny_path = Path(args.deny_file).resolve()
        if ROOT in deny_path.parents:
            raise ValueError('Private denylist must be outside repository')
        denied = json.loads(deny_path.read_text(encoding='utf-8'))
    output = Path(args.output).resolve()
    if output.exists():
        raise ValueError('Refusing to overwrite an existing upload ZIP')
    files = []
    for file in ROOT.rglob('*'):
        rel = file.relative_to(ROOT)
        if any(_is_reparse(ROOT.joinpath(*rel.parts[:i + 1])) for i in range(len(rel.parts))):
            continue
        if not file.is_file():
            continue
        resolved = file.resolve(strict=True)
        if ROOT not in resolved.parents:
            raise ValueError('Refusing to package file outside repository root')
        if file.name in ROOT_FILES and len(rel.parts) == 1:
            files.append(file)
        elif rel.parts[:2] == ('portal', 'templates') and file.suffix == '.html':
            files.append(file)
        elif rel.parts[:2] == ('templates', 'guest') and (file.suffix == '.socket' or file.name == 'Caddyfile.example'):
            files.append(file)
        elif rel.parts[0] in ALLOWED_DIRS and (file.suffix in ALLOWED_EXT or file.name == 'Dockerfile.netem') and '__pycache__' not in rel.parts and 'raw' not in rel.parts:
            files.append(file)
    snapshot = []
    for file in sorted(files):
        rel_posix = file.relative_to(ROOT).as_posix()
        data = file.read_bytes()
        if has_private_key_marker(data):
            raise ValueError('Private-key marker detected; package aborted')
        if scanner.findings(rel_posix, data, denied):
            raise ValueError('Secret scan finding detected; package aborted')
        snapshot.append((rel_posix, data))
    output.parent.mkdir(parents=True, exist_ok=True)
    sha_output = output.with_suffix(output.suffix + '.sha256')
    fd_zip, tmp_zip = tempfile.mkstemp(prefix='.pkg-', suffix='.zip', dir=output.parent)
    os.close(fd_zip)
    fd_sha, tmp_sha = tempfile.mkstemp(prefix='.pkg-', suffix='.sha256', dir=output.parent)
    os.close(fd_sha)
    try:
        with zipfile.ZipFile(tmp_zip, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
            for rel_posix, data in snapshot:
                archive.writestr(ARCHIVE_PREFIX + rel_posix, data)
        digest = hashlib.sha256(Path(tmp_zip).read_bytes()).hexdigest()
        Path(tmp_sha).write_text(digest + '  ' + output.name + '\n', encoding='ascii')
        os.replace(tmp_zip, output)
        os.replace(tmp_sha, sha_output)
    finally:
        for tmp in (tmp_zip, tmp_sha):
            if os.path.exists(tmp):
                os.unlink(tmp)
    print(json.dumps({'files': len(snapshot), 'bytes': output.stat().st_size, 'sha256': digest}))


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        print('FAILED:', str(exc), file=sys.stderr)
        sys.exit(1)
