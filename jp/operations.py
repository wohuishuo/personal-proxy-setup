import datetime
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
import uuid
from pathlib import Path, PurePosixPath
from .common import ROOT, image, private_directory, read_json, run, write_private
from .config import PORTS, client_config, port_bindings, server_config, validate_domain, validate_host, validate_image, validate_protocols, validate_state


_WIN_RESERVED = frozenset(
    {'CON', 'PRN', 'AUX', 'NUL'} | {f'COM{i}' for i in range(1, 10)} | {f'LPT{i}' for i in range(1, 10)}
)


def activate(state, release, perform, *, rollback=False):
    path = Path(state) / 'active.json'
    old = read_json(path) if path.exists() else {'current': None, 'previous': None}
    current_before = old.get('current')
    previous_before = old.get('previous')
    perform()
    if release == current_before:
        new_previous = previous_before
    elif rollback:
        new_previous = None
    else:
        new_previous = current_before
    write_private(path, {'current': release, 'previous': new_previous})


def _validate_archive_member(m, seen_folded):
    p = PurePosixPath(m.name)
    if (
        not p.parts
        or p.is_absolute()
        or '..' in p.parts
        or '\\' in m.name
        or ':' in m.name
        or p.as_posix() != m.name
        or any(part.split('.')[0].upper() in _WIN_RESERVED for part in p.parts)
    ):
        raise ValueError('Unsafe archive path')
    folded = p.as_posix().casefold()
    if folded in seen_folded:
        raise ValueError('Duplicate or case-colliding archive path')
    if not (m.isfile() or m.isdir()):
        raise ValueError('Archive links and special files are prohibited')
    if m.size < 0 or m.size > 64 * 1024 * 1024:
        raise ValueError('Backup member exceeds safety limit')
    return folded


def extract_safe(stream, target):
    target = Path(target).resolve()
    if target.exists():
        raise ValueError('Restore target must not exist')
    with tarfile.open(fileobj=stream, mode='r:*') as archive:
        members = []
        total = 0
        seen_folded = set()
        for m in archive:
            folded = _validate_archive_member(m, seen_folded)
            seen_folded.add(folded)
            total += m.size
            if total > 256 * 1024 * 1024 or len(seen_folded) > 10000:
                raise ValueError('Backup exceeds restore safety limit')
            members.append(m)
        private_directory(target)
        try:
            archive.extractall(target, members=members, filter='data')
            if os.name != 'nt':
                for p in target.rglob('*'):
                    os.chmod(p, 0o700 if p.is_dir() else 0o600)
        except Exception:
            shutil.rmtree(target)
            raise


def release_path(state, release):
    if not re.fullmatch(r'[0-9]{8}T[0-9]{6}Z-[a-f0-9]{8}', release):
        raise ValueError('Invalid release identifier')
    path = Path(state) / 'releases' / release
    if path.is_symlink() or not path.is_dir():
        raise ValueError('Release directory missing or unsafe')
    return path


def prepare(state, settings, *, prior=None, core_image=None):
    from .local import generate_secrets
    state = private_directory(validate_state(state, ROOT))
    protocols = validate_protocols(settings['protocols'])
    validate_host(settings['server'])
    validate_domain(settings['domain'])
    validate_domain(settings['reality_sni'])
    core_image = validate_image(core_image or image())
    # Validate all public configuration before generating secrets or changing release state.
    from .config import example_secrets
    server_config(protocols, example_secrets(), settings['domain'], settings['reality_dest'], settings['reality_sni'])
    revoked = read_json(state / 'revoked-releases.json') if (state / 'revoked-releases.json').exists() else []
    if prior in revoked:
        raise ValueError('Cannot reuse secrets from a revoked release')
    secret = read_json(release_path(state, prior) / 'secrets.json') if prior else generate_secrets(core_image)
    secret_sha256 = hashlib.sha256(json.dumps(secret, sort_keys=True).encode('utf-8')).hexdigest()
    name = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ-') + uuid.uuid4().hex[:8]
    releases_dir = state / 'releases'
    releases_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    dest = releases_dir / name
    stage = Path(tempfile.mkdtemp(prefix='.prepare-', dir=releases_dir))
    try:
        manifest = {'release': name, 'image': core_image, 'schema': 1, 'protocols': protocols,
                    'secret_sha256': secret_sha256}
        if prior:
            manifest['prior'] = prior
        write_private(stage / 'secrets.json', secret)
        write_private(stage / 'settings.json', settings)
        write_private(stage / 'manifest.json', manifest)
        write_private(stage / 'runtime/server.yaml', server_config(protocols, secret, settings['domain'], settings['reality_dest'], settings['reality_sni']))
        write_private(stage / 'runtime/listeners.expected', ''.join(f'{transport} {PORTS[p][1]:04X}\n' for p in protocols for transport in PORTS[p][2]))
        write_private(stage / 'runtime/healthcheck.sh', (ROOT / 'scripts/healthcheck.sh').read_text(encoding='utf-8'))
        write_private(stage / 'ports.json', {'services': {'mihomo': {'ports': port_bindings(protocols)}}})
        for p in protocols:
            write_private(stage / 'clients' / (p + '.yaml'), client_config(p, secret, settings['server'], settings['domain'], settings['reality_sni']))
        secure_runtime(stage)
        os.replace(stage, dest)
    except Exception:
        if stage.exists():
            shutil.rmtree(stage, ignore_errors=True)
        raise
    return name


def secure_runtime(release):
    if os.name != 'nt':
        runtime = Path(release) / 'runtime'
        os.chown(runtime, 10001, 10001)
        os.chmod(runtime, 0o500)
        for file in runtime.iterdir():
            if file.is_file():
                os.chown(file, 10001, 10001)
                os.chmod(file, 0o400)


def prod_context(state, release):
    state = Path(state).resolve()
    path = release_path(state, release)
    manifest = read_json(path / 'manifest.json')
    env = dict(os.environ, JP_MIHOMO_IMAGE=validate_image(manifest['image']),
               JP_STATE_DIR=str(state), JP_RELEASE_DIR=str(path))
    args = ['docker', 'compose', '-p', 'jp-proxy', '-f', str(ROOT / 'compose/compose.prod.yaml'), '-f', str(path / 'ports.json')]
    return args, env


def validate_release(state, release):
    from .certificates import check_pair
    path = release_path(state, release)
    settings = read_json(path / 'settings.json')
    check_pair(Path(state) / 'certs/live/server.crt', Path(state) / 'certs/live/server.key', settings['domain'])
    secure_runtime(path)
    args, env = prod_context(state, release)
    run(args + ['config', '--quiet'], env=env)
    run(args + ['run', '--rm', '--no-deps', '-T', 'mihomo', '-t', '-d', '/tmp/check', '-f', '/config/server.yaml'], env=env)


def _compose_services_healthy(output):
    text = (output or '').strip()
    if not text:
        return False
    records = []
    if text.startswith('['):
        parsed = json.loads(text)
        records = parsed if isinstance(parsed, list) else [parsed]
    else:
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            records.append(json.loads(line))
    if not records:
        return False
    for rec in records:
        if not isinstance(rec, dict):
            return False
        if str(rec.get('State', '')).lower() != 'running':
            return False
        health = str(rec.get('Health', '')).lower()
        if health and health != 'healthy':
            return False
    return True


def deploy(state, release, *, rollback=False):
    state = Path(state)
    if os.name == 'nt':
        raise ValueError('Production deploy is Linux-only; run local-test on Windows')
    revoked = read_json(state / 'revoked-releases.json') if (state / 'revoked-releases.json').exists() else []
    if release in revoked:
        raise ValueError('This release has revoked credentials and cannot be deployed')
    manifest_file = state / 'releases' / release / 'manifest.json'
    if manifest_file.exists():
        manifest = read_json(manifest_file)
        if manifest.get('prior') in revoked:
            raise ValueError('This release inherited credentials from a revoked release')
        revoked_secrets = read_json(state / 'revoked-secrets.json') if (state / 'revoked-secrets.json').exists() else []
        if manifest.get('secret_sha256') and manifest['secret_sha256'] in revoked_secrets:
            raise ValueError('This release uses a revoked secret fingerprint')
    validate_release(state, release)
    active_before = read_json(state / 'active.json') if (state / 'active.json').exists() else {}
    restore_release = active_before.get('current')
    args, env = prod_context(state, release)

    def start_checked(command, environment):
        run(command + ['up', '-d', '--wait', '--wait-timeout', '75', '--remove-orphans'],
            env=environment, timeout=120)
        # Container health is not external TCP/UDP acceptance.
        status = run(command + ['ps', '--format', 'json'], env=environment).stdout
        if not _compose_services_healthy(status):
            raise RuntimeError('Container did not become healthy')

    def perform():
        try:
            start_checked(args, env)
        except Exception:
            failure = {'release': release, 'at': datetime.datetime.now(datetime.timezone.utc).isoformat(),
                       'recovery': 'not_attempted'}
            try:
                run(args + ['stop'], env=env, check=False)
                if restore_release and restore_release != release and restore_release not in revoked:
                    # active.previous is older than the deployment we are replacing.
                    validate_release(state, restore_release)
                    old_args, old_env = prod_context(state, restore_release)
                    start_checked(old_args, old_env)
                    failure.update(recovery='restored', restored_release=restore_release)
                else:
                    failure['recovery'] = 'stopped'
            except Exception:
                run(args + ['stop'], env=env, check=False)
                failure['recovery'] = 'failed'
            write_private(state / 'failed-deployment.json', failure)
            if failure['recovery'] == 'failed':
                raise RuntimeError('Deployment and recovery failed; use the independent recovery channel') from None
            raise RuntimeError('Deployment failed; recovery outcome recorded in failed-deployment.json') from None
    activate(state, release, perform, rollback=rollback)
    write_private(state / 'acceptance-pending.json', {'release': release, 'status': 'awaiting real client TCP/UDP, restart and firewall checks'})


def rollback(state):
    data = read_json(Path(state) / 'active.json')
    if not data.get('previous'):
        raise ValueError('No previous successful release')
    deploy(state, data['previous'], rollback=True)
    return data['previous']


def backup(state, recipient, output, age):
    state, output = Path(state).resolve(), Path(output).resolve()
    if not re.fullmatch(r'age1[0-9a-z]{58}', recipient):
        raise ValueError('Use an age X25519 public recipient')
    if output.exists() or state == output or state in output.parents:
        raise ValueError('Backup must be a new file outside state')
    allowed = ['releases', 'certs', 'active.json', 'revoked-releases.json', 'acme', 'subscription']
    # Small configuration backups are kept in RAM; never write a plaintext tar.
    stream = io.BytesIO()
    total_bytes = 0
    with tarfile.open(fileobj=stream, mode='w:gz', dereference=False) as tar:
        for name in allowed:
            source = state / name
            if not source.exists():
                continue
            paths = [source] + list(source.rglob('*')) if source.is_dir() else [source]
            for p in paths:
                if p.name == '.operation.lock' or p.name.startswith('.write-'):
                    continue
                if p.is_symlink():
                    raise ValueError('Backup refuses symlinks')
                if p.is_file() and p.stat().st_size > 16 * 1024 * 1024:
                    raise ValueError('Unexpected large file in config backup')
                if p.is_file():
                    total_bytes += p.stat().st_size
                    if total_bytes > 64 * 1024 * 1024:
                        raise ValueError('Uncompressed configuration backup exceeds 64 MiB')
            tar.add(source, arcname=name, filter=lambda ti: None if (
                PurePosixPath(ti.name).name == '.operation.lock'
                or PurePosixPath(ti.name).name.startswith('.write-')
            ) else ti)
    if stream.tell() > 256 * 1024 * 1024:
        raise ValueError('Backup too large')
    output.parent.mkdir(parents=True, exist_ok=True)
    # age refuses to overwrite existing output; write into a private temp directory then atomically replace.
    tmp_dir = tempfile.mkdtemp(prefix='.backup-', dir=output.parent)
    if os.name != 'nt':
        os.chmod(tmp_dir, 0o700)
    tmp_path = Path(tmp_dir) / 'backup.age'
    try:
        try:
            r = subprocess.run([str(age), '-r', recipient, '-o', str(tmp_path)], input=stream.getvalue(), capture_output=True, timeout=120)
        except subprocess.TimeoutExpired:
            raise RuntimeError('age encryption timed out; no backup written') from None
        if r.returncode:
            raise RuntimeError('age encryption failed; output suppressed')
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, output)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
    return hashlib.sha256(output.read_bytes()).hexdigest()


def restore(backup_path, identity, target, age):
    target = validate_state(target, ROOT)
    if target.exists():
        raise ValueError('Restore target must not exist')
    r = subprocess.run([str(age), '-d', '-i', str(identity), str(backup_path)], capture_output=True, timeout=120)
    if r.returncode:
        raise RuntimeError('age decryption failed; no restore performed')
    extract_safe(io.BytesIO(r.stdout), target)
    try:
        if (target / 'subscription').exists():
            from .subscription import runtime_permissions
            runtime_permissions(target)
        # Windows ACLs and Linux runtime ownership must be re-established on the destination.
        for release in (target / 'releases').glob('*') if (target / 'releases').exists() else []:
            secure_runtime(release)
        if os.name != 'nt' and (target / 'certs/live').exists():
            os.chmod(target / 'certs/live', 0o755)
            for p in (target / 'certs/live').iterdir():
                if p.is_file():
                    os.chown(p, 10001, 10001)
                    os.chmod(p, 0o400)
    except Exception:
        if target.exists():
            shutil.rmtree(target, ignore_errors=True)
        raise
