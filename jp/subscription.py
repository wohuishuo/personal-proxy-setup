"""Token-protected static HTTPS via pinned upstream Caddy. No custom TLS or HTTP server."""
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
from urllib.parse import urlsplit

from .common import ROOT, image, private_directory, read_json, run, write_private
from .config import validate_domain, validate_state


def runtime_permissions(state):
    for name in ('runtime', 'www'):
        folder = Path(state) / 'subscription' / name
        if not folder.exists():
            continue
        for path in [folder] + list(folder.iterdir()):
            if os.name != 'nt':
                os.chown(path, 10001, 10001)
                os.chmod(path, 0o500 if path.is_dir() else 0o400)
            else:
                # Parent Windows ACL is private. A DOS read-only bit prevents
                # atomic replacement during publication or token rotation.
                os.chmod(path, 0o700 if path.is_dir() else 0o600)


import re


def _has_skip_cert_verify(obj):
    if isinstance(obj, dict):
        if obj.get('skip-cert-verify'):
            return True
        return any(_has_skip_cert_verify(v) for v in obj.values())
    if isinstance(obj, list):
        return any(_has_skip_cert_verify(item) for item in obj)
    return False


def _validate_proxy_entry(proxy):
    if not isinstance(proxy, dict):
        raise ValueError('Each proxy entry must be a mapping')
    if _has_skip_cert_verify(proxy):
        raise ValueError('TLS verification must remain enabled')
    if proxy.get('type') == 'hysteria2':
        obfs = proxy.get('obfs')
        if obfs:
            if obfs not in ('salamander', 'gecko'):
                raise ValueError('Unsupported hysteria2 obfs mode')
            if not proxy.get('obfs-password') or not isinstance(proxy.get('obfs-password'), str):
                raise ValueError('hysteria2 obfs requires a non-empty obfs-password')


def client_bytes(client):
    payload = Path(client).read_bytes()
    cfg = json.loads(payload)
    if not cfg.get('proxies') or not cfg.get('rules'):
        raise ValueError('Use a complete exported JSON/YAML client configuration')
    for proxy in cfg['proxies']:
        _validate_proxy_entry(proxy)
    providers = cfg.get('proxy-providers')
    if isinstance(providers, dict):
        if _has_skip_cert_verify(providers):
            raise ValueError('TLS verification must remain enabled in proxy-providers')
    return payload


def _resolve_ca(state, ca):
    if ca is not None:
        return ca
    settings_path = Path(state) / 'subscription/settings.json'
    if settings_path.exists():
        stored = read_json(settings_path).get('ca')
        if stored:
            return stored
    return None


def _local_resolve(state):
    settings_path = Path(state) / 'subscription/settings.json'
    if settings_path.exists():
        bind = read_json(settings_path).get('bind', '127.0.0.1')
        if bind and bind != '0.0.0.0':
            return bind
    return '127.0.0.1'


def _leaf_cert_sha256(cert_path):
    pem = Path(cert_path).read_text(encoding='utf-8')
    match = re.search(r'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----', pem, re.S)
    if not match:
        raise ValueError('No PEM certificate block found in server.crt')
    der = ssl.PEM_cert_to_DER_cert(match.group(0))
    return hashlib.sha256(der).hexdigest()


def _atomic_write_served(target, content):
    import tempfile
    target = Path(target)
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp_name = tempfile.mkstemp(prefix='.stage-', dir=target.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        if os.name != 'nt':
            os.chown(tmp_name, 10001, 10001)
            os.chmod(tmp_name, 0o400)
        else:
            os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, target)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)


def prepare(state, client, domain, *, port=2087, bind='127.0.0.1', ca=None):
    state = validate_state(state, ROOT)
    domain = validate_domain(domain)
    if not 1024 <= port <= 65535 or ipaddress.ip_address(bind).version != 4:
        raise ValueError('Use an IPv4 bind address and unprivileged TCP port')
    payload = client_bytes(client)
    dest = state / 'subscription'
    if dest.exists():
        raise ValueError('Subscription already exists; publish updates without changing its URL')
    private_directory(dest)
    token = secrets.token_urlsafe(32)
    route = '/sub/' + token + '/config.yaml'
    config = '''{
    admin off
    persist_config off
    auto_https off
    log {
        output discard
    }
    servers {
        protocols h1 h2
    }
}
https://DOMAIN:PORT {
    tls /certs/server.crt /certs/server.key
    @authorized {
        path ROUTE
        method GET
    }
    handle @authorized {
        header Cache-Control "no-store"
        header Content-Type "text/yaml; charset=utf-8"
        header Referrer-Policy "no-referrer"
        rewrite * /config.yaml
        root * /srv
        file_server
    }
    handle {
        respond "Not found" 404
    }
}
'''.replace('DOMAIN', domain).replace('PORT', str(port)).replace('ROUTE', route)
    settings_data = {'domain': domain, 'port': port, 'bind': bind}
    if ca is not None:
        settings_data['ca'] = str(Path(ca).resolve())
    write_private(dest / 'settings.json', settings_data)
    write_private(dest / 'url.txt', f'https://{domain}:{port}{route}\n')
    write_private(dest / 'runtime/Caddyfile', config)
    write_private(dest / 'www/config.yaml', payload.decode('utf-8'))
    runtime_permissions(state)


def compose(state):
    state = Path(state).resolve()
    cfg = read_json(state / 'subscription/settings.json')
    env = os.environ.copy()
    env.update(JP_SUB_STATE=str(state), JP_SUB_IMAGE=image('caddy'),
               JP_SUB_BIND=cfg['bind'], JP_SUB_PORT=str(cfg['port']))
    project = 'jp-subscription-' + hashlib.sha256(str(state).encode()).hexdigest()[:8]
    return ['docker', 'compose', '-p', project, '-f', str(ROOT / 'compose/compose.subscription.yaml')], env


def fetch_with_cert(url, *, ca=None, resolve=None, method='GET'):
    """Use standard-library verified TLS and return peer leaf cert DER SHA-256."""
    parsed = urlsplit(url)
    if parsed.scheme != 'https' or parsed.username or parsed.password or parsed.fragment:
        raise ValueError('A plain HTTPS subscription URL is required')
    context = ssl.create_default_context(cafile=str(ca) if ca else None)
    conn = http.client.HTTPSConnection(parsed.hostname, parsed.port or 443, context=context, timeout=20)
    try:
        if resolve:
            raw = socket.create_connection((resolve, parsed.port or 443), timeout=20)
            try:
                conn.sock = context.wrap_socket(raw, server_hostname=parsed.hostname)
            except Exception:
                raw.close()
                raise
        else:
            conn.connect()
        peer_der = conn.sock.getpeercert(binary_form=True)
        peer_sha256 = hashlib.sha256(peer_der).hexdigest() if peer_der else None
        path = (parsed.path or '/') + ('?' + parsed.query if parsed.query else '')
        conn.request(method, path)
        response = conn.getresponse()
        body = response.read(2 * 1024 * 1024 + 1)
        if len(body) > 2 * 1024 * 1024:
            raise ValueError('Response too large')
        return response.status, body, peer_sha256
    except Exception:
        raise RuntimeError('HTTPS subscription request failed; URL and response suppressed') from None
    finally:
        conn.close()


def fetch(url, *, ca=None, resolve=None, method='GET'):
    """Use standard-library verified TLS; never emit URL or response in errors."""
    status, body, _ = fetch_with_cert(url, ca=ca, resolve=resolve, method=method)
    return status, body


def check(state, *, ca=None, public=False, revoked_urls=()):
    state = Path(state)
    dest = state / 'subscription'
    ca = _resolve_ca(state, ca)
    url = (dest / 'url.txt').read_text(encoding='utf-8').strip()
    kwargs = {'ca': ca, 'resolve': None if public else _local_resolve(state)}
    status, body, peer_sha256 = fetch_with_cert(url, **kwargs)
    if status != 200 or json.loads(body) != read_json(dest / 'www/config.yaml'):
        raise RuntimeError('Subscription content verification failed')
    cert_file = state / 'certs/live/server.crt'
    if cert_file.exists():
        expected_sha256 = _leaf_cert_sha256(cert_file)
        if not peer_sha256 or peer_sha256 != expected_sha256:
            raise RuntimeError('Subscription peer TLS leaf certificate fingerprint mismatch')
    parsed = urlsplit(url)
    for path in ('/', '/config.yaml', '/sub/incorrect/config.yaml'):
        status, body = fetch(f'https://{parsed.netloc}{path}', **kwargs)
        if status != 404 or body != b'Not found':
            raise RuntimeError('Unauthenticated subscription access was not rejected')
    revoked = list(revoked_urls)
    revoked_file = dest / 'revoked-urls.json'
    if revoked_file.exists():
        stored = read_json(revoked_file)
        if isinstance(stored, list):
            revoked.extend(stored)
    seen = set()
    for old in revoked:
        if not isinstance(old, str) or old in seen or old == url:
            continue
        seen.add(old)
        old_parsed = urlsplit(old)
        check_url = f'https://{parsed.netloc}{old_parsed.path}'
        status, body = fetch(check_url, **kwargs)
        if status != 404 or body != b'Not found':
            raise RuntimeError('Revoked subscription URL is still accessible')


def deploy(state, *, ca=None):
    ca = _resolve_ca(state, ca)
    args, env = compose(state)
    runtime_permissions(state)
    run(args + ['run', '--rm', '--no-deps', '-T', 'subscription', 'caddy',
                'validate', '--config', '/config/Caddyfile', '--adapter', 'caddyfile'], env=env)
    try:
        run(args + ['up', '-d', '--force-recreate', '--wait', '--wait-timeout', '45'], env=env)
        check(state, ca=ca)
    except Exception:
        run(args + ['stop'], env=env, check=False)
        raise RuntimeError('Subscription deployment failed and was stopped; proxy core unchanged') from None
    digest = hashlib.sha256((Path(state) / 'certs/live/server.crt').read_bytes()).hexdigest()
    write_private(Path(state) / 'subscription/loaded-cert.sha256', digest)


def refresh_certificate(state, *, ca=None):
    ca = _resolve_ca(state, ca)
    dest = Path(state) / 'subscription'
    digest = hashlib.sha256((Path(state) / 'certs/live/server.crt').read_bytes()).hexdigest()
    marker = dest / 'loaded-cert.sha256'
    if not marker.exists() or marker.read_text(encoding='utf-8').strip() != digest:
        deploy(state, ca=ca)


def publish(state, client, *, ca=None):
    state = Path(state)
    ca = _resolve_ca(state, ca)
    payload = client_bytes(client).decode('utf-8')
    # Stage and re-validate before touching the live served config file.
    stage_dir = state / 'subscription/staging'
    stage_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    stage_file = stage_dir / 'config.yaml'
    try:
        write_private(stage_file, payload)
        staged_payload = client_bytes(stage_file).decode('utf-8')
    finally:
        if stage_file.exists():
            stage_file.unlink()
        if stage_dir.exists() and not any(stage_dir.iterdir()):
            stage_dir.rmdir()
    dest = state / 'subscription/www/config.yaml'
    previous = dest.read_text(encoding='utf-8')
    _atomic_write_served(dest, staged_payload)
    try:
        check(state, ca=ca)
    except Exception:
        _atomic_write_served(dest, previous)
        raise RuntimeError('Subscription update failed; previous content restored') from None


def rotate(state, *, ca=None):
    state = Path(state)
    ca = _resolve_ca(state, ca)
    dest = state / 'subscription'
    old_url = (dest / 'url.txt').read_text(encoding='utf-8').strip()
    old_path = urlsplit(old_url).path
    new_path = '/sub/' + secrets.token_urlsafe(32) + '/config.yaml'
    file = dest / 'runtime/Caddyfile'
    content = file.read_text(encoding='utf-8')
    if content.count(old_path) != 1:
        raise ValueError('Subscription route does not match private URL')
    old_parent = old_path.rsplit('/', 1)[0] + '/'
    new_parent = new_path.rsplit('/', 1)[0] + '/'
    revoked_file = dest / 'revoked-urls.json'
    revoked = read_json(revoked_file) if revoked_file.exists() else []
    if not isinstance(revoked, list):
        revoked = []
    if old_url not in revoked:
        revoked.append(old_url)
    revoked = revoked[-20:]
    stop(state)
    # Companion profiles share the credential in the parent path. Leaving their
    # old routes would keep a revoked subscription credential usable.
    write_private(revoked_file, revoked)
    write_private(file, content.replace(old_parent, new_parent))
    parsed = urlsplit(old_url)
    write_private(dest / 'url.txt', f'https://{parsed.netloc}{new_path}\n')
    runtime_permissions(state)
    # Failure leaves service stopped. Never silently restore a revoked URL.
    deploy(state, ca=ca)


def stop(state, *, remove=False):
    args, env = compose(state)
    run(args + (['down'] if remove else ['stop']), env=env)
