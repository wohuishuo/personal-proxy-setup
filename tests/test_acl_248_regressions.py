import asyncio
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import socket
import ssl
import sys
import tarfile
import tempfile
import types
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent


def _load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _FakeCache:
    """Simulates LocMemCache culling between add() and incr()."""

    def __init__(self, evict_once=False):
        self.data = {}
        self.evict_once = evict_once

    def add(self, key, value, timeout=None):
        if key not in self.data:
            self.data[key] = value
            return True
        return False

    def incr(self, key):
        if self.evict_once:
            self.evict_once = False
            self.data.pop(key, None)
            raise ValueError(f"Key {key!r} not found")
        if key not in self.data:
            raise ValueError(f"Key {key!r} not found")
        self.data[key] += 1
        return self.data[key]

    def set(self, key, value, timeout=None):
        self.data[key] = value


class SubscriptionRegressionTests(unittest.TestCase):
    def _setup_sub(self, temp, port=8443, bind='10.20.30.40', ca=None):
        from jp import subscription
        from jp.certificates import generate_test_certs
        root = Path(temp)
        state = root / 'state'
        certs = state / 'certs/live'
        generate_test_certs(certs)
        client = root / 'client.json'
        payload = {
            'proxies': [{'name': 'n1', 'type': 'trojan', 'server': 'node.test', 'port': 443,
                         'password': 'p', 'skip-cert-verify': False}],
            'rules': ['MATCH,n1'],
        }
        client.write_text(json.dumps(payload), encoding='utf-8')
        subscription.prepare(state, client, 'node.test', port=port, bind=bind, ca=ca)
        return state, certs, client, payload

    def test_prepare_uses_custom_port_and_persists_ca(self):
        with tempfile.TemporaryDirectory() as temp:
            ca = Path(temp) / 'custom-ca.crt'
            ca.write_text('dummy', encoding='utf-8')
            state, _, _, _ = self._setup_sub(temp, port=9443, bind='10.0.0.2', ca=ca)
            caddyfile = (state / 'subscription/runtime/Caddyfile').read_text(encoding='utf-8')
            self.assertIn('https://node.test:9443 {', caddyfile)
            self.assertNotIn(':2087', caddyfile)
            cfg = json.loads((state / 'subscription/settings.json').read_text(encoding='utf-8'))
            self.assertEqual(cfg['ca'], str(ca.resolve()))

    def test_client_bytes_rejects_nested_skip_cert_verify_and_bad_hy2_obfs(self):
        from jp.subscription import client_bytes
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp) / 'c.json'
            cases = [
                {'proxies': [{'name': 'h', 'type': 'hysteria2', 'realm-opts': {'enable': True, 'skip-cert-verify': True}}],
                 'rules': ['MATCH,h']},
                {'proxies': [{'name': 'h', 'type': 'trojan'}],
                 'proxy-providers': {'ext': {'override': {'skip-cert-verify': True}}},
                 'rules': ['MATCH,h']},
                {'proxies': [{'name': 'h', 'type': 'hysteria2', 'obfs': 'salamander', 'obfs-password': ''}],
                 'rules': ['MATCH,h']},
                {'proxies': [{'name': 'h', 'type': 'hysteria2', 'obfs': 'unknown', 'obfs-password': 'pw'}],
                 'rules': ['MATCH,h']},
            ]
            for idx, obj in enumerate(cases):
                with self.subTest(case=idx):
                    p.write_text(json.dumps(obj), encoding='utf-8')
                    with self.assertRaises(ValueError):
                        client_bytes(p)

    def test_check_pins_leaf_cert_and_verifies_revoked_url_404(self):
        from jp import subscription
        with tempfile.TemporaryDirectory() as temp:
            state, certs, _, payload = self._setup_sub(temp, port=8443, bind='10.20.30.40', ca=None)
            live_cert = certs / 'server.crt'
            expected_sha = subscription._leaf_cert_sha256(live_cert)
            active_url = (state / 'subscription/url.txt').read_text(encoding='utf-8').strip()
            old_url = 'https://node.test:8443/sub/revoked-old-token/config.yaml'
            (state / 'subscription/revoked-urls.json').write_text(json.dumps([old_url]), encoding='utf-8')

            seen_resolves = []

            def fake_fetch_with_cert(url, *, ca=None, resolve=None, method='GET'):
                seen_resolves.append((url, ca, resolve))
                if url == active_url:
                    return 200, json.dumps(payload).encode('utf-8'), expected_sha
                return 404, b'Not found', expected_sha

            with patch.object(subscription, 'fetch_with_cert', side_effect=fake_fetch_with_cert):
                subscription.check(state, ca=certs / 'ca.crt')
            self.assertTrue(any(u == old_url for u, _, _ in seen_resolves))
            self.assertTrue(all(r == '10.20.30.40' for _, _, r in seen_resolves))

            # Leaf cert fingerprint mismatch MUST fail.
            def fake_wrong_cert(url, *, ca=None, resolve=None, method='GET'):
                if url == active_url:
                    return 200, json.dumps(payload).encode('utf-8'), '0' * 64
                return 404, b'Not found', '0' * 64

            with patch.object(subscription, 'fetch_with_cert', side_effect=fake_wrong_cert):
                with self.assertRaisesRegex(RuntimeError, 'fingerprint mismatch'):
                    subscription.check(state, ca=certs / 'ca.crt')

            # Revoked old URL returning 200 MUST fail.
            def fake_revoked_still_live(url, *, ca=None, resolve=None, method='GET'):
                if url == active_url:
                    return 200, json.dumps(payload).encode('utf-8'), expected_sha
                if url == old_url:
                    return 200, b'leaked', expected_sha
                return 404, b'Not found', expected_sha

            with patch.object(subscription, 'fetch_with_cert', side_effect=fake_revoked_still_live):
                with self.assertRaisesRegex(RuntimeError, 'Revoked subscription URL'):
                    subscription.check(state, ca=certs / 'ca.crt')

    def test_refresh_certificate_and_publish_pass_ca_and_stage_atomically(self):
        from jp import subscription
        with tempfile.TemporaryDirectory() as temp:
            state, certs, client, payload = self._setup_sub(temp, port=8443, bind='127.0.0.1')
            ca_file = certs / 'ca.crt'
            digest = hashlib.sha256((certs / 'server.crt').read_bytes()).hexdigest()
            # Trailing newline written by write_private must NOT trigger spurious redeploy.
            (state / 'subscription/loaded-cert.sha256').write_text(digest + '\n', encoding='utf-8')
            with patch.object(subscription, 'deploy') as mock_deploy:
                subscription.refresh_certificate(state, ca=ca_file)
                mock_deploy.assert_not_called()
            # Changed digest triggers deploy with ca forwarded.
            (state / 'subscription/loaded-cert.sha256').write_text('stale\n', encoding='utf-8')
            with patch.object(subscription, 'deploy') as mock_deploy:
                subscription.refresh_certificate(state, ca=ca_file)
                mock_deploy.assert_called_once_with(state, ca=ca_file)

            # Invalid candidate in publish() must NOT overwrite live www/config.yaml.
            bad = Path(temp) / 'bad.json'
            bad.write_text(json.dumps({'proxies': [{'name': 'x', 'type': 'trojan', 'skip-cert-verify': True}], 'rules': ['MATCH,x']}), encoding='utf-8')
            live_file = state / 'subscription/www/config.yaml'
            before = live_file.read_text(encoding='utf-8')
            with self.assertRaises(ValueError):
                subscription.publish(state, bad, ca=ca_file)
            self.assertEqual(live_file.read_text(encoding='utf-8'), before)

            # Valid publish forwards ca to check() and restores previous on failure.
            new_payload = dict(payload)
            new_payload['proxies'] = [dict(payload['proxies'][0], name='n2')]
            good = Path(temp) / 'good.json'
            good.write_text(json.dumps(new_payload), encoding='utf-8')
            seen_ca = []

            def failing_check(s, *, ca=None, public=False):
                seen_ca.append(ca)
                raise RuntimeError('boom')

            with patch.object(subscription, 'check', side_effect=failing_check):
                with self.assertRaisesRegex(RuntimeError, 'previous content restored'):
                    subscription.publish(state, good, ca=ca_file)
            self.assertEqual(seen_ca, [ca_file])
            self.assertEqual(json.loads(live_file.read_text(encoding='utf-8')), payload)

    def test_rotate_records_revoked_url_for_verification(self):
        from jp import subscription
        with tempfile.TemporaryDirectory() as temp:
            state, _, _, _ = self._setup_sub(temp, port=8443, bind='127.0.0.1')
            old_url = (state / 'subscription/url.txt').read_text(encoding='utf-8').strip()
            with patch.object(subscription, 'stop'), patch.object(subscription, 'deploy'), \
                    patch.object(subscription, 'runtime_permissions'):
                subscription.rotate(state)
            revoked = json.loads((state / 'subscription/revoked-urls.json').read_text(encoding='utf-8'))
            self.assertIn(old_url, revoked)
            new_url = (state / 'subscription/url.txt').read_text(encoding='utf-8').strip()
            self.assertNotEqual(old_url, new_url)


class OperationsRegressionTests(unittest.TestCase):
    def _tar_with_names(self, entries):
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode='w') as archive:
            for name, content in entries:
                info = tarfile.TarInfo(name)
                info.size = len(content)
                archive.addfile(info, io.BytesIO(content))
        stream.seek(0)
        return stream

    def test_extract_safe_rejects_case_collision_noncanonical_and_reserved_names(self):
        from jp.operations import extract_safe
        cases = [
            [('cfg.json', b'{"a":1}'), ('CFG.json', b'{"a":2}')],
            [('./active.json', b'{}')],
            [('a//b.json', b'{}')],
            [('releases/CON.json', b'{}')],
            [('nul.txt', b'{}')],
        ]
        for entries in cases:
            with self.subTest(entries=entries), tempfile.TemporaryDirectory() as temp:
                stream = self._tar_with_names(entries)
                target = Path(temp) / 'out'
                with self.assertRaises(ValueError):
                    extract_safe(stream, target)
                self.assertFalse(target.exists())

    def test_activate_preserves_previous_on_redeploy_and_clears_on_rollback(self):
        from jp.operations import activate
        with tempfile.TemporaryDirectory() as temp:
            state = Path(temp)
            (state / 'active.json').write_text(json.dumps({'current': 'R2', 'previous': 'R1'}), encoding='utf-8')
            activate(state, 'R2', lambda: None)
            self.assertEqual(json.loads((state / 'active.json').read_text()), {'current': 'R2', 'previous': 'R1'})
            activate(state, 'R1', lambda: None, rollback=True)
            self.assertEqual(json.loads((state / 'active.json').read_text()), {'current': 'R1', 'previous': None})

    def test_compose_services_healthy_parses_json_strictly(self):
        from jp.operations import _compose_services_healthy
        self.assertTrue(_compose_services_healthy('{"State":"running","Health":"healthy"}'))
        self.assertTrue(_compose_services_healthy('[{"State":"running","Health":"healthy"}]'))
        self.assertFalse(_compose_services_healthy('{"State":"restarting","Health":"starting","Name":"running"}'))
        self.assertFalse(_compose_services_healthy('{"State":"running","Health":"unhealthy"}'))
        self.assertFalse(_compose_services_healthy(''))

    def test_prepare_records_secret_sha256_and_prior_and_deploy_blocks_revoked_lineage(self):
        from jp import operations
        from jp.config import example_secrets
        with tempfile.TemporaryDirectory() as temp:
            state = Path(temp)
            prior = '20260920T000000Z-abcdef12'
            (state / 'releases' / prior).mkdir(parents=True)
            secret = example_secrets()
            (state / 'releases' / prior / 'secrets.json').write_text(json.dumps(secret), encoding='utf-8')
            settings = {'server': 'node.example.com', 'domain': 'node.example.com',
                        'reality_sni': 'www.example.org', 'reality_dest': 'www.example.org:443',
                        'protocols': ['reality']}
            new_rel = operations.prepare(state, settings, prior=prior)
            manifest = json.loads((state / 'releases' / new_rel / 'manifest.json').read_text(encoding='utf-8'))
            self.assertEqual(manifest['prior'], prior)
            self.assertIn('secret_sha256', manifest)
            # Revoking the ancestor release AFTER prepare must block deploy of descendant.
            (state / 'revoked-releases.json').write_text(json.dumps([prior]), encoding='utf-8')
            with patch.object(operations, 'os', SimpleNamespace(name='posix')):
                with self.assertRaisesRegex(ValueError, 'revoked release'):
                    operations.deploy(state, new_rel)


class PackagingAndScanRegressionTests(unittest.TestCase):
    def test_scanner_and_packager_block_all_private_key_headers(self):
        scanner = _load_module('scan_secrets_mod', ROOT / 'scripts/scan-secrets.py')
        packager = _load_module('package_mod', ROOT / 'scripts/package.py')
        for label in ('', 'RSA ', 'EC ', 'DSA ', 'ENCRYPTED ', 'OPENSSH '):
            marker = f'-----BEGIN {label}PRIVATE KEY-----\n'.encode('ascii')
            self.assertTrue(scanner.findings('x.pem', marker), f'scanner missed {label!r}')
            self.assertTrue(packager.has_private_key_marker(marker), f'packager missed {label!r}')
        pgp = b'-----BEG' + b'IN PGP PRIVATE KEY BLOCK-----\n'
        self.assertTrue(scanner.findings('x.asc', pgp))
        self.assertTrue(packager.has_private_key_marker(pgp))

    def test_scanner_catches_lowercase_age_double_backslash_and_utf16(self):
        scanner = _load_module('scan_secrets_mod2', ROOT / 'scripts/scan-secrets.py')
        lower_age = b'age-secret-key-1' + b'a' * 58
        self.assertEqual(scanner.findings('a.txt', lower_age), [{'file': 'a.txt', 'rule': 'age-identity'}])
        win_json = rb'{"path": "C:\\Use' + rb'rs\\Alice\\secret.txt"}'
        self.assertIn({'file': 'a.json', 'rule': 'personal-windows-path'}, scanner.findings('a.json', win_json))
        wsl_path = b'/mnt/c/Use' + b'rs/Alice/file.txt'
        self.assertIn({'file': 'b.txt', 'rule': 'personal-windows-path'}, scanner.findings('b.txt', wsl_path))
        utf16 = ('-----BEG' + 'IN EC PRIVATE KEY-----').encode('utf-16')
        self.assertIn({'file': 'c.txt', 'rule': 'private-key'}, scanner.findings('c.txt', utf16))

    def test_packager_uses_repo_archive_prefix_not_relay_lab(self):
        packager = _load_module('package_mod2', ROOT / 'scripts/package.py')
        self.assertEqual(packager.ARCHIVE_PREFIX, 'personal-proxy-setup/')
        self.assertNotIn('relay-lab/', (ROOT / 'scripts/package.py').read_text(encoding='utf-8'))


class FirewallAndSystemdRegressionTests(unittest.TestCase):
    def test_guest_egress_uses_atomic_restore_and_full_verification(self):
        script = (ROOT / 'templates/guest/guest-egress.sh').read_text(encoding='utf-8')
        code_lines = '\n'.join(line for line in script.splitlines() if not line.lstrip().startswith('#'))
        self.assertIn('iptables-restore --wait --noflush', code_lines)
        self.assertIn('ip6tables-restore --wait --noflush', code_lines)
        self.assertIn('iptables-save -t filter', code_lines)
        self.assertNotRegex(code_lines, r'iptables\s+(?:-w\s+)?-F\b')
        for cidr in ('192.88.99.0/24', '198.51.100.0/24', '203.0.113.0/24'):
            self.assertIn(cidr, code_lines)
        self.assertIn('CORE_PORT', code_lines)
        # LOCAL and private rejects must precede ESTABLISHED,RELATED accept.
        self.assertLess(code_lines.index('--dst-type LOCAL'), code_lines.index('RELATED,ESTABLISHED'))

    def test_socket_and_egress_unit_hardening(self):
        sock = (ROOT / 'templates/guest/relay-guest-edge.socket').read_text(encoding='utf-8')
        self.assertIn('SocketUser=10001', sock)
        self.assertNotIn('ExecStartPost', sock)
        egress = (ROOT / 'templates/guest/relay-guest-egress.service').read_text(encoding='utf-8')
        self.assertIn('PartOf=ufw.service', egress)


class PortalUnitRegressionTests(unittest.TestCase):
    def _install_django_stubs(self, fake_cache, base_origin='https://Portal.Example.COM:443', local=False):
        from urllib.parse import urlsplit
        saved = {}
        mods = {}
        parsed = urlsplit(base_origin.rstrip('/'))
        host_fmt = f'[{parsed.hostname}]' if ':' in parsed.hostname else parsed.hostname
        default_port = 443 if parsed.scheme == 'https' else 80
        netloc = f'{host_fmt}:{parsed.port}' if (parsed.port and parsed.port != default_port) else host_fmt
        base = f'{parsed.scheme}://{netloc}'
        fake_settings = SimpleNamespace(
            SECRET_KEY='test-secret-key',
            STATE=Path(tempfile.gettempdir()),
            BASE=base,
            ORIGIN=urlsplit(base),
            LOCAL=local,
            CONFIG={'core_port': 18767},
        )
        django_mod = types.ModuleType('django')
        conf_mod = types.ModuleType('django.conf')
        conf_mod.settings = fake_settings
        core_mod = types.ModuleType('django.core')
        cache_mod = types.ModuleType('django.core.cache')
        cache_mod.cache = fake_cache
        exc_mod = types.ModuleType('django.core.exceptions')
        exc_mod.PermissionDenied = PermissionError
        asgi_mod = types.ModuleType('django.core.asgi')
        asgi_mod.get_asgi_application = lambda: (lambda s, r, se: None)
        db_mod = types.ModuleType('django.db')
        db_mod.transaction = SimpleNamespace(atomic=lambda: _NoopCtx())
        db_models = types.ModuleType('django.db.models')
        db_models.F = lambda x: x
        contrib_mod = types.ModuleType('django.contrib')
        contrib_admin = types.ModuleType('django.contrib.admin')
        contrib_admin.site = SimpleNamespace(each_context=lambda req: {})
        contrib_admin_views = types.ModuleType('django.contrib.admin.views')
        contrib_admin_dec = types.ModuleType('django.contrib.admin.views.decorators')
        contrib_admin_dec.staff_member_required = lambda f: f
        contrib_msg = types.ModuleType('django.contrib.messages')
        contrib_msg.success = lambda *a, **k: None
        contrib_msg.warning = lambda *a, **k: None
        http_mod = types.ModuleType('django.http')
        http_mod.HttpResponseBadRequest = lambda msg: ('bad', msg)
        http_mod.JsonResponse = lambda data: data
        shortcuts_mod = types.ModuleType('django.shortcuts')
        shortcuts_mod.get_object_or_404 = lambda *a, **k: None
        shortcuts_mod.redirect = lambda x: ('redirect', x)
        shortcuts_mod.render = lambda *a, **k: a
        urls_mod = types.ModuleType('django.urls')
        urls_mod.reverse = lambda x, args=None: x
        utils_mod = types.ModuleType('django.utils')
        utils_mod.timezone = SimpleNamespace(now=lambda: None, localtime=lambda x=None: x)
        views_mod = types.ModuleType('django.views')
        views_dec = types.ModuleType('django.views.decorators')
        views_cache = types.ModuleType('django.views.decorators.cache')
        views_cache.never_cache = lambda f: f
        views_http = types.ModuleType('django.views.decorators.http')
        views_http.require_http_methods = lambda methods: (lambda f: f)
        asgiref_mod = types.ModuleType('asgiref')
        asgiref_sync = types.ModuleType('asgiref.sync')
        asgiref_sync.sync_to_async = lambda f: f
        portal_models = types.ModuleType('portal.models')
        portal_models.Pass = SimpleNamespace(Status=SimpleNamespace(ACTIVE='active'), from_token=lambda *a: None)
        portal_models.Plan = object
        portal_guest_admin = types.ModuleType('portal.guest_admin')

        mods.update({
            'django': django_mod, 'django.conf': conf_mod, 'django.core': core_mod,
            'django.core.cache': cache_mod, 'django.core.exceptions': exc_mod,
            'django.core.asgi': asgi_mod, 'django.db': db_mod, 'django.db.models': db_models,
            'django.contrib': contrib_mod, 'django.contrib.admin': contrib_admin,
            'django.contrib.admin.views': contrib_admin_views,
            'django.contrib.admin.views.decorators': contrib_admin_dec,
            'django.contrib.messages': contrib_msg, 'django.http': http_mod,
            'django.shortcuts': shortcuts_mod, 'django.urls': urls_mod,
            'django.utils': utils_mod, 'django.views': views_mod,
            'django.views.decorators': views_dec, 'django.views.decorators.cache': views_cache,
            'django.views.decorators.http': views_http, 'asgiref': asgiref_mod,
            'asgiref.sync': asgiref_sync, 'portal.models': portal_models,
            'portal.guest_admin': portal_guest_admin,
        })
        for k, v in mods.items():
            saved[k] = sys.modules.get(k)
            sys.modules[k] = v
        for name in ('portal.limits', 'portal.gateway', 'portal.owner', 'portal.maintenance'):
            saved[name] = sys.modules.get(name)
            sys.modules.pop(name, None)
        return saved

    def _restore_modules(self, saved):
        for k, v in saved.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v

    def test_limits_eviction_race_and_ipv6_prefix_normalization(self):
        fake_cache = _FakeCache(evict_once=True)
        saved = self._install_django_stubs(fake_cache)
        try:
            import portal.limits as limits
            # Must NOT raise ValueError even when cache evicts key between add() and incr().
            self.assertTrue(limits.allow('/login/', b'198.51.100.10'))
            # IPv6 addresses in the same /64 collapse to one bucket.
            self.assertEqual(limits.normalize_peer(b'2001:db8::1'), limits.normalize_peer(b'2001:db8::ffff'))
            self.assertIsNone(limits.normalize_peer(b''))
            self.assertIsNone(limits.normalize_peer(None))
            self.assertFalse(limits.allow('/login/', b''))
        finally:
            self._restore_modules(saved)

    def test_gateway_missing_peer_fails_closed_ws_receive_order_and_origin_case(self):
        fake_cache = _FakeCache()
        saved = self._install_django_stubs(fake_cache, base_origin='https://Portal.Example.COM:443', local=False)
        try:
            with patch.object(ssl, 'create_default_context', return_value=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)):
                import portal.gateway as gateway
            self.assertEqual(gateway.normalize_origin(b'HTTPS://portal.example.com:443'), 'https://portal.example.com')
            self.assertEqual(gateway.normalize_origin(b'https://PORTAL.EXAMPLE.COM'), 'https://portal.example.com')
            self.assertEqual(gateway.normalize_host(b'portal.example.com:443', 'https'), 'portal.example.com')

            # Missing X-Relay-Peer on HTTP POST must return 403 (fail closed, not collapse to 'unknown').
            events = []
            async def run_http():
                scope = {
                    'type': 'http', 'method': 'POST', 'path': '/login/',
                    'client': ('127.0.0.1', 50000),
                    'headers': [(b'host', b'portal.example.com'), (b'x-forwarded-proto', b'https')],
                }
                async def receive():
                    return {'type': 'http.request', 'body': b''}
                async def send(msg):
                    events.append(msg)
                await gateway.application(scope, receive, send)
            asyncio.run(run_http())
            self.assertEqual(events[0]['status'], 403)

            # Missing X-Relay-Peer on WebSocket MUST receive() before websocket.close.
            ws_order = []
            async def run_ws():
                scope = {
                    'type': 'websocket', 'path': '/connect',
                    'client': ('127.0.0.1', 50000),
                    'headers': [(b'host', b'portal.example.com'), (b'x-forwarded-proto', b'https')],
                }
                async def receive():
                    ws_order.append('receive')
                    return {'type': 'websocket.connect'}
                async def send(msg):
                    ws_order.append(('send', msg['type'], msg.get('code')))
                await gateway.application(scope, receive, send)
            asyncio.run(run_ws())
            self.assertEqual(ws_order, ['receive', ('send', 'websocket.close', 1008)])
        finally:
            self._restore_modules(saved)

    def test_owner_multi_tab_issue_keys(self):
        saved = self._install_django_stubs(_FakeCache())
        try:
            import portal.owner as owner
            session = {}
            tab1 = owner.allocate_issue_key(session)
            tab2 = owner.allocate_issue_key(session)
            self.assertNotEqual(tab1, tab2)
            # Consuming tab1 MUST leave tab2 valid.
            self.assertIsNotNone(owner.consume_issue_key(session, tab1))
            self.assertIsNone(owner.consume_issue_key(session, tab1))
            self.assertIsNotNone(owner.consume_issue_key(session, tab2))
        finally:
            self._restore_modules(saved)

    def test_maintenance_motd_spoof_and_chunked_tunnel_header(self):
        saved = self._install_django_stubs(_FakeCache())
        try:
            import portal.maintenance as maint
            self.assertFalse(maint._is_prompt_ready(b''))
            self.assertFalse(maint._is_prompt_ready(b'root@host:~# Welcome banner\nlogin: '))
            self.assertTrue(maint._is_prompt_ready(b'\x1b]0;root@host\x07\x1b[32mroot@host:~#\x1b[0m '))
            # Chunked header read preserves leftover bytes past \r\n\r\n.
            a, b = socket.socketpair()
            try:
                b.sendall(b'HTTP/1.1 200 Connection established\r\n\r\nSSH-2.0-OpenSSH')
                header, rem = maint._read_http_tunnel_header(a)
                self.assertTrue(header.endswith(b'\r\n\r\n'))
                self.assertEqual(rem, b'SSH-2.0-OpenSSH')
            finally:
                a.close()
                b.close()
        finally:
            self._restore_modules(saved)


class _NoopCtx:
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class MiscSectionRegressionTests(unittest.TestCase):
    def test_config_image_regex_and_self_reality_dest(self):
        from jp import config
        with self.assertRaises(ValueError):
            config.validate_image('docker-io/metacubex/mihomo@sha256:' + 'a' * 64)
        with self.assertRaisesRegex(ValueError, 'proxy domain'):
            config.server_config(['reality'], config.example_secrets(), 'node.example.com', 'node.example.com:443', 'www.example.org')

    def test_client_policy_nested_skip_cert_verify_and_expected_status(self):
        from jp.client_policy import stable_profile
        src = {'proxies': [{'name': 'h', 'type': 'hysteria2', 'server': '1.2.3.4', 'port': 443,
                            'password': 'pw', 'realm-opts': {'enable': True, 'skip-cert-verify': True}}]}
        with self.assertRaises(ValueError):
            stable_profile(src)
        clean = {'proxies': [{'name': 'h', 'type': 'hysteria2', 'server': '1.2.3.4', 'port': 443, 'password': 'pw'}]}
        prof = stable_profile(clean)
        auto = next(g for g in prof['proxy-groups'] if g['name'] == 'JP-AUTO')
        self.assertEqual(auto['expected-status'], '204')

    def test_quickstart_rejects_trailing_dot_example_host_and_ipv6_dest(self):
        from jp.quickstart import _split_host, plan
        self.assertEqual(_split_host('[::1]:443'), '::1')
        self.assertEqual(_split_host('example.com.:443'), 'example.com')
        with tempfile.TemporaryDirectory() as temp:
            state = Path(temp) / 'state'
            settings_dot = {'server': '198.51.100.10', 'domain': 'node.test',
                            'reality_sni': 'www.test', 'reality_dest': 'example.com.:443',
                            'protocols': ['reality']}
            with self.assertRaises(ValueError):
                plan(settings_dot, state)
            settings_ex = {'server': '198.51.100.10', 'domain': 'node.test',
                           'reality_sni': 'www.test', 'reality_dest': 'example.com:443',
                           'protocols': ['reality']}
            with self.assertRaisesRegex(ValueError, 'example'):
                plan(settings_ex, state)

    def test_measurements_aggregate_reports_success_rate_and_itt(self):
        from jp.measurements import aggregate
        res = aggregate([{'ok': True, 'mbps': 165}, {'ok': False}, {'ok': False}])
        self.assertAlmostEqual(res['success_rate'], 1 / 3)
        self.assertEqual(res['itt_median_mbps'], 0.0)

    def test_build_docs_title_ignores_fenced_code_comments(self):
        md_mod = types.ModuleType('markdown')
        md_ext = types.ModuleType('markdown.extensions')
        md_toc = types.ModuleType('markdown.extensions.toc')
        md_toc.slugify_unicode = lambda x, sep='-': x
        with patch.dict(sys.modules, {'markdown': md_mod, 'markdown.extensions': md_ext, 'markdown.extensions.toc': md_toc}):
            docs_mod = _load_module('build_docs_mod', ROOT / 'scripts/build-docs.py')
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp) / 'doc.md'
            p.write_text('```sh\n# not a title\n```\n# Real Title\n', encoding='utf-8')
            self.assertEqual(docs_mod.title(p), 'Real Title')

    def test_trojan_template_has_explicit_alpn_and_ci_hardening(self):
        trojan = json.loads((ROOT / 'templates/clients/trojan.example.yaml').read_text(encoding='utf-8'))
        self.assertEqual(trojan['proxies'][0]['alpn'], ['h2', 'http/1.1'])
        ci = (ROOT / 'ci/verify.yml').read_text(encoding='utf-8')
        self.assertIn('compileall -q jp portal scripts tests lab', ci)
        self.assertIn('if: success()', ci)
        self.assertNotIn('if: always()', ci)

    def test_perf_target_aligns_alpn_and_disables_nagle(self):
        target = (ROOT / 'lab/perf_target.py').read_text(encoding='utf-8')
        self.assertIn('disable_nagle_algorithm = True', target)
        self.assertIn("set_alpn_protocols(['http/1.1'])", target)


if __name__ == '__main__':
    unittest.main()
