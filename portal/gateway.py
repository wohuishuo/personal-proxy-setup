"""A metered byte bridge. Uvicorn handles WebSocket/TLS and Mihomo handles VLESS."""

import asyncio
import ssl
from contextlib import suppress
from urllib.parse import urlsplit
from asgiref.sync import sync_to_async
from django.conf import settings
from django.db.models import F
from django.utils import timezone
from django.core.asgi import get_asgi_application

django_app = get_asgi_application()
from .models import Pass
from .limits import BUDGETS, allow, normalize_peer

CHUNK = 32768
upstream_tls = ssl.create_default_context(cafile=str(settings.STATE / "core-state" / "loopback.crt"))


def _canonical_netloc(scheme, hostname, port):
    host = (hostname or "").lower()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    default_port = 443 if scheme == "https" else 80
    if port is not None and port != default_port:
        return f"{host}:{port}"
    return host


def normalize_origin(raw):
    """Normalize an Origin header / base URL (lowercase scheme+host, strip default port)."""
    if isinstance(raw, bytes):
        text = raw.decode("ascii", "replace").strip()
    elif isinstance(raw, str):
        text = raw.strip()
    else:
        return None
    if not text or text.lower() == "null":
        return None
    try:
        parsed = urlsplit(text)
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        return None
    if parsed.username or parsed.password or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        return None
    return f"{scheme}://{_canonical_netloc(scheme, parsed.hostname, parsed.port)}"


def normalize_host(raw, scheme=None):
    """Normalize a Host header for comparison against the configured origin netloc."""
    if isinstance(raw, bytes):
        text = raw.decode("ascii", "replace").strip().lower()
    elif isinstance(raw, str):
        text = raw.strip().lower()
    else:
        return ""
    if not text:
        return ""
    expected_scheme = (scheme or settings.ORIGIN.scheme).lower()
    try:
        parsed = urlsplit(f"{expected_scheme}://{text}")
        return _canonical_netloc(expected_scheme, parsed.hostname, parsed.port)
    except ValueError:
        return text


async def _reject_ws(receive, send, code=1008):
    with suppress(OSError, RuntimeError):
        await receive()
    with suppress(OSError, RuntimeError):
        await send({"type": "websocket.close", "code": code})


async def application(scope, receive, send):
    headers = dict(scope.get("headers", ()))
    expected_base = normalize_origin(settings.BASE)
    expected_host = normalize_host(settings.ORIGIN.netloc, settings.ORIGIN.scheme)
    req_host = normalize_host(headers.get(b"host", b""), settings.ORIGIN.scheme)
    if not settings.LOCAL and req_host == expected_host:
        public = (scope.get("client") or ("",))[0] in ("127.0.0.1", "::1") and headers.get(
            b"x-forwarded-proto"
        ) == b"https"
        blocked = scope["path"].startswith(("/admin", "/owner"))
        if not public or blocked:
            if scope["type"] == "http":
                await send({"type": "http.response.start", "status": 404, "headers": []})
                return await send({"type": "http.response.body", "body": b""})
            return await _reject_ws(receive, send, 1008)
        if scope["path"] in BUDGETS and (scope.get("method") == "POST" or scope["type"] == "websocket"):
            peer = normalize_peer(headers.get(b"x-relay-peer"))
            if peer is None:
                if scope["type"] == "websocket":
                    return await _reject_ws(receive, send, 1008)
                await send({"type": "http.response.start", "status": 403, "headers": [(b"content-type", b"text/plain; charset=utf-8")]})
                return await send({"type": "http.response.body", "body": "缺少有效的来源地址标识。".encode()})
            if not allow(scope["path"], peer):
                if scope["type"] == "websocket":
                    return await _reject_ws(receive, send, 1008)
                await send({"type": "http.response.start", "status": 429, "headers": [(b"content-type", b"text/plain; charset=utf-8")]})
                return await send({"type": "http.response.body", "body": "请求过于频繁，请稍后再试。".encode()})
        scope = dict(scope, scheme="https" if scope["type"] == "http" else "wss")
    if scope["type"] == "http":
        return await django_app(scope, receive, send)
    if scope["type"] != "websocket":
        raise NotImplementedError
    await receive()
    auth = headers.get(b"authorization", b"")
    origin_ok = True
    if b"origin" in headers:
        origin_ok = expected_base is not None and normalize_origin(headers[b"origin"]) == expected_base
    if (
        scope["path"] != "/connect"
        or len(auth) > 180
        or not auth.startswith(b"Bearer ")
        or req_host != expected_host
        or not origin_ok
    ):
        return await send({"type": "websocket.close", "code": 1008})
    grant = await sync_to_async(Pass.from_token)(auth[7:].decode("ascii", "replace"), "wire")
    if not grant:
        return await send({"type": "websocket.close", "code": 1008})
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                "127.0.0.1",
                settings.CONFIG["core_port"],
                ssl=upstream_tls,
                server_hostname="relay-guest.internal",
            ),
            3,
        )
    except (TimeoutError, OSError):
        return await send({"type": "websocket.close", "code": 1011})
    tasks = []
    charge = sync_to_async(Pass.charge)

    async def upload():
        while True:
            message = await receive()
            data = message.get("bytes")
            if data is None or message["type"] == "websocket.disconnect":
                return
            for pos in range(0, len(data), CHUNK):
                part = data[pos : pos + CHUNK]
                if not await charge(grant.pk, len(part), upload=True):
                    return
                writer.write(part)
                await writer.drain()

    async def download():
        while data := await reader.read(CHUNK):
            if not await charge(grant.pk, len(data)):
                return
            await send({"type": "websocket.send", "bytes": data})

    async def watchdog():
        while True:
            await asyncio.sleep(1)
            if not await Pass.objects.filter(
                pk=grant.pk, status=Pass.Status.ACTIVE, expires__gt=timezone.now(), used__lt=F("limit")
            ).aexists():
                return

    try:
        await send({"type": "websocket.accept"})
        tasks = [asyncio.create_task(f()) for f in (upload, download, watchdog)]
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        writer.close()
        with suppress(OSError, RuntimeError):
            await send({"type": "websocket.close", "code": 1000})
        with suppress(OSError, RuntimeError):
            await writer.wait_closed()
