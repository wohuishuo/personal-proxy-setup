"""Single-worker front-door budgets. Client addresses are keyed in memory and never logged."""
import hmac
import ipaddress
import threading
import time

from django.conf import settings
from django.core.cache import cache

# Per-address and whole-service attempts per window, in seconds.
BUDGETS = {
    "/register/": (3600, 6, 40),
    "/login/": (600, 25, 200),
    "/questions/": (3600, 8, 100),
    "/apply/": (600, 15, 150),
    "/connect": (60, 80, 1200),
}
_LOCK = threading.Lock()


def normalize_peer(peer):
    """Normalize client address bytes/str; collapse IPv6 to /64 prefix to prevent rotation bypass."""
    if isinstance(peer, bytes):
        text = peer.decode("ascii", "ignore").strip()
    elif isinstance(peer, str):
        text = peer.strip()
    else:
        return None
    if not text:
        return None
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return str(addr.ipv4_mapped)
        net = ipaddress.IPv6Network((addr, 64), strict=False)
        return str(net.network_address) + "/64"
    return str(addr)


def _atomic_incr(key, timeout):
    """Increment cache counter safely even if the key is evicted between add and incr."""
    with _LOCK:
        for _ in range(3):
            cache.add(key, 0, timeout=timeout)
            try:
                return cache.incr(key)
            except ValueError:
                # Key expired or was evicted by LocMemCache culling between add() and incr().
                continue
        cache.set(key, 1, timeout=timeout)
        return 1


def allow(path, peer):
    normalized = normalize_peer(peer)
    if normalized is None:
        return False
    window, per_client, total = BUDGETS[path]
    slot = int(time.time()) // window
    prefix = f"front:{path}:{slot}:"
    identifier = hmac.digest(settings.SECRET_KEY.encode(), normalized.encode("ascii"), "sha256").hex()[:24]
    for key, maximum in [(prefix + identifier, per_client), (prefix + "all", total)]:
        if _atomic_incr(key, timeout=window + 2) > maximum:
            return False
    return True
