"""Owner-only serial maintenance transport. Public guest installations never configure this adapter."""

import base64
import json
import os
import re
import secrets
import socket
import subprocess
import threading
import time
import zlib
from pathlib import Path

from django.conf import settings

LOCK = threading.Lock()
ACTIONS = {"status", "restart", "update"}


def _forward(src, dst):
    try:
        while data := src.recv(32768):
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


ANSI_ESCAPE_RE = re.compile(rb"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))")
SHELL_PROMPT_RE = re.compile(rb"(?:^|\n)root@[\w.-]+:[^\n]{0,160}#\s*$")


def _strip_ansi(raw):
    return ANSI_ESCAPE_RE.sub(b"", raw).replace(b"\r", b"")


def _is_prompt_ready(raw_after_probe):
    """Require a root shell prompt on the final line of fresh post-probe output (never MOTD)."""
    if not raw_after_probe:
        return False
    clean = _strip_ansi(raw_after_probe)
    return bool(SHELL_PROMPT_RE.search(clean))


def _read_http_tunnel_header(sock, max_bytes=8192):
    """Read HTTP CONNECT response header using chunked buffering; return (header, remainder)."""
    buf = bytearray()
    while len(buf) < max_bytes:
        sep = buf.find(b"\r\n\r\n")
        if sep != -1:
            end = sep + 4
            return bytes(buf[:end]), bytes(buf[end:])
        part = sock.recv(min(4096, max_bytes - len(buf)))
        if not part:
            return bytes(buf), b""
        buf.extend(part)
    sep = buf.find(b"\r\n\r\n")
    if sep != -1:
        end = sep + 4
        return bytes(buf[:end]), bytes(buf[end:])
    return bytes(buf), b""


def _tunnel(listener, gateway, proxy_port, connections):
    try:
        local, _ = listener.accept()
        connections.append(local)
        remote = socket.create_connection(("127.0.0.1", proxy_port), timeout=8)
        connections.append(remote)
        remote.sendall(f"CONNECT {gateway}:22 HTTP/1.1\r\nHost: {gateway}:22\r\n\r\n".encode())
        header, remainder = _read_http_tunnel_header(remote)
        if not header.endswith(b"\r\n\r\n") or not re.match(rb"HTTP/1\.[01] 200 ", header):
            return
        remote.settimeout(None)
        if remainder:
            local.sendall(remainder)
        threading.Thread(target=_forward, args=(local, remote), daemon=True).start()
        _forward(remote, local)
    except OSError:
        pass


def command(action):
    if action not in ACTIONS or not settings.LOCAL:
        raise ValueError("Unsupported operation")
    cfg = settings.CONFIG["maintenance"]
    if not LOCK.acquire(blocking=False):
        return {"result": "busy"}
    listener = socket.socket()
    connections = []
    proc = None
    try:
        gateway = cfg["gateway"]
        if not re.fullmatch(r"[a-z0-9.-]+", gateway) or not all(
            re.fullmatch(r"[A-Za-z0-9_-]+", cfg[k]) for k in ("user", "instance")
        ):
            raise ValueError("Invalid management configuration")
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(10)
        threading.Thread(
            target=_tunnel,
            args=(listener, gateway, settings.CONFIG["owner_proxy_port"], connections),
            daemon=True,
        ).start()
        args = [
            "ssh",
            "-F",
            "NUL" if os.name == "nt" else "/dev/null",
            "-o",
            "BatchMode=yes",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "HostKeyAlias=" + gateway,
            "-o",
            "UserKnownHostsFile=" + cfg["known_hosts"],
            "-o",
            "HostKeyAlgorithms=ecdsa-sha2-nistp256",
            "-o",
            "ConnectTimeout=10",
            "-o",
            "EscapeChar=none",
            "-i",
            cfg["identity"],
            "-p",
            str(listener.getsockname()[1]),
            "-tt",
            cfg["user"] + "@127.0.0.1",
            cfg["instance"],
        ]
        proc = subprocess.Popen(
            args,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
            env=dict(os.environ, TERM="xterm"),
        )
        data = bytearray()
        total_seen = 0
        mutex = threading.Lock()

        def read():
            nonlocal total_seen
            while chunk := proc.stdout.read(4096):
                with mutex:
                    total_seen += len(chunk)
                    data.extend(chunk)
                    del data[:-32768]

        threading.Thread(target=read, daemon=True).start()

        def snapshot():
            with mutex:
                return bytes(data), total_seen

        time.sleep(1.5)
        _, baseline = snapshot()
        proc.stdin.write(b"\n")
        # Require a fresh, settled shell prompt received strictly after our probe newline
        # so MOTD banners containing prompt-like text cannot trigger early command injection.
        stable_hits = 0
        last_seen = baseline
        for attempt in range(100):
            buf, seen = snapshot()
            fresh_count = max(0, seen - baseline)
            fresh = buf[-fresh_count:] if fresh_count and fresh_count <= len(buf) else (buf if fresh_count > len(buf) else b"")
            if _is_prompt_ready(fresh):
                if seen == last_seen:
                    stable_hits += 1
                    if stable_hits >= 2:
                        break
                else:
                    stable_hits = 0
                    last_seen = seen
            else:
                stable_hits = 0
                last_seen = seen
            if proc.poll() is not None:
                return {"result": "unreachable"}
            if attempt in (12, 30):
                _, baseline = snapshot()
                stable_hits = 0
                last_seen = baseline
                proc.stdin.write(b"\n")
            time.sleep(0.2)
        else:
            return {"result": "no_shell"}
        fingerprint = cfg["guest_fingerprint"]
        if not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", fingerprint):
            raise ValueError("Invalid guest fingerprint")
        pin = json.loads((Path(__file__).resolve().parents[1] / "versions.lock.json").read_text())["images"][
            "mihomo"
        ]["digest"]
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", pin):
            raise ValueError("Invalid image pin")
        nonce = "RESULT_" + secrets.token_hex(12)
        code = (
            Path(__file__).with_name("node_action.py").read_text(encoding="utf-8")
            + "\nprint("
            + repr(nonce)
            + "+json.dumps(perform("
            + ",".join(map(repr, (action, fingerprint, pin)))
            + ")))"
        )
        blob = base64.b64encode(zlib.compress(code.encode())).decode("ascii")
        line = (
            "python3 -c \"import base64,zlib;exec(zlib.decompress(base64.b64decode('" + blob + "')))\"\n"
        ).encode()
        if len(line) > 3800:
            raise RuntimeError("Command exceeds serial frame")
        for pos in range(0, len(line), 96):
            proc.stdin.write(line[pos : pos + 96])
            time.sleep(0.05)
        for _ in range(65):
            buf, _ = snapshot()
            match = re.search(rb"(?:^|[\r\n])" + nonce.encode() + rb"(\{[^\r\n]+\})", buf)
            if match:
                return json.loads(match[1])
            time.sleep(0.2)
        return {"result": "unknown"}
    except (OSError, ValueError, subprocess.SubprocessError):
        return {"result": "unreachable"}
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
            proc.stdin.close()
            proc.stdout.close()
        listener.close()
        for sock in connections:
            sock.close()
        LOCK.release()
