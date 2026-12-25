# Personal Proxy Setup

[![RFC Index](https://img.shields.io/badge/RFC%20Handbook-wohuishuo.github.io-0f3057)](https://wohuishuo.github.io/cn-campus-net-rfc/)
[![Security Audit](https://img.shields.io/badge/audit-ACL%20248%20remediated-2d7a47)](PPS_248_STATUS.md)
[![Tests](https://img.shields.io/badge/tests-72%20run%20%7C%200%20failed-1d4e89)](ci/verify.yml)
[![License](https://img.shields.io/badge/license-MIT-4b5563)](LICENSE)

**English** · [简体中文](README.zh-CN.md) · [Русский](README.ru.md) · [RFC Troubleshooting Site](https://wohuishuo.github.io/cn-campus-net-rfc/)

Deploy a pinned, hardened **Mihomo** personal proxy stack on **Ubuntu 24.04** with **Docker Compose**, token-protected HTTPS subscriptions, atomic certificate/config rotation, and an optional **metered guest-pass portal** (isolated process, expiry + shared upload/download quota).

> **Hit campus Wi-Fi throttling, packet loss, DNS stalls, or gRPC timeouts?**  
> Read our RFC-style field handbook with sanitized 2026-09~12 raw JSON datasets and `-race`-verified Go patches:  
> **[https://wohuishuo.github.io/cn-campus-net-rfc/](https://wohuishuo.github.io/cn-campus-net-rfc/)** ([GitHub](https://github.com/wohuishuo/cn-campus-net-rfc))

---

## Quick Start (3 Steps)

1. Prepare a fresh **Ubuntu 24.04 amd64** VPS with Docker Engine, Compose, Git, Python 3.12, and OpenSSL. Point a **DNS-only** A record at the VPS and open TCP/UDP `443`.
2. Clone into `/opt/personal-proxy-setup` and fill in your domain + DNS credentials following [`docs/quickstart.md`](docs/quickstart.md).
3. Preview the plan first, then apply and import the generated profile:

```bash
sudo bash install.sh --settings /var/lib/relay-lab/settings.json
```

---

## Architecture

![Personal client connects to the VPS proxy; guests use an isolated gateway and proxy.](docs/assets/architecture.svg)

- **Default entries**: `VLESS REALITY` (`TCP 443`) + `Hysteria2` (`UDP 443`).
- **Optional entries**: `AnyTLS`, `TUIC v5`, `Trojan`, `Shadowsocks` (`TCP/UDP 8388`), `VLESS` over `XHTTP` / `WS` / `gRPC`. (All 9 entries share **7 public ports** — see [`docs/ports.md`](docs/ports.md).)
- **Security hardening (2026-12 audit)**:
  - Atomic subscription publishing with TLS leaf-cert SHA-256 pinning & revoked-token `404` checks (`jp/subscription.py`).
  - Casefold-safe streaming archive extraction (`jp/operations.py`).
  - Atomic `iptables-restore --wait --noflush` / `ip6tables-restore` guest egress isolation (`templates/guest/guest-egress.sh`).
  - Full PEM private-key armor detection (`RSA`/`EC`/`DSA`/`ENCRYPTED`/`OPENSSH`/`PGP`) in `scripts/package.py` & `scripts/scan-secrets.py`.
  - Fail-closed `X-Relay-Peer` rate limiting, multi-slot `issue_key` tokens, and buffered prompt detection (`portal/*`).

---

## Documentation Map

| Topic | Guide |
| --- | --- |
| Fresh VPS install & prerequisites | [`docs/quickstart.md`](docs/quickstart.md) |
| All 9 protocols & port table | [`docs/ports.md`](docs/ports.md) |
| Architecture & request flow | [`docs/architecture.md`](docs/architecture.md) |
| Client failover (`fallback` vs `url-test`) | [`docs/client-selection.md`](docs/client-selection.md) |
| Updates, backups, cert renewal & rollback | [`docs/server-setup.md`](docs/server-setup.md) |
| Metered guest portal & owner dashboard | [`docs/guest-portal.md`](docs/guest-portal.md) |
| 2026-12 V6 Brutal & mobile failover summary | [`docs/v6-brutal-20261225.md`](docs/v6-brutal-20261225.md) |
| 248-item security/algorithm remediation log | [`PPS_248_STATUS.md`](PPS_248_STATUS.md) |
| Benchmarks & test scope | [`docs/evidence.md`](docs/evidence.md) |

---

[Protocol Handbook](docs/training/README.md) · [Pinned Dependencies](versions.lock.json) · [Security Policy](SECURITY.md) · [Third Party](THIRD_PARTY.md) · [MIT License](LICENSE)
