# Personal Proxy Setup

[![RFC Index](https://img.shields.io/badge/RFC%20Handbook-wohuishuo.github.io-0f3057)](https://wohuishuo.github.io/cn-campus-net-rfc/)
[![Security Audit](https://img.shields.io/badge/audit-ACL%20248%20remediated-2d7a47)](PPS_248_STATUS.md)
[![Tests](https://img.shields.io/badge/tests-72%20run%20%7C%200%20failed-1d4e89)](ci/verify.yml)
[![License](https://img.shields.io/badge/license-MIT-4b5563)](LICENSE)

**English** · [简体中文](README.zh-CN.md) · [RFC Troubleshooting Site](https://wohuishuo.github.io/cn-campus-net-rfc/)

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

```text
  [Desktop / Mobile Client]   (Clash Verge · FlClash · Clash Mi)
     │
     ├─ CN / LAN / Portal ──► DIRECT (104 zero-download rules · IP-DoH)
     │
     └─ Foreign Traffic ────► Tiered fallback (NOT url-test)
                                ├─ Tier 1 (QUIC): JP-HY2 (Brutal) ─► JP-TUIC (bbr_meta_v1)
                                └─ Tier 2 (TCP):  AnyTLS ─► Trojan ─► SS ─► gRPC (pool2+ping15)
                                          │
                                          ▼
  [Ubuntu 24.04 VPS · Docker Compose]
     ├── jp-proxy (Mihomo, pinned digest, non-root, read-only rootfs, cap_drop ALL)
     │     └── Default: REALITY (TCP 443) + Hysteria2 (UDP 443, backward-compat Brutal)
     │         Optional: AnyTLS / TUIC v5 / Trojan / SS / XHTTP / WS / gRPC (7 public ports)
     ├── subscription (Caddy HTTPS, token routes, leaf-cert SHA-256 pinning, atomic publish)
     │     └── config.yaml (desktop) · mobile.yaml (6 independent nodes, UDP-block safe)
     └── guest-portal [optional] (isolated Django + meter process)
           └── atomic iptables-restore / ip6tables-restore egress isolation + shared quota
```

- **Zero old-client breakage**: Hysteria2 Brutal server negotiation (`ignore-client-bandwidth: false`) keeps clients without `up`/`down` on plain BBR automatically.
- **2026-12 security hardening** ([`PPS_248_STATUS.md`](PPS_248_STATUS.md)): revoked-token `404` checks, `casefold()` streaming archive extraction, full PEM private-key armor detection (`RSA`/`EC`/`DSA`/`ENCRYPTED`/`OPENSSH`/`PGP`), fail-closed `X-Relay-Peer` rate limiting, and multi-slot `issue_key` tokens.

---

[Quickstart](docs/quickstart.md) · [Ports](docs/ports.md) · [Guest Portal](docs/guest-portal.md) · [V6/V7 Summary](docs/v6-brutal-20261225.md) · [Pinned Dependencies](versions.lock.json) · [Security](SECURITY.md) · [MIT License](LICENSE)
