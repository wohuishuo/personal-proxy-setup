# personal-proxy-setup

> **Deploy a pinned Mihomo proxy + HTTPS subscription server on an Ubuntu 24.04 VPS with Docker Compose.**  
> **简体中文**: [README.zh-CN.md](README.zh-CN.md) · **Troubleshooting Docs**: [English RFC Site](https://wohuishuo.github.io/cn-campus-net-rfc/en/) · [中文排障站点](https://wohuishuo.github.io/cn-campus-net-rfc/) · [Submit an Issue](https://github.com/wohuishuo/personal-proxy-setup/issues/new/choose)

Default stack enables `VLESS REALITY` (TCP `443`) and `Hysteria2` (UDP `443`, backward-compatible Brutal), plus optional protocols (`AnyTLS`, `TUIC v5`, `Trojan`, `SS`, `XHTTP`, `WS`, `gRPC`), token-protected HTTPS subscriptions, and an optional metered guest-pass portal.

---

## Quick Lookup (What Do You Want to Do?)

| Goal | Open | Notes |
| --- | --- | --- |
| Install on a fresh Ubuntu 24.04 VPS | [`docs/quickstart.md`](docs/quickstart.md) | 3-step setup, preview mode before changes |
| Check protocols and firewall ports | [`docs/ports.md`](docs/ports.md) | Default 443 + 7 optional public ports |
| Update, rotate certs, back up, or roll back | [`docs/server-setup.md`](docs/server-setup.md) | Atomic publish and rollback notes |
| Set up temporary guest passes with quota | [`docs/guest-portal.md`](docs/guest-portal.md) | Isolated process, expiry + shared UL/DL cap |
| Client slow, timing out, or offline on Wi-Fi | [CN-Campus-Net RFC (EN)](https://wohuishuo.github.io/cn-campus-net-rfc/en/) | Copy-paste fixes for Clash / Mihomo / FlClash |
| Read 2026-12 campus Wi-Fi benchmarks | [`docs/v6-brutal-20261225.md`](docs/v6-brutal-20261225.md) | Before/after numbers and untested limits |
| Review recent code & security fixes | [`docs/PPS_248_STATUS.md`](docs/PPS_248_STATUS.md) | Fix ledger (72 tests run, 0 failed, 5 skipped) |
| Report a deploy bug or ask for help | [New Issue](https://github.com/wohuishuo/personal-proxy-setup/issues/new/choose) | Use the redacted issue form |

---

## Quick Start (3 Steps)

1. Prepare a fresh **Ubuntu 24.04 amd64** VPS with Docker Engine, Compose, Git, Python 3.12, and OpenSSL. Point a **DNS-only** A record to the VPS and open TCP/UDP `443`.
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
     ├─ CN / LAN / Portal ──► DIRECT (104 embedded CN rules · IP-DoH)
     │
     └─ Foreign Traffic ────► Tiered fallback (not url-test)
                                ├─ Tier 1 (QUIC): JP-HY2 (Brutal) ─► JP-TUIC (bbr_meta_v1)
                                └─ Tier 2 (TCP):  AnyTLS ─► Trojan ─► SS ─► gRPC (pool 2, ping 15)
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

- **Backward-compatible Brutal**: server setting `ignore-client-bandwidth: false` keeps old clients without `up`/`down` on plain BBR automatically.
- **2026-12 fixes** ([`docs/PPS_248_STATUS.md`](docs/PPS_248_STATUS.md)): revoked-token `404` checks, `casefold()` streaming archive extraction, full PEM private-key header checks (`RSA`/`EC`/`DSA`/`ENCRYPTED`/`OPENSSH`/`PGP`), fail-closed `X-Relay-Peer` rate limiting, and multi-slot `issue_key` tokens.

---

## How to Submit an Issue

1. Open **[New Issue](https://github.com/wohuishuo/personal-proxy-setup/issues/new/choose)** and choose:
   - **Deploy / Script Issue**: install errors, Docker/Caddy failures, certificate rotation, or guest-portal bugs
   - **Docs / Errata**: outdated commands, wrong port mappings, or clarification requests
2. For slow speed, timeouts, or campus Wi-Fi routing issues (not server install bugs), check the [CN-Campus-Net RFC handbook](https://wohuishuo.github.io/cn-campus-net-rfc/en/) first or open an issue there.
3. You can also copy the template from the pinned issue on the [Issues tab](https://github.com/wohuishuo/personal-proxy-setup/issues).
4. **Redact before posting**: never paste real VPS/campus IPs, domains, DNS API tokens, passwords, UUIDs, private keys, or subscription URLs. Replace them with `198.51.100.x`, `2001:db8::x`, and `example.com`.

---

[Quickstart](docs/quickstart.md) · [Ports](docs/ports.md) · [Guest Portal](docs/guest-portal.md) · [2026-12 Benchmarks](docs/v6-brutal-20261225.md) · [Pinned Dependencies](versions.lock.json) · [Security](SECURITY.md) · [MIT License](LICENSE)
