# Personal-Proxy-Setup ACL 248-Item Remediation Status

**Workspace:** Clean temporary clone at `<USER_HOME>\AppData\Local\Temp\opencode\pps-acl-fix` (not pushed to GitHub; user `relay-lab` and production VPS untouched).
**Source Report:** `ACL_Algorithm_Review_PersonalProxySetup_248.md` (248 items total: 62 upstream Mihomo Go, 62 port/config/subscription drift, 62 self-owned concurrency/firewall/portal, 62 benchmark/CI/packaging/test).
**Date:** 2026-12-25

---

## Verification Summary

| Check | Command | Result |
|---|---|---|
| Full unit & regression tests | `python -B scripts/run-tests.py` | **72 passed, 0 failed, 0 errors, 5 skipped** (47 baseline + 25 new regressions in `tests/test_acl_248_regressions.py`) |
| Secret scanner | `python -B scripts/scan-secrets.py` | **`status: passed`, `findings: []`** |
| Bytecode compile (incl. `portal`) | `python -B -m compileall -q jp portal scripts tests lab` | **Exit 0** |
| Shell syntax check (Git Bash) | `bash -n install.sh scripts/healthcheck.sh scripts/check-host.sh templates/guest/guest-egress.sh` | **Exit 0** |
| Packaging end-to-end smoke test | `python -B scripts/package.py --output <temp.zip>` | **157 files, 200514 bytes, 100% prefixed `personal-proxy-setup/`, 0 `relay-lab/` entries** |

Skipped tests (5, all pre-existing opt-in external-tool/Docker suites): `test_backup.BackupTests` (`JP_AGE`/`JP_AGE_KEYGEN` unset), `test_certificates.CertificateTests.test_pinned_lego_accepts_real_command_flags_without_network` (`JP_LEGO` unset), `test_healthcheck.ListenerHealthTests` (2 tests, `JP_DOCKER_TEST=1` unset), `test_subscription.SubscriptionTests` (`JP_DOCKER_TEST=1` unset).

---

## 1. Fixed Self-Owned Defects

### Subscription & Certificate Pinning (`jp/subscription.py`, `scripts/subscription.py`)
- **#063, #064, #079 — Recursive TLS & Hysteria2 validation** (`jp/subscription.py:35-70`): `client_bytes()` now recursively scans `proxies` (including nested `realm-opts`, `plugin-opts`) and `proxy-providers` for truthy `skip-cert-verify`, and validates `hysteria2` `obfs` mode (`salamander`/`gecko`) with non-empty `obfs-password`.
- **#090 — Custom port in Caddyfile** (`jp/subscription.py:123-172`): `prepare()` replaces hardcoded `:2087` with the actual `port` argument and persists optional `ca` in `settings.json`.
- **#091 — Non-loopback bind self-check** (`jp/subscription.py:84-90`, `223-230`): `check()` resolves against `settings.json`'s `bind` address when `public=False` and `bind != '0.0.0.0'`.
- **#093, #247 — `ca` propagation, leaf cert pinning, and revocation verification** (`jp/subscription.py:73-120`, `185-340`, `scripts/subscription.py:20-41`):
  - Added `--ca` CLI flag in `scripts/subscription.py` and forwarded `ca` through `prepare`, `deploy`, `check`, `refresh_certificate`, `publish`, and `rotate`.
  - Added `fetch_with_cert()` to capture the peer TLS leaf certificate DER SHA-256; `check()` pins it against `certs/live/server.crt`.
  - `rotate()` records `old_url` (bounded to last 20) in `subscription/revoked-urls.json`; `check()` verifies every revoked URL returns `404` with `b'Not found'`.
  - `refresh_certificate()` strips trailing newline when comparing `loaded-cert.sha256` and forwards `ca` to `deploy()`.
  - `publish()` stages and re-validates candidate content in `subscription/staging/` before touching live `www/config.yaml`, replaces atomically via `_atomic_write_served()` (temp file + `fsync` + ownership/mode *before* `os.replace`), passes `ca` to `check()`, and atomically restores `previous` on failure.

### Archive Extraction, Deployment & Backup (`jp/operations.py`)
- **#139, #140 — Safe streaming extraction & casefold deduplication** (`jp/operations.py:38-83`): `extract_safe()` iterates lazily instead of `getmembers()`, enforces canonical `PurePosixPath` (`p.as_posix() == m.name`), blocks Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1-9`, `LPT1-9`), rejects negative/oversized members (>64 MiB), and deduplicates by `.casefold()`.
- **#131 — Idempotent activation & rollback pointer** (`jp/operations.py:23-35`): `activate()` preserves `previous` on idempotent re-deploy (`release == current`) and clears `previous` on `rollback=True` so a second rollback cannot reactivate a broken release.
- **#134, #135, #137 — Strict health JSON parsing, cleanup, & secret lineage** (`jp/operations.py:95-136`, `171-250`):
  - `prepare()` stages in a temp directory before atomic `os.replace` and records `secret_sha256` + `prior` in `manifest.json`.
  - `deploy()` rejects descendants of `revoked-releases.json` or fingerprints in `revoked-secrets.json`.
  - `_compose_services_healthy()` strictly parses JSON array/lines/object from `docker compose ps --format json` instead of raw substring checks.
  - Recovery stops the failed target container before restoring (and again in fallback exception handler) so half-failed containers do not remain active.
- **#141, #142 — Backup/restore atomicity & transient-file exclusion** (`jp/operations.py:261-334`): `backup()` excludes `.operation.lock` and `.write-*`, writes `age` output to a fresh private temp directory (preserving `age`'s no-overwrite semantics) before atomic `os.replace`, handles `TimeoutExpired`, and `restore()` deletes `target` if post-extract permissions fail.

### Packaging & Secret Scanning (`scripts/package.py`, `scripts/scan-secrets.py`)
- **#222, #223, #224, #225, #226, #228, #230**:
  - `PRIVATE_KEY_RE` generalized to `rb'-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----'` in both `scripts/scan-secrets.py:10` and `scripts/package.py:16` (blocks plain `PRIVATE KEY`, `RSA`, `EC`, `DSA`, `ENCRYPTED`, `OPENSSH`, and `PGP PRIVATE KEY BLOCK`).
  - `scripts/package.py:15` archive prefix changed from hardcoded `'relay-lab/'` to `'personal-proxy-setup/'`.
  - `scripts/package.py` reuses `scan-secrets.findings()` directly on a single in-memory byte snapshot (eliminating TOCTOU between scan and zip write), accepts optional `--deny-file`, writes ZIP and `.sha256` via temp files + `os.replace`, and rejects symlinks/NTFS junctions and paths resolving outside `ROOT`.
  - `scripts/scan-secrets.py` adds case-insensitive `age-identity`, double-backslash + WSL `/mnt/[a-z]/Users/` Windows path matching with exact segment boundaries, UTF-16/UTF-32 BOM decoding variants, top-level-only `SKIP` matching (no longer skipping nested `portal/dist/`), and NTFS junction detection.

### Guest Egress Firewall & Systemd Units (`templates/guest/`)
- **#156, #157, #160, #161, #163** (`templates/guest/guest-egress.sh:1-92`):
  - Replaced partial `-C` first/last rule short-circuit with full normalized rule-set verification against `iptables-save -t filter`, including verifying `OUTPUT` jump position 1 and count == 1.
  - Eliminated live `iptables -F` fail-open window by committing `:OUTPUT` + `:RELAY_GUEST_OUT` atomically via `iptables-restore --wait --noflush` (and `ip6tables-restore --wait --noflush` independently).
  - Moved `--dst-type LOCAL` and all RFC 6890 private/reserved rejects (added `192.88.99.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) *before* `RELATED,ESTABLISHED`.
  - Supports configurable `CORE_PORT` (or reading `core_port` from `/var/lib/relay-guest/settings.json`), defaulting to `18767`.
- **#158** (`templates/guest/relay-guest-egress.service:4`): Added `PartOf=ufw.service`.
- **#167** (`templates/guest/relay-guest-edge.socket:5-6`): Replaced `ExecStartPost=/usr/bin/chown` symlink race with native `SocketUser=10001` / `SocketGroup=10001`.

### Guest Portal (`portal/gateway.py`, `portal/limits.py`, `portal/owner.py`, `portal/maintenance.py`, `portal/settings.py`, `portal/views.py`)
- **#166, #171, #175, #178** (`portal/gateway.py:21-177`):
  - Missing/invalid `X-Relay-Peer` now fails closed (`403` HTTP / `1008` WS) instead of collapsing all guests into `'unknown'`.
  - `_reject_ws()` always consumes `websocket.connect` via `await receive()` before sending `websocket.close`.
  - `normalize_origin()` and `normalize_host()` lowercase scheme/host and strip default ports (`:443`/`:80`).
  - Split `finally:` `websocket.close` and `writer.wait_closed()` into separate `suppress(OSError, RuntimeError)` blocks.
- **#173, #174** (`portal/limits.py:21-67`, `portal/settings.py:72-78`):
  - `normalize_peer()` collapses IPv6 addresses to `/64` prefix and rejects empty/invalid addresses.
  - `_atomic_incr()` handles `LocMemCache` eviction `ValueError` between `add()` and `incr()` under lock without 500 crashes; raised `MAX_ENTRIES` to `10000` (`CULL_FREQUENCY: 4`).
- **#171** (`portal/settings.py:25-30`, `portal/views.py:20-35`): Canonicalized `BASE`/`ORIGIN` default ports and allowed `::1` loopback; normalized host check in `GuestLoginForm`.
- **#185, #186** (`portal/views.py:37-44`, `98-100`, `120`): Fixed HTTP dev origin port fallback (`443` vs `80`) and cleared anonymous `session['inquiries']` on login and registration.
- **#078 (probe `pps_owner_single_issue_key_silent_drop`)** (`portal/owner.py:95-169`): Implemented per-form unique `issue_key` tokens (bounded pool of 16 unused keys per session, backward-compatible with `session['issue_key']`), consuming only the submitted key and emitting an explicit warning message on invalid/reused submission instead of silently dropping.
- **#219 (probe `pps_maintenance_motd_prompt_spoof_and_1byte_recv`)** (`portal/maintenance.py:34-185`): Replaced 1-byte `remote.recv(1)` in `_tunnel()` with chunked buffered `_read_http_tunnel_header()` preserving bytes past `\r\n\r\n`; hardened shell prompt detection to strip CSI+OSC ANSI sequences, require a prompt strictly *after* our probe newline (`baseline`), and confirm stability across 2 consecutive polls before sending commands.

### Other Verified Section 2/3/4 Fixes
- **#123, #124** (`jp/config.py:31`, `71-72`): Escaped literal dot in `validate_image` (`docker\.io/`); rejected `reality_dest` pointing back to proxy's own `domain`.
- **#125, #126** (`jp/common.py:27-32`, `84-109`): Opened `.operation.lock` with `os.O_CREAT | os.O_RDWR` (no `O_APPEND`) and explicit `os.lseek(fd, 0, os.SEEK_SET)` before Windows locking/unlocking; added POSIX parent-directory `fsync` after `os.replace` in `write_private()`.
- **#063, #065** (`jp/client_policy.py:17-37`, `74-77`): Recursively rejected nested `skip-cert-verify` in `stable_profile()`; added `'expected-status': '204'` to `JP-AUTO` fallback group.
- **#151, #154, #155** (`jp/certificates.py:36-62`, `89-118`): Checked `-checkend` on every PEM certificate block in fullchain files + `-attime` in `openssl verify`; enforced non-symlink private-mode check inside `acme()`; blocked proxy/TLS/loader env overrides (`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, `NO_PROXY`, `SSL_CERT_FILE`, `SSL_CERT_DIR`, `LD_AUDIT`, `GODEBUG`, `GOTRACEBACK`) in credentials JSON.
- **#144, #145** (`jp/renewal.py:19-49`): Guarded `active is None` and missing `live/server.{crt,key}`; used `write_private()` when saving `certs/previous` instead of read-only `shutil.copy2`.
- **#150, #152** (`jp/quickstart.py:9-29`, `74-78`): Normalized `protocols = validate_protocols(...)` in `plan()` and `install_steps()`, and handled bracketed IPv6 + trailing-dot domain stripping in `_split_host()`.
- **#199** (`jp/measurements.py:11-23`): Added `success_rate` and `itt_median_mbps` alongside existing survivor-only statistics.
- **#112** (`templates/clients/trojan.example.yaml:17-20`): Explicitly pinned `"alpn": ["h2", "http/1.1"]`.
- **#200, #207, #208, #210** (`lab/perf_target.py:12-33`, `55-86`, `99`): Cached precomputed payload SHA-256 digests, set `disable_nagle_algorithm = True`, aligned TLS ALPN to `['http/1.1']`, and set `self.close_connection = True` on truncated POST.
- **#201, #209** (`lab/perf_probe.py:57`, `91-94`): Used `response.read1(65536)` for accurate first-chunk timing and exited non-zero when all readiness checks fail.
- **#218, #219, #221** (`ci/verify.yml:11`, `26-27`, `46`): Switched artifact upload to `if: success()`, added `portal` to `compileall` and `templates/guest/guest-egress.sh` to `bash -n`, and scoped `cancel-in-progress` to pull requests.
- **#232, #234, #235** (`scripts/build-docs.py:22-51`, `67-70`, `99`): Ignored `# ` comments inside fenced code blocks in `title()`, rejected symlinks/junctions when copying assets/reports, enabled `slugify_unicode` for all pages, and specified `encoding='utf-8'` for `reports/directional.json`.
- **#236, #237** (`scripts/check-host.sh:1-47`): Guarded `docker stats`/`docker system df` so dead daemon doesn't suppress OOM logs, checked `ip6tables -S DOCKER-USER` and `nft list ruleset`, and reported permission errors instead of swallowing them.
- **#238, #239** (`scripts/healthcheck.sh:1-25`): Used isolated per-check `mktemp -d`, dynamically filtered readable `/proc/net/{tcp,tcp6,udp,udp6}`, uppercased expected port hex, and matched UDP listening state `$4 == "07"`.
- **#240, #241, #244, #245** (`scripts/guest-portal.py:43-65`, `121-133`, `172-176`, `205-212`; `scripts/test-guest-portal.py:88-95`): Rejected `origin.port == core_port` and privileged loopback HTTP ports, allowed `::1`, synced `owner` password if login file is recreated during resumed init, added `TimeoutExpired` → `kill()` cleanup fallback, and replaced `"v1.19.33 "` with `\bv1\.19\.33\b`.

---

## 2. Tracked / Deferred Self-Owned Items (Not Changed in This Pass)

These require larger architectural changes, live Linux/Docker/systemd environments, or policy trade-offs intentionally left out of a focused, non-breaking fix pass:
- **Lock-holder contract (#132, #141, #143)**: CLI scripts (`manage.py`, `subscription.py`, `quickstart.py`, `guest-portal.py`) already hold non-reentrant `state_lock(args.state)`; adding nested `state_lock` calls inside `deploy`/`backup`/`replace_and_reload` would break existing callers and `test_lock.py`. Direct Python API callers must hold `state_lock(state)`.
- **Network/service architecture (#159, #162, #164, #165, #166, #168, #169, #170, #172, #177, #179, #180, #181, #182, #183, #184)**: Splitting `relay-guest` into separate UIDs/cgroups, replacing `127.0.0.1:18766` with separate Unix sockets, SQLite WAL + batched metering, `Pass.generation` token rotation (requires DB migration), GiB vs GB quota re-unit, and `proxy_headers`/CDN `trusted_proxies` topology require schema migrations and production deployment coordination.
- **Benchmark harness redesign (#187–#198, #202–#206, #211–#217)**: Turning off `TSO/GSO/GRO` in netem, multi-container primary/backup failover isolation, dual-network shaping, randomized block ordering, >5 repeats, streaming large buffers, and LRU UDP relay eviction require Docker/netem runtime validation.
- **Client/server protocol design trade-offs (#066–#077, #080–#089, #094–#122, #127–#130, #133, #136, #146–#149, #153, #220, #227, #229, #231, #233, #242, #243, #246–#248)**: Items such as REALITY/Hy2 port-443 co-hosting, XHTTP `mode=auto` vs `packet-up`, SS-2022 default migration, `versions.lock.json` client feature schema, `git ls-files` packaging, `build-docs.py` HTML-parser link rewriter, and `guest-portal.py` loopback cert auto-renewal are tracked for follow-up PRs. Note: `test-guest-portal.py` (#247, #248) and Docker-gated suites were not executed in this offline Windows environment (Django, Uvicorn, Docker, age, and lego are not installed locally).

---

## 3. Upstream-Only Defects (`001–062`)

Items `001–062` target the external **Mihomo Go** upstream source tree (`M/` prefix: `vless/vision/*`, `xhttp/client.go`, `tuic/v5/*`, `tuic/pool_client.go`, `component/fakeip/pool.go`). Those source files do not live in `personal-proxy-setup` and cannot be patched in this repository. They remain upstream tracking items (e.g., `vision/filter.go` non-zero `index`, `xhttp/upload_queue.go` stale seq pruning, `tuic/v5/frag.go` bounded reassembly, `fakeip/pool.go` active-mapping eviction/locking).
