# Personal Proxy Setup · 一键自建代理与订阅服务

[![RFC 索引站](https://img.shields.io/badge/RFC%20排障手册-wohuishuo.github.io-0f3057)](https://wohuishuo.github.io/cn-campus-net-rfc/)
[![安全审计](https://img.shields.io/badge/audit-ACL%20248%20已加固-2d7a47)](PPS_248_STATUS.md)
[![测试](https://img.shields.io/badge/tests-72%20run%20%7C%200%20failed-1d4e89)](ci/verify.yml)
[![License](https://img.shields.io/badge/license-MIT-4b5563)](LICENSE)

[English](README.md) · **简体中文** · [Русский](README.ru.md) · [**RFC 排障索引站（深色模式）**](https://wohuishuo.github.io/cn-campus-net-rfc/)

用 **Docker Compose + 固定版本 Mihomo** 在 **Ubuntu 24.04 VPS** 上部署个人跨境代理与 Token 保护订阅服务。默认启用 `VLESS REALITY` 与 `Hysteria2`，支持按需开启其余 7 种协议及**独立隔离的访客临时通行证网站**（按到期时间与上下行总额度计费）。

> **遇到校园网 / Clash 限速、丢包、断流、DNS 卡顿或 gRPC 连环超时？**  
> 查看配套的 RFC 风格排障与实测档案（含 2026-09~12 脱敏 JSON 与 Linux `-race` 通过补丁）：  
> **[https://wohuishuo.github.io/cn-campus-net-rfc/](https://wohuishuo.github.io/cn-campus-net-rfc/)**（[GitHub 仓库](https://github.com/wohuishuo/cn-campus-net-rfc)）

---

## 三步快速部署

1. 准备一台 **Ubuntu 24.04 amd64** VPS（安装 Docker Engine、Compose、Git、Python 3.12、OpenSSL），将域名 DNS-only A 记录指向 VPS 并放行 TCP/UDP `443`。
2. 按 [`docs/quickstart.md`](docs/quickstart.md) 填写域名与 DNS 凭据配置文件。
3. 先**预览安装计划**（不改动系统），确认无误后正式部署：

```bash
sudo bash install.sh --settings /var/lib/relay-lab/settings.json
```

---

## 2026-12 核心升级与安全加固

### 实测性能与可用性突破（详见 [`docs/v6-brutal-20261225.md`](docs/v6-brutal-20261225.md)）
- **Hysteria2 Brutal 向后兼容**：旧客户端保持 BBR；新客户端 `150/180 Mbps`（桌面）下 3 轮 p50 单流 `8 MiB` 下载 **`34.06 Mbps`**（较旧 BBR 有效吞吐 `3.77 Mbps` 提升 **`9.0×`**），8 并发峰值 **`59.06 Mbps`**，单流上传 **`88.02 Mbps`**（峰 **`101.32 Mbps`**）。
- **TUIC 上行 `3.35×` 突破**：`bbr_meta_v1` 绕开 BBRv2 2% 丢包悬崖（`11.54 → 38.71 Mbps`，见 [`RFC 0014`](https://wohuishuo.github.io/cn-campus-net-rfc/reader.html?doc=rfc/rfc-0014-v7-mtu-tuic-bbrv1.md)）。
- **修复 `url-test` 误切慢线**：改为分层 `fallback [HY2, TUIC]`，并发 `25.47 → 38.49 Mbps`、OVH `9.65 → 17.90 Mbps`。
- **手机端消除单协议失联死穴**：由 2 个 UDP 节点升级为 6 个独立直连节点（QUIC → TCP），模拟封 UDP 可用率 **`0% → 100%`**（`5.04 s` 切换）。
- **零远程依赖分流与 DNS**：104 条内嵌国内规则 + IP-DoH，百度 TTFB **`13.08 ms`**。

### 代码安全与稳定性加固（详见 [`PPS_248_STATUS.md`](PPS_248_STATUS.md)）
- **订阅与证书**：`check()` 强制 TLS 叶子证书 SHA-256 指纹绑定并核验已吊销旧令牌返回 `404`；`publish()` 改为暂存预检 + 原子替换。
- **防火墙与归档**：`guest-egress.sh` 改用 `iptables-restore --wait --noflush` 原子切换，消除清空放行窗口；`extract_safe()` 用 `casefold()` 防大小写碰撞覆写。
- **私钥门禁与访客网关**：拦截全部 `RSA`/`EC`/`DSA`/`ENCRYPTED`/`OPENSSH`/`PGP` 私钥头；修复缺失 `X-Relay-Peer` 全局折叠、缓存淘汰 `ValueError` 与多标签 `issue_key` 丢单。

---

## 文档导航

| 我想做什么 | 入口 |
| --- | --- |
| 一键安装到新 VPS | [`docs/quickstart.md`](docs/quickstart.md) |
| 查看 9 种协议与端口表 | [`docs/ports.md`](docs/ports.md) |
| 系统架构与流量路径 | [`docs/architecture.md`](docs/architecture.md) |
| 客户端自动故障转移策略 | [`docs/client-selection.md`](docs/client-selection.md) |
| 更新、备份、证书续期与回滚 | [`docs/server-setup.md`](docs/server-setup.md) |
| 访客临时通行证网站与管理台 | [`docs/guest-portal.md`](docs/guest-portal.md) |
| 248 项代码审计修复台账 | [`PPS_248_STATUS.md`](PPS_248_STATUS.md) |
| 测试证据与边界说明 | [`docs/evidence.md`](docs/evidence.md) |

---

[协议手册](docs/training/README.md) · [固定依赖](versions.lock.json) · [安全说明](SECURITY.md) · [第三方依赖](THIRD_PARTY.md) · [MIT 许可证](LICENSE)
