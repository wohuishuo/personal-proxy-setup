# RelayLab

[English](README.md) · [Русский](README.ru.md) · [**排障 RFC 手册 (cn-campus-net-rfc)**](https://github.com/wohuishuo/cn-campus-net-rfc)

用 Docker Compose 和固定版本的 Mihomo 在 Ubuntu VPS 上**一键部署**个人跨境代理与 Token 保护订阅服务。新机默认启用 VLESS REALITY 与 Hysteria2，并附带可选的访客临时通行证网站（独立进程、按到期时间与上下行总额度管控）。

## 常见用途入口

| 我想做什么 | 直达入口 |
| --- | --- |
| **一键安装到新 VPS** | [安装指南与前提](docs/quickstart.md) |
| **校园网 / Clash 限速、丢包、断流、DNS 卡顿排查** | [**cn-campus-net-rfc 系列 RFC 手册**](https://github.com/wohuishuo/cn-campus-net-rfc)（含 2026-09~12 脱敏原始数据） |
| **2026-12 最新 V6 实测升级（Brutal + 手机 6 节点 + gRPC 修复）** | [V6 升级与实测记录](docs/v6-brutal-20261225.md) |
| 给朋友开三天、10 GB 的临时访客链接 | [访客网站与管理员工作台](docs/guest-portal.md) |
| 更新、备份、死人开关回滚或排障 | [维护手册](docs/server-setup.md) · [端口表](docs/ports.md) · [11-01 连接修复](docs/entry-repair-20261101.md) |

## 快速预览安装计划

新主机准备好后，执行以下命令先预览安装计划（不立即改动系统）：

```bash
sudo bash install.sh --settings /var/lib/relay-lab/settings.json
```

完整步骤见 [安装指南](docs/quickstart.md)。

## 2026-12 核心升级摘要（详见 [V6 记录](docs/v6-brutal-20261225.md)）

- **Hysteria2 Brutal 向后兼容上线**：旧客户端自动保持 BBR，新客户端 `150/180 Mbps`（桌面）下 3 轮 p50 单流 `8 MiB` 下载 **`34.06 Mbps`**（较旧 BBR 有效吞吐 `3.77 Mbps` 提升 `9.0×`）、8 并发峰值 **`59.06 Mbps`**、单流上传 **`88.02 Mbps`**（峰值 **`101.32 Mbps`**）。
- **修复 `url-test` 静默降速缺陷**：`JP-QUIC-FAST` / `JP-MOBILE-QUIC` 改为 `fallback [JP-HY2, JP-TUIC]`，避免 0 字节 ping 误切慢线。
- **手机端消除单协议失联死穴**：由 2 个 UDP 节点升级为 6 个独立直连节点（QUIC → TCP 分层），模拟封 UDP 可用率从 `0%` 升至 `100%`（`5.04 s` 恢复）。
- **零远程依赖分流与 DNS**：104 条内嵌国内直连规则 + `system` / IP-DoH，国内 `www.baidu.com` TTFB **`13.08 ms`**。
- **gRPC 连接中毒缓解**：`max-connections: 2, ping-interval: 15`（另有通过 Linux `go test -race` 的实验补丁收录于 [`cn-campus-net-rfc`](https://github.com/wohuishuo/cn-campus-net-rfc/blob/main/patches/gun-resilient-recovery.patch)）。

[协议手册](docs/training/README.md) · [固定依赖](versions.lock.json) · [安全说明](SECURITY.md) · [许可证](LICENSE)
