# personal-proxy-setup

> **在 Ubuntu 24.04 VPS 上用 Docker Compose 部署固定版本 Mihomo 代理与 HTTPS 订阅服务。**  
> **English**: [README.md](README.md) · **排障手册**: [中文网页版](https://wohuishuo.github.io/cn-campus-net-rfc/) · [English Site](https://wohuishuo.github.io/cn-campus-net-rfc/en/) · [提交 Issue](https://github.com/wohuishuo/personal-proxy-setup/issues/new/choose)

默认启用 `VLESS REALITY`（TCP `443`）与 `Hysteria2`（UDP `443`，向后兼容 Brutal），支持按需开启其余 7 种协议（`AnyTLS`、`TUIC v5`、`Trojan`、`SS`、`XHTTP`、`WS`、`gRPC`）、Token 保护 HTTPS 订阅，以及可选的**独立隔离访客临时通行证网站**（按到期时间与上下行总额度计费）。

---

## 我想做什么？（直接点对应入口）

| 需求 | 文档入口 | 说明 |
| --- | --- | --- |
| 在新 Ubuntu 24.04 VPS 上安装 | [`docs/quickstart.md`](docs/quickstart.md) | 3 步部署，默认先预览不改系统 |
| 查看协议列表与防火墙端口 | [`docs/ports.md`](docs/ports.md) | 默认 `443` + 可选 7 个公网端口 |
| 更新、备份、证书续期与回滚 | [`docs/server-setup.md`](docs/server-setup.md) | 暂存预检与原子切换说明 |
| 开通访客临时通行证（限时限流） | [`docs/guest-portal.md`](docs/guest-portal.md) | 独立进程、出口隔离与共享额度 |
| 校园网 / Clash 慢、卡、超时、没网 | [CN-Campus-Net RFC](https://wohuishuo.github.io/cn-campus-net-rfc/) | 按症状查原因和可直接复制的配置 |
| 查看 2026-12 实测对比与未测项 | [`docs/v6-brutal-20261225.md`](docs/v6-brutal-20261225.md) | Hysteria2 Brutal、TUIC `bbr_meta_v1`、手机 6 节点 |
| 查看代码审查与修复记录 | [`docs/PPS_248_STATUS.md`](docs/PPS_248_STATUS.md) | 72 项测试运行，0 失败，5 跳过 |
| 部署报错或文档有误 | [新建 Issue](https://github.com/wohuishuo/personal-proxy-setup/issues/new/choose) | 按脱敏表单提交 |

---

## 三步快速部署

1. 准备一台 **Ubuntu 24.04 amd64** VPS（安装 Docker Engine、Compose、Git、Python 3.12、OpenSSL），将域名 DNS-only A 记录指向 VPS 并放行 TCP/UDP `443`。
2. 按 [`docs/quickstart.md`](docs/quickstart.md) 填写域名与 DNS 凭据配置文件。
3. 先**预览安装计划**（不改动系统），确认无误后正式部署：

```bash
sudo bash install.sh --settings /var/lib/relay-lab/settings.json
```

---

## 2026-12 变更摘要

### 实测性能与可用性改动（详见 [`docs/v6-brutal-20261225.md`](docs/v6-brutal-20261225.md)）
- **Hysteria2 Brutal 向后兼容**：旧客户端保持 BBR；新客户端 `150/180 Mbps`（桌面）下 3 轮 p50 单流 `8 MiB` 下载 `34.06 Mbps`（较旧 BBR 有效吞吐 `3.77 Mbps` 高 `9.0×`），8 并发峰值 `59.06 Mbps`，单流上传 `88.02 Mbps`（峰 `101.32 Mbps`）。
- **TUIC 上行提升**：客户端设为 `bbr_meta_v1`（绕开 BBRv2 的 2% 丢包阈值），3 轮上行从 `11.54` 升至 `38.71 Mbps`（`3.35×`）；服务端仍为 `bbr`，下行差异不归因于客户端参数（见 [`RFC 0014`](https://wohuishuo.github.io/cn-campus-net-rfc/reader.html?doc=rfc/rfc-0014-v7-mtu-tuic-bbrv1.md)）。
- **避免 `url-test` 误切慢线**：改为分层 `fallback [HY2, TUIC]`，并发下载 `25.47 → 38.49 Mbps`，OVH `9.65 → 17.90 Mbps`。
- **手机端增加直连 TCP 备用**：由 2 个 UDP 节点扩为 6 个独立直连节点（QUIC → TCP），模拟封 UDP 可用率 `0% → 100%`（`5.04 s` 切换）。
- **零远程依赖分流与 DNS**：104 条内嵌国内规则 + IP-DoH，百度 TTFB `13.08 ms`。

### 代码安全与稳定性修复（详见 [`docs/PPS_248_STATUS.md`](docs/PPS_248_STATUS.md)）
- **订阅与证书**：`check()` 强制 TLS 叶子证书 SHA-256 指纹绑定并核验已吊销旧令牌返回 `404`；`publish()` 改为暂存预检 + 原子替换。
- **防火墙与归档**：`guest-egress.sh` 改用 `iptables-restore --wait --noflush` 原子切换，消除清空放行窗口；`extract_safe()` 用 `casefold()` 防大小写碰撞覆写。
- **私钥门禁与访客网关**：拦截全部 `RSA`/`EC`/`DSA`/`ENCRYPTED`/`OPENSSH`/`PGP` 私钥头；修复缺失 `X-Relay-Peer` 全局折叠、缓存淘汰 `ValueError` 与多标签 `issue_key` 丢单。

---

## 怎么提交 Issue

1. 打开 **[新建 Issue 页面](https://github.com/wohuishuo/personal-proxy-setup/issues/new/choose)**，选择对应表单：
   - **部署 / 脚本问题**：`install.sh`、Docker Compose、Caddy 证书、订阅发布或访客网站报错
   - **文档纠错**：命令过期、端口说明错误或需要补充说明
2. 如果是校园网速度慢、丢包、超时或客户端分流问题（不是部署脚本本身报错），建议先看 [CN-Campus-Net RFC 排障手册](https://wohuishuo.github.io/cn-campus-net-rfc/) 或在那边提 Issue。
3. 也可以照着 [Issues 列表](https://github.com/wohuishuo/personal-proxy-setup/issues) 里的置顶模板 Issue 复制填写。
4. **提交前一定脱敏**：不要粘贴真实服务器/校园网 IP、域名、DNS API Key、密码、UUID、私钥或订阅链接；统一用 `198.51.100.x`、`2001:db8::x`、`example.com` 代替。

---

[协议手册](docs/training/README.md) · [固定依赖](versions.lock.json) · [安全说明](SECURITY.md) · [第三方依赖](docs/THIRD_PARTY.md) · [MIT 许可证](LICENSE)
