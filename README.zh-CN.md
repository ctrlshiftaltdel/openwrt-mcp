# OpenWrt MCP Server

[English](README.md) | [详细安装与使用指南](docs/INSTALL.md) | [安全架构](docs/SECURITY.md) | [三级权限模型](docs/PERMISSIONS.md) | [构建与打包](docs/BUILD.md) | [测试与验证](docs/TESTING.md) | [上游同步说明](docs/UPSTREAM.md)

运行在原生 OpenWrt 路由器本机的轻量级 Go 语言 MCP（Model Context Protocol）服务，供 Codex、OpenCode 等 AI Agent 安全地巡检、诊断和维护长期运行的主路由器。

本项目基于上游 [GlassOnTin/openwrt-mcp](https://github.com/GlassOnTin/openwrt-mcp)（MIT 许可证，Copyright © 2026 Ian Williams）自维护演进，保留全部上游版权声明与兼容性。

## 核心特性（v0.6.0）

- **双格式多架构安装包**：静态链接（`CGO_ENABLED=0`），支持 `x86_64`（`GOAMD64=v1`，适配 J3160 等低功耗 x86 路由器）与 `aarch64_cortex-a53`，同时提供 OpenWrt 24.10 `.ipk` 与 OpenWrt 25.12 官方 `apk mkpkg` `.apk`，以及独立可拆分的 `luci-app-openwrt-mcp` 管理界面包。
- **三级权限模型与本地审批**：
  - **Level 1（`observer` / `readonly` 巡检）**：仅允许固定只读白名单和 11 个高层只读诊断工具，禁止通配符提权、禁止修改状态、禁止 `exec`。
  - **Level 2（`operator` 配置管理）**：按作用域管理 DHCP/网络/防火墙等 UCI 配置，高危操作强制 SSH 本机一次性审批，支持 TOTP 二次认证与自动回滚。
  - **Level 3（`admin` 系统管理）**：默认关闭，必须显式设置短期有效期，`exec` 全局默认禁用。
- **高可靠 UCI 事务与回滚**：快照持久化在 `/etc/openwrt-mcp/snapshots/`（非易失 `/tmp`），提交前写前记录 `pending.json`，串行化防并发冲突，部分失败全量回滚，路由器异常断电或重启后自动恢复。
- **原生 LuCI 管理界面**：独立 `luci-app-openwrt-mcp` 软件包，严格区分只读与管理 ACL，支持简体中文与英文，展示服务状态/启停/自启、已配对客户端、权限与速率限制、MFA、待审批计数、自动回滚倒计时、CPU/内存占用及操作/拒绝日志。
- **11 个高层只读运维工具**：`system_status`、`network_status`、`interface_status`、`dhcp_leases`、`routing_table`、`dns_status`、`firewall_status`、`ipv6_status`、`service_status`、`system_logs`、`resource_usage`。
- **GitHub 自动更新**：内置后台定时检查与自动更新（默认每 `7d` 一次，可配置关闭或修改周期），自动识别 `apk` / `opkg` / 独立二进制安装方式，强制校验 GitHub Release `SHA256SUMS`，并在 UCI 回滚倒计时期间自动延后更新。

## 快速开始

```sh
# OpenWrt 24.10（opkg / IPK）
opkg install openwrt-mcp_0.6.0_x86_64.ipk luci-app-openwrt-mcp_0.6.0_all.ipk

# OpenWrt 25.12（apk / APK）
apk add --allow-untrusted openwrt-mcp-0.6.0-r1.x86_64.apk luci-app-openwrt-mcp-0.6.0-r1.noarch.apk

# 初始化只读巡检客户端
openwrt-mcp pair codex-obs
openwrt-mcp observer codex-obs 30d

# 查看或调整自动更新（默认 7 天一次）
openwrt-mcp update status
openwrt-mcp update config --interval 7d
openwrt-mcp update check
openwrt-mcp update
```

在电脑端建立 SSH 隧道连接：

```sh
ssh -N -L 8730:127.0.0.1:8730 root@192.168.1.1
```

完整安装、Codex / OpenCode 接入、高危审批和故障恢复步骤见 [docs/INSTALL.md](docs/INSTALL.md)。

## 许可证

MIT License — 详见 [LICENSE](LICENSE)。
