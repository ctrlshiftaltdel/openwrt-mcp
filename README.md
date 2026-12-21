# OpenWrt MCP Server

[简体中文](README.zh-CN.md) | [Installation Guide (中文)](docs/INSTALL.md) | [Security](docs/SECURITY.md) | [Permissions](docs/PERMISSIONS.md) | [Build](docs/BUILD.md) | [Testing](docs/TESTING.md) | [Upstream](docs/UPSTREAM.md)

A lightweight, loopback-only [Model Context Protocol (MCP)](https://modelcontextprotocol.io) server written in Go for native OpenWrt routers. It lets AI agents (Codex, OpenCode, Claude Code, etc.) inspect, diagnose, and safely manage a long-running router without exposing a root shell or routable management port.

Maintained fork of [GlassOnTin/openwrt-mcp](https://github.com/GlassOnTin/openwrt-mcp) (MIT License, Copyright © 2026 Ian Williams).

## Key Features (v0.6.0)

- **Dual-Format Multi-Arch Packages**: Static `CGO_ENABLED=0` binaries, `opkg` `.ipk` (OpenWrt 24.10), and official `apk mkpkg` `.apk` (OpenWrt 25.12) for `x86_64` (`GOAMD64=v1`) and `aarch64_cortex-a53`, plus standalone `luci-app-openwrt-mcp`.
- **3-Level RBAC**:
  - **Level 1 (`observer` / `readonly`)**: Fixed read-only whitelist and 11 structured JSON diagnostic tools; forbids wildcards, state mutation, and `exec`.
  - **Level 2 (`operator`)**: Scoped UCI configuration management (`dhcp.*`, `network.*`, `firewall.*`), mandatory local SSH approval for high-risk calls, optional TOTP MFA, and automatic rollback.
  - **Level 3 (`admin`)**: Disabled by default, short-lived (explicit `expires` required), least-privilege, with `exec` disabled globally unless `option allow_exec '1'` is set.
- **Reliable UCI Transactions & Rollback**: Persistent snapshots under `/etc/openwrt-mcp/snapshots/`, write-ahead `pending.json`, serialized writes, multi-config rollback on partial failure, client-bound `uci_confirm`, and automatic recovery after daemon crash or router reboot.
- **Native LuCI Management UI**: Separate `luci-app-openwrt-mcp` package with read/write rpcd ACL separation, English & Simplified Chinese (`zh_Hans`) translations, service/autostart controls, client/policy/MFA overview, pending approvals count, rollback countdown, resource usage, and audit/denial logs.
- **11 High-Level Observer Tools**: `system_status`, `network_status`, `interface_status`, `dhcp_leases`, `routing_table`, `dns_status`, `firewall_status`, `ipv6_status`, `service_status`, `system_logs`, and `resource_usage`.
- **GitHub Auto-Update**: Built-in background updater (enabled by default, every `7d`, configurable via UCI or CLI) that fetches the latest GitHub Release, verifies `SHA256SUMS`, automatically matches `apk`, `opkg`, or standalone binary installs (including `luci-app-openwrt-mcp` when installed), and defers updates if a UCI rollback is active.

## Quick Start

```sh
# OpenWrt 24.10 (opkg / IPK)
opkg install openwrt-mcp_0.6.0_x86_64.ipk luci-app-openwrt-mcp_0.6.0_all.ipk

# OpenWrt 25.12 (apk / APK)
apk add --allow-untrusted openwrt-mcp-0.6.0-r1.x86_64.apk luci-app-openwrt-mcp-0.6.0-r1.noarch.apk

# Pair a read-only observer client
openwrt-mcp pair codex-obs
openwrt-mcp observer codex-obs 30d

# Inspect or configure automatic updates (default: every 7d)
openwrt-mcp update status
openwrt-mcp update config --interval 7d
openwrt-mcp update check
openwrt-mcp update
```

Connect from your workstation over an SSH tunnel:

```sh
ssh -N -L 8730:127.0.0.1:8730 root@192.168.1.1
```

See [docs/INSTALL.md](docs/INSTALL.md) for full J3160 x86_64 setup, Codex/OpenCode configuration, approval workflows, and troubleshooting.

## License

MIT License — see [LICENSE](LICENSE). Original copyright © 2026 Ian Williams.
