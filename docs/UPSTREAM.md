# 上游兼容与同步策略

本项目（`ctrlshiftaltdel/openwrt-mcp`）Fork 自上游仓库 [`GlassOnTin/openwrt-mcp`](https://github.com/GlassOnTin/openwrt-mcp)（MIT License，Copyright © 2026 Ian Williams），基线版本为 `v0.5.0`。

## 版权与许可保留

- 完整保留上游 `LICENSE`（MIT）与原作者版权声明。
- 不向上游仓库提交未经请求的 PR，不修改上游仓库。

## 兼容层设计原则

为便于后续持续合并上游更新，本 Fork 在架构上保持与上游高度兼容：

1. **核心协议与工具兼容**
   - 保留上游全部 6 个通用工具（`ubus_list`、`ubus_call`、`uci_get`、`uci_apply`、`uci_confirm`、`exec`）及 `wg_new_client` 的接口签名。
   - 新增的 11 个只读巡检工具全部集中在独立文件 `observer_tools.go`，通过 `addTool` 统一接入权限与审计管道，尽量减少对 `tools.go` 现有逻辑的侵入。
2. **配置文件兼容**
   - 保留 `/etc/config/openwrt-mcp` 的 UCI 结构、`client` 与 `policy` 节格式。
   - 新增字段（`allow_exec`、`approval_ttl`、`max_concurrent`、`max_body_bytes`、策略 `level` 与 `approve_tools`）均带有安全默认值，旧配置升级后可平滑迁移。
3. **GL.iNet 与原生 LuCI 共存**
   - 原有 GL.iNet `oui-httpd` RPC 模块与 Vue 视图文件保留在 `ui/` 目录，未破坏上游 GL.iNet 支持。
   - 原生 OpenWrt LuCI 界面全部放在 `luci/` 目录并打包为独立 `luci-app-openwrt-mcp` 软件包。
4. **最小化第三方依赖**
   - 优先使用 Go 标准库，不增加额外的第三方 Go 模块，不引入 Python/Node.js/Docker 等路由器端运行时依赖。

## 同步上游的推荐步骤

```bash
git remote add upstream https://github.com/GlassOnTin/openwrt-mcp.git
git fetch upstream
git log HEAD..upstream/main --oneline
# 在独立分支上 merge 或 cherry-pick 上游更新，然后运行 make test 验证
```
