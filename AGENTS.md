# AGENTS.md — 面向 AI Agent 与维护者的协作说明

本文件为接入或维护 `openwrt-mcp` 的 AI Agent 提供架构边界、安全红线和开发规范。

## 项目定位

`openwrt-mcp` 是运行在原生 OpenWrt 主路由器（目标硬件：Intel Celeron J3160 / `x86_64` / 2GB RAM）上的轻量级 Go MCP Server。

## 安全红线（必须遵守）

1. **只读巡检禁止通配符提权**：Observer 级别仅允许明确只读工具与受限 ubus/UCI 白名单，禁止使用 `network.*`、`system.*`、`uci.*` 等宽泛通配符。
2. **禁止自批**：AI Agent 绝对不能通过 MCP 接口批准、拒绝或撤销审批请求；审批管理仅限路由器本地 root 通过 CLI（`openwrt-mcp approval ...`）或 LuCI rpcd 操作。
3. **禁止默认开启 `exec`**：`allow_exec` 默认为 `0`；即便策略包含 `exec`，全局开关关闭时也必须拒绝执行。
4. **禁止向浏览器或非授权方泄露凭证**：`status --json`、LuCI rpcd、日志和巡检工具输出均不得包含 Bearer Token、TOTP 密钥、密码、PSK、WireGuard 私钥或待确认回滚令牌。
5. **配置变更必须可回滚**：所有 `uci_apply` 必须落盘持久化快照并受 `uciMu` 互斥锁保护；确认操作 `uci_confirm` 绑定原客户端身份。

## 核心代码布局

- `main.go`：CLI 子命令（`serve`、`pair`、`allow`、`unpair`、`mfa`、`approval`、`status`）。
- `config.go`：UCI 配置加载、三级权限模板展开、范围匹配与默认安全参数。
- `server.go`：HTTP/MCP 服务端、鉴权、审批门控、并发与请求体限制、UCI 事务与回滚状态机。
- `tools.go`：底层通用工具（`ubus_list`、`ubus_call`、`uci_get`、`uci_apply`、`uci_confirm`、`exec`、`wg_new_client`）与敏感字段脱敏。
- `observer_tools.go`：11 个高层只读结构化 JSON 巡检工具。
- `approval.go`：高危操作审批队列、规范化参数指纹、单次消费与 Unix Socket 管理接口。
- `audit.go`：JSONL 审计日志记录、关联审批 ID 与多代日志轮转。
- `status.go`：只读状态汇总（含 CPU/RSS、自启状态、MFA、待审批计数、回滚倒计时与拒绝记录）。
- `luci/`：原生 OpenWrt LuCI JS View、rpcd 脚本、ACL 与简体中文翻译。
- `scripts/`：IPK/APK 打包、产物验证、`.po` 转 `.lmo` 与 QEMU 端到端测试脚本。

## 开发与验证要求

- 修改 Go 代码后必须执行 `make test`（包含 `gofmt`、`go vet`、`go test -race` 和 `node tests/luci.cjs`）。
- 构建 x86_64 产物必须使用 `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1`。
- 禁止伪造测试结果；所有未在真实物理硬件验证的项目必须在文档中明确标注。
