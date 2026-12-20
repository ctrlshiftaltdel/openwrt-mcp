# OpenWrt MCP Server 安装与首次配置指南（J3160 x86_64 重点版）

本指南面向原生 OpenWrt 主路由器（特别是 **Intel Celeron J3160 / x86_64 / 2GB RAM** 环境），涵盖 OpenWrt 24.10（opkg/IPK）与 OpenWrt 25.12（apk/APK）的安装差异、LuCI 管理界面、SSH 隧道、客户端配对、Codex/OpenCode 接入、只读权限初始化、高危审批以及故障恢复与卸载。

---

## 1. 下载适用于 J3160 (`x86_64`) 的安装包

前往 [GitHub Releases](https://github.com/ctrlshiftaltdel/openwrt-mcp/releases) 下载对应版本的安装包和 `SHA256SUMS`：

| OpenWrt 版本 | 包管理器 | 核心服务包 | 独立 LuCI 界面包（可选） |
|--------------|----------|------------|--------------------------|
| **OpenWrt 24.10** | `opkg` | `openwrt-mcp_0.6.0_x86_64.ipk` | `luci-app-openwrt-mcp_0.6.0_all.ipk` |
| **OpenWrt 25.12** | `apk` | `openwrt-mcp-0.6.0-r1.x86_64.apk` | `luci-app-openwrt-mcp-0.6.0-r1.noarch.apk` |

> J3160 说明：所有 `x86_64` 二进制均使用 `CGO_ENABLED=0 GOARCH=amd64 GOAMD64=v1` 编译，不依赖 AVX/AVX2 指令集，也不依赖额外运行时（无需 Docker/Python/Node.js）。若您的路由器未安装 LuCI，可仅安装核心服务包。

校验文件完整性（推荐在本地电脑或路由器上执行）：

```bash
sha256sum -c SHA256SUMS --ignore-missing
```

---

## 2. 安装到 OpenWrt 路由器

将安装包上传到路由器 `/tmp` 目录（以路由器 IP `192.168.1.1` 为例）：

### 方式 A：OpenWrt 24.10（`opkg` / `.ipk`）

```bash
scp openwrt-mcp_0.6.0_x86_64.ipk luci-app-openwrt-mcp_0.6.0_all.ipk root@192.168.1.1:/tmp/
ssh root@192.168.1.1 '
  opkg install /tmp/openwrt-mcp_0.6.0_x86_64.ipk
  opkg install /tmp/luci-app-openwrt-mcp_0.6.0_all.ipk
  /etc/init.d/openwrt-mcp enable
  /etc/init.d/openwrt-mcp start
  /etc/init.d/rpcd restart
'
```

### 方式 B：OpenWrt 25.12（`apk` / `.apk`）

OpenWrt 25.12 默认使用 `apk-tools` v3，本地未签名包需加 `--allow-untrusted`：

```bash
scp openwrt-mcp-0.6.0-r1.x86_64.apk luci-app-openwrt-mcp-0.6.0-r1.noarch.apk root@192.168.1.1:/tmp/
ssh root@192.168.1.1 '
  apk add --allow-untrusted /tmp/openwrt-mcp-0.6.0-r1.x86_64.apk
  apk add --allow-untrusted /tmp/luci-app-openwrt-mcp-0.6.0-r1.noarch.apk
  /etc/init.d/openwrt-mcp enable
  /etc/init.d/openwrt-mcp start
  /etc/init.d/rpcd restart
'
```

### OpenWrt 24.10 与 25.12 安装差异速览

- **包格式**：24.10 使用 `opkg` + `.ipk`；25.12 使用 `apk` + `.apk`（官方 APK v3 ADB 格式，不可互换）。
- **升级命令**：24.10 执行 `opkg upgrade /tmp/openwrt-mcp_*.ipk`；25.12 执行 `apk add --allow-untrusted --upgrade /tmp/openwrt-mcp-*.apk`。两者的配置文件 `/etc/config/openwrt-mcp` 均会自动保留，不会被覆盖。
- **Sysupgrade 保留**：两种包均写入 `/lib/upgrade/keep.d/openwrt-mcp`，系统升级时自动保留配置与状态目录。

---

## 3. LuCI 管理界面使用

安装 `luci-app-openwrt-mcp` 并刷新浏览器（或退出重新登录 LuCI）后，打开：

**服务（Services） → MCP Server**

界面提供：
- 运行状态、版本号、监听地址、开机自启状态、CPU/内存占用。
- 启动 / 停止 / 重启 / 开启或关闭自启（需要写权限 ACL）。
- 已配对客户端列表、权限级别、调用频率限制、MFA 状态。
- 待审批请求计数与本地一键批准 / 拒绝（高危操作）。
- 自动回滚倒计时（不暴露确认令牌）。
- 最近操作审计与拒绝记录。

> 安全说明：LuCI 界面只做观测、服务控制与本地审批，**绝不向浏览器返回 Bearer Token、TOTP 密钥或密码**，也不开放任意命令执行入口；配对（`pair`）与授权（`allow`）仍仅限路由器 SSH CLI 执行。

---

## 4. 客户端配对与只读权限初始化（推荐第一步）

登录路由器 SSH，先配对客户端并赋予 **Level 1（Observer / 只读巡检）** 权限：

```bash
# 1. 配对客户端（例如命名为 codex），记录输出的 Bearer Token（仅显示一次）
openwrt-mcp pair codex

# 2. 初始化为只读巡检权限（Observer，严格白名单，禁止修改系统状态）
openwrt-mcp allow codex --template observer

# 3. 检查服务与授权状态
openwrt-mcp status
```

如需后续开启配置管理（Level 2 Operator，支持受限 UCI 修改 + 强制人工审批 + 自动回滚）：

```bash
openwrt-mcp allow codex --template operator
# 可选：为高危修改开启 TOTP 二次认证
openwrt-mcp mfa enrol codex
```

完整权限模型详见 [PERMISSIONS.md](PERMISSIONS.md)。

---

## 5. 配置 SSH 隧道（禁止公网/LAN 裸奔暴露）

`openwrt-mcp` 默认仅监听路由器本机 `127.0.0.1:8730`，客户端通过 SSH 本地端口转发接入：

```bash
ssh -N -L 127.0.0.1:8730:127.0.0.1:8730 root@192.168.1.1
```

建议在本地 `~/.ssh/config` 中配置常驻隧道或使用 `autossh`：

```sshconfig
Host openwrt-mcp-tunnel
  HostName 192.168.1.1
  User root
  LocalForward 127.0.0.1:8730 127.0.0.1:8730
  ServerAliveInterval 30
  ServerAliveCountMax 3
  ExitOnForwardFailure yes
```

建立隧道后验证连通性：

```bash
curl -s http://127.0.0.1:8730/health
```

---

## 6. AI Agent 客户端接入配置

将下方 `<YOUR_BEARER_TOKEN>` 替换为 `openwrt-mcp pair` 输出的真实 Token。

### Codex CLI（`~/.codex/config.toml`）

```toml
[mcp_servers.openwrt]
url = "http://127.0.0.1:8730/mcp"
bearer_token_env_var = "OPENWRT_MCP_TOKEN"
```

在 Shell 环境中导出令牌后启动 Codex：

```bash
export OPENWRT_MCP_TOKEN="<YOUR_BEARER_TOKEN>"
codex
```

### OpenCode（`opencode.json`）

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "openwrt": {
      "type": "remote",
      "url": "http://127.0.0.1:8730/mcp",
      "headers": {
        "Authorization": "Bearer <YOUR_BEARER_TOKEN>"
      }
    }
  }
}
```

接入后可先向 Agent 提问“检查一下路由器当前系统状态、WAN/LAN 接口和内存占用”，验证 `system_status`、`network_status`、`resource_usage` 等只读工具正常返回结构化 JSON。

---

## 7. 高危操作人工审批工作流

当客户端调用受审批保护的工具（如 `uci_apply`、`exec`、`wg_new_client`）时：

1. MCP 调用返回 `approval required` 并附带审批 ID（默认有效期 120 秒，可在 `/etc/config/openwrt-mcp` 中调整 `approval_ttl`）。
2. 管理员在 **LuCI → 服务 → MCP Server** 或路由器 SSH 中查看并决定：

```bash
# 查看待审批列表
openwrt-mcp approval list

# 批准单次请求（严格绑定客户端、工具名与规范化参数）
openwrt-mcp approval approve <APPROVAL_ID>

# 或拒绝 / 主动撤销
openwrt-mcp approval reject <APPROVAL_ID>
openwrt-mcp approval revoke <APPROVAL_ID>
```

3. 批准后由 AI Agent 使用完全相同的参数重新发起该次调用，审批即单次消费。若参数发生变化、超时过期或服务重启，审批自动失效。

---

## 8. 故障恢复与卸载

### 配置变更异常回滚检查

如果 `uci_apply` 变更网络后导致断连，默认 60 秒内未收到同一客户端的 `uci_confirm` 将自动回滚所有受影响配置文件并重载服务。即使期间服务异常退出或路由器重启，重启后也会根据持久化的 `pending.json` 与 `snapshots/` 自动恢复。

若需人工查看或手工恢复：

```bash
ls -la /etc/openwrt-mcp/snapshots/
cat /etc/openwrt-mcp/pending.json
logread | grep openwrt-mcp
```

### 卸载软件

OpenWrt 24.10（opkg）：

```bash
/etc/init.d/openwrt-mcp stop
opkg remove luci-app-openwrt-mcp openwrt-mcp
```

OpenWrt 25.12（apk）：

```bash
/etc/init.d/openwrt-mcp stop
apk del luci-app-openwrt-mcp openwrt-mcp
```

如需彻底清除配置、配对密钥与审计日志（谨慎操作）：

```bash
rm -rf /etc/config/openwrt-mcp /etc/openwrt-mcp
```
