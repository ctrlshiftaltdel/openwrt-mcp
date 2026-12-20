# 测试与质量验证记录

本文档记录 `openwrt-mcp v0.6.0` 的全部自动化测试、静态校验、软件包验证、QEMU 真实 OpenWrt 镜像集成测试以及尚未验证的项目边界。

## 1. 自动化测试矩阵

| 类别 | 执行方式 | 覆盖内容 |
|------|----------|----------|
| 代码格式与静态检查 | `gofmt -l *.go` / `go vet .` | 全部 Go 源码 |
| Go 单元测试与竞态检测 | `go test -race -count=1 .` | 鉴权、三级 RBAC 正反向、审批（过期/拒绝/撤销/重复消费/并发/队列上限）、UCI 持久化快照与回滚、敏感字段脱敏、11 个只读工具、MCP 客户端 HTTP 端到端集成 |
| LuCI 视图与 i18n 测试 | `node tests/luci.cjs` | 视图加载、读写 ACL 权限分离、敏感字段不泄漏、54 条简体中文翻译键完整性 |
| 二进制与安装包校验 | `scripts/verify-pkg.sh` | ELF 64-bit 静态链接（无动态解释器）、架构匹配（`x86-64` / `aarch64`）、IPK 与 APK v3 内部文件/权限/conffiles |
| QEMU OpenWrt 真实镜像实测 | `scripts/qemu-test.sh`（GitHub Actions） | 官方 OpenWrt `24.10.8`（opkg/IPK）与 `25.12.6`（apk/APK）完整生命周期 |

## 2. QEMU 官方 OpenWrt 24.10 / 25.12 实测项目

`scripts/qemu-test.sh` 在无头 QEMU `x86_64` 虚拟机中启动官方 OpenWrt `generic-ext4-combined` 镜像并依次验证：

1. **首次安装**：核心包（`openwrt-mcp`）与独立 LuCI 包（`luci-app-openwrt-mcp`）安装。
2. **服务启停**：`procd` 启停、重启、自启状态与 `/health` 健康检查。
3. **MCP 真实连接与只读巡检**：客户端配对、`observer` 模板授权、MCP HTTP 初始化与 `system_status` / `network_status` / `resource_usage` 调用、未授权写操作拒绝。
4. **LuCI rpcd 接口与 ACL**：验证 `openwrt-mcp` rpcd `status` 返回合法 JSON 且不含任何敏感 Token/密钥。
5. **异常重启恢复**：模拟 `pending.json` + 持久快照重启恢复流程。
6. **软件包升级与配置保留**：重复安装/升级后校验 `/etc/config/openwrt-mcp` 完整保留。
7. **资源占用实测**：采集空载 `VmRSS`（KB/MB）与进程 CPU 累计时间。
8. **软件包卸载**：卸载核心包与 LuCI 包并校验清理结果。

### 实测资源占用与生命周期结果（GitHub Actions QEMU `x86_64`）

| 镜像版本 | 包格式 | 空载 `VmRSS` | `VmSize` | 线程数 | 累计 CPU ticks (`utime`/`stime`) | 生命周期全项验证 |
|----------|--------|--------------|----------|--------|----------------------------------|------------------|
| OpenWrt `24.10.8` | IPK (`opkg`) | `9244 kB` (~9.03 MiB，远低于 30 MB 目标) | `1267192 kB` | `4` | `2` / `1` | 安装、启停、MCP、LuCI rpcd、回滚恢复、升级保留配置、卸载全部通过 |
| OpenWrt `25.12.6` | APK (`apk-tools 3.0.5`) | `9096 kB` (~8.88 MiB，远低于 30 MB 目标) | `1267196 kB` | `5` | `2` / `3` | 安装、启停、MCP、LuCI rpcd、回滚恢复、升级保留配置、卸载全部通过 |

## 3. 尚未验证项与已知限制

- **物理 Intel Celeron J3160 实机**：CI 与本地环境无物理 J3160 硬件，已通过 `GOAMD64=v1`（禁用 AVX/AVX2）及 QEMU `x86_64` 验证，未在用户生产路由器上直接部署。
- **物理 ARM64（`aarch64_cortex-a53`）实机**：已验证交叉编译 ELF 架构、静态链接及 IPK/APK 包结构，未在物理 ARM64 路由器上运行。
- **真实浏览器 LuCI 界面渲染**：已通过 `node tests/luci.cjs` 模拟 LuCI 运行时与 QEMU 内 `rpcd` 接口验证，未在真实浏览器中手动截图验证 CSS 视觉排版。
- **物理路由器 GL.iNet 固件**：保留了 `ui/` 目录原有文件与兼容结构，未在 GL.iNet 物理设备上回归测试。
