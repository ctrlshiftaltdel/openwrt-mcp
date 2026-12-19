# 构建与打包指南

本文说明如何在本地或 CI 中编译 `openwrt-mcp` 的静态二进制、IPK（OpenWrt 24.10 / opkg）和 APK（OpenWrt 25.12 / apk）安装包，以及独立 LuCI 管理界面包 `luci-app-openwrt-mcp`。

## 支持的目标矩阵

| 架构 | Go 参数 | OpenWrt 包架构 | 包格式 | 适用场景 |
|------|---------|----------------|--------|----------|
| x86_64 | `GOOS=linux GOARCH=amd64 GOAMD64=v1 CGO_ENABLED=0` | `x86_64` | IPK + APK | Intel Celeron J3160 等无 AVX2 的 x86_64 软路由 |
| ARM64 | `GOOS=linux GOARCH=arm64 CGO_ENABLED=0` | `aarch64_cortex-a53` | IPK + APK | Cortex-A53 / 常见 ARM64 OpenWrt 路由器 |
| LuCI（架构无关） | — | `all` (IPK) / `noarch` (APK) | IPK + APK | 原生 OpenWrt LuCI 界面，独立安装 |

> 关键要求：`GOAMD64=v1` 确保二进制在 Intel Celeron J3160（Braswell / Airmont，无 AVX/AVX2）上稳定运行；`CGO_ENABLED=0` 确保静态链接、不依赖目标机 `musl` 或 `glibc` 动态库。

## 统一构建命令

```bash
# 运行代码格式检查、go vet、单元测试（含 -race）和 LuCI 测试
make test

# 编译 x86_64 静态二进制并校验 ELF 架构与静态链接
make build ARCH=amd64

# 编译 ARM64 静态二进制
make build ARCH=arm64

# 构建 x86_64 核心包 + luci-app-openwrt-mcp 的 IPK（并自动校验）
make ipk ARCH=amd64

# 构建 ARM64 核心包 + luci-app-openwrt-mcp 的 IPK
make ipk ARCH=arm64

# 构建 OpenWrt 25.12 官方 APK v3 包（需要 apk-tools v3 / OpenWrt 25.12 SDK 中的 apk）
make apk ARCH=amd64 APK_BIN=/path/to/openwrt-sdk/staging_dir/host/bin/apk
make apk ARCH=arm64 APK_BIN=/path/to/openwrt-sdk/staging_dir/host/bin/apk

# 一键测试、多架构打包并生成 SHA256SUMS
make release
```

输出产物默认写入 `dist/` 目录，可通过 `DIST=...` 和 `GO=...` 覆盖。

## APK v3 官方工具链构建说明

OpenWrt 25.12 使用 `apk-tools` v3（ADB 格式 `.apk`），**绝不可将 `.ipk` 直接重命名为 `.apk`**。

本项目 `scripts/mkapk.sh` 调用 OpenWrt 25.12 官方 SDK 内置的 `staging_dir/host/bin/apk mkpkg` 生成标准 APK v3 软件包：

- 核心包：`openwrt-mcp-<VERSION>-r1.<PKG_ARCH>.apk`
  - 声明配置文件 `/etc/config/openwrt-mcp`、`post-install` / `pre-deinstall` / `post-deinstall` 生命周期脚本、`/lib/upgrade/keep.d/openwrt-mcp` sysupgrade 保留规则与 procd init 脚本。
- LuCI 包：`luci-app-openwrt-mcp-<VERSION>-r1.noarch.apk`
  - 依赖 `openwrt-mcp` 与 `luci-base`，自动编译简体中文 `.po` -> `.lmo`（`scripts/po2lmo.py`），安装/卸载时重载 `rpcd` 并清理 LuCI 缓存。

## 产物自动验证（`scripts/verify-pkg.sh`）

每次 `make build` / `make ipk` / `make apk` 都会自动运行 `scripts/verify-pkg.sh`：

1. **二进制验证（`bin`）**：确认 `ELF 64-bit LSB executable`、静态链接（`statically linked` 且无动态解释器）以及目标 CPU 架构匹配（`x86-64` 或 `ARM aarch64`）。
2. **IPK 验证（`ipk-core` / `ipk-luci`）**：确认外层归档包含 `debian-binary`、`control.tar.gz`、`data.tar.gz`，核验 `Architecture`、`conffiles`、所有核心文件路径与权限（二进制/init/rpcd 为可执行权限）。
3. **APK 验证（`apk-core` / `apk-luci`）**：使用 `apk adbdump` 校验 APK v3 包名、版本、架构、文件清单与安装脚本。

## GitHub Actions CI/CD

- `.github/workflows/ci.yml`：在 Push、PR 及手动 `workflow_dispatch` 时运行：
  - `test`：`gofmt`、`go vet`、`go test -race`、`node tests/luci.cjs`。
  - `package`：下载 OpenWrt 25.12 官方 SDK，构建并校验 `x86_64` 与 `aarch64_cortex-a53` 的全部 IPK、APK 及 `SHA256SUMS`。
  - `qemu-verify`：在 QEMU 中启动官方 OpenWrt `24.10`（opkg/IPK）和 `25.12`（apk/APK）`x86_64` 镜像，完成真实安装、启停、MCP 接入、LuCI rpcd、升级保留、卸载与内存/CPU 实测。
- `.github/workflows/release.yml`：推送 `v*` Tag 时自动执行完整测试与打包，生成 GitHub Release 并上传所有二进制、IPK、APK 与 `SHA256SUMS`。
- 所有工作流均配置最小化 `permissions`。
