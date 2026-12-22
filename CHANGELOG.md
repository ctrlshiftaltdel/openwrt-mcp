# Changelog

## v0.7.0

新增混合式外网连通性探测自动回滚保护（PR #2）、GitHub 自动更新器与可选私有局域网监听支持。

### Added

- **混合式外网连通性探测与自动回滚（PR #2）**：
  - 在 `uci_apply` 修改受保护网络配置（默认 `network`、`firewall`、`dhcp`、`wireless`）时，先执行基线外网探测（默认并行 TCP 443 探测 `baidu.com`、`qq.com`、`douyin.com`，支持自定义 TCP / HTTP(S) 目标），仅在基线在线时启用断网自动回滚，基线已离线时降级为 `skipped_offline` 以便通过 MCP 排障修复。
  - 与 OpenWrt 异步 `/sbin/reload_config` 机制联动：提交前校验 `/var/run/config.md5` 基线完整性，提交后校验受影响配置在 `config.md5` 中完成刷新并度过 procd 触发稳定期，且与宽限期（生产下限 5s）并行等待、按剩余确认窗口动态收口探测次数。
  - 在看门狗标记 `passed` 与 `uci_confirm` 停表删快照前，同时复验 `/var/run/config.md5` 与实时 `uci show <name>` 摘要（有界 `WaitDelay` + 绝对截止时间收口），防止外部进程修改或慢命令导致误确认；探测连续失败即自动提前回滚，通过后仍需显式 `uci_confirm` 确认。
  - LuCI 状态页同步展示 WAN 探测状态与详情（含中英文翻译与 65 项 i18n 校验），并在 GitHub Actions OpenWrt 24.10.8 / 25.12.6 QEMU 实测中新增 Step 5B 校验真实 `reload_config` 摘要一致性。
- **GitHub 自动更新器与可选 LAN 监听**：
  - 新增 `openwrt-mcp update [check|apply|status|config]` CLI 与后台定时更新检查（默认 7 天间隔，回滚倒计时期间自动跳过更新），支持 IPK / APK 与裸二进制升级。
  - 新增 `option allow_lan '1'` 显式开关，允许绑定私有/链路本地局域网 IP（仍拒绝公网与通配符地址并强制 Bearer Token 鉴权）。

### Fixed & Hardened

- 拒绝含凭证（userinfo/`@`）的探测目标并在响应、状态 JSON、日志与审计记录中脱敏目标路径/查询参数与回滚令牌。
- 快照文件名与确认令牌解耦；`reload_config` 或提交失败时使用独立有界上下文自动恢复快照，避免请求取消中断回滚恢复。
- 基线探测结束后二次检查 `uci changes`，防止并发外部暂存修改被误提交或误回退。

## v0.6.0

首个面向原生 OpenWrt 主路由器（重点优化 Intel Celeron J3160 / `x86_64` / 2GB RAM）的自维护版本，涵盖双格式构建发布、原生 LuCI 管理界面、三级权限与高危审批、持久化 UCI 事务回滚与 11 个只读巡检工具。

### Added

- **多架构双格式构建与发布体系（P0-1）**：
  - 支持 `x86_64`（`GOAMD64=v1`，兼容无 AVX2 的 J3160）与 `aarch64_cortex-a53` 静态链接二进制（`CGO_ENABLED=0`）。
  - 同时产出 OpenWrt 24.10 原生 IPK（opkg）与 OpenWrt 25.12 官方 SDK `apk mkpkg` 原生 APK v3 安装包，并拆分独立的 `luci-app-openwrt-mcp` 软件包。
  - 提供统一 `Makefile` 目标（`make test`、`make build`、`make ipk`、`make apk`、`make release`）、产物校验脚本 `scripts/verify-pkg.sh`、`SHA256SUMS` 与 GitHub Actions（CI + OpenWrt 24.10/25.12 QEMU 实测 + Tag 自动 Release）。
- **原生 OpenWrt LuCI 管理界面（P0-2）**：
  - 独立打包为 `luci-app-openwrt-mcp`，提供现代 LuCI JS View + rpcd 接口、读/写 ACL 分离与简体中文/英文双语支持（含 `.po` 到 `.lmo` 自动编译）。
  - 展示服务状态、版本、监听地址、CPU/内存占用、开机自启、已配对客户端、权限级别、MFA 状态、待审批数量、自动回滚倒计时、最近操作与拒绝记录；支持启动/停止/重启/自启开关及本地审批操作，且不向浏览器返回任何凭证或令牌。
  - 完整保留上游 GL.iNet 界面兼容。
- **三级权限模型与人工审批加固（P0-3）**：
  - 新增 `observer`（明确白名单，禁用宽泛通配符）、`operator`、`admin` 三级权限模板；全局 `allow_exec` 默认关闭（`0`）。
  - 审批绑定客户端、工具名与规范化参数指纹，单次消费、默认 120s 可配置 TTL、支持拒绝与主动撤销（`approval revoke`）、单客户端/全局队列上限、服务重启自动失效、执行前二次鉴权、审计日志关联 `approval_id`，管理 Socket 权限收紧为 `0600`。
- **11 个高层只读巡检 MCP 工具（P1-1）**：
  - 新增 `system_status`、`network_status`、`interface_status`、`dhcp_leases`、`routing_table`、`dns_status`、`firewall_status`、`ipv6_status`、`service_status`、`system_logs`、`resource_usage`，返回结构化 JSON、支持长度/条数限制与缺失组件优雅降级，并内置 UCI/日志敏感字段脱敏。
- **J3160 + 2GB RAM 资源优化（P1-2）**：
  - 新增并发请求信号量（`max_concurrent`）、HTTP 请求体上限（`max_body_bytes`）、单次命令输出上限（1 MiB `limitedBuffer`）与多代审计日志轮转。

### Fixed & Hardened

- **UCI 配置事务与回滚可靠性（P0-4）**：
  - 回滚快照从 `/tmp` 迁移至持久目录（`statePath/snapshots/`），采用 fsync 原子写前日志 `pending.json`，确保异常退出与重启后可恢复未确认配置。
  - 引入 `uciMu` 写互斥锁与 `rollingBack` 保护，多配置分阶段提交失败时全量回滚，恢复失败时保留现场快照供人工恢复。
  - `uci_confirm` 绑定原操作客户端身份，并防止审批等待耗时挤占回滚倒计时。

## v0.5.0

**Issue a WireGuard client and show a QR to scan it**, plus `uci_get` to read configuration
without a root shell.

### Added

- `wg_new_client` -- issues a WireGuard client for the router's VPN server: generates a
  keypair, allocates the next free tunnel address, writes a peer the vendor UI still lists,
  and returns the config together with a UTF-8 QR code. Adding a client by hand is three
  fiddly steps and then a config has to reach a phone; transcription is what actually goes
  wrong, so the QR sits next to the text.

  It hot-adds the peer with `wg set` rather than restarting the interface -- a restart drops
  every established session, a poor trade for adding one client. If the running interface
  cannot be identified the peer is still committed and the output says so. It prefers the
  router's dynamic-DNS name over its WAN address for `Endpoint`, since a dynamic address
  baked into a client config stops working at the next reconnect. A full subnet is an error,
  never a recycled address: two devices sharing one tunnel address breaks whichever connects
  second, and it fails silently.

  The tool returns a new private key. It never reaches `audit.jsonl`, which records arguments
  and a summary but not tool output, and `wg pubkey` reads the key on stdin so it is never in
  argv where `/proc` would expose it. It does land in the caller's context, so issue one
  client per device and consider gating the tool behind `mfa_tools`.

- `uci_get` -- read current UCI configuration (via `uci show`) through the same policy gate
  as every other tool. Closes the read gap: an agent can inspect state before an `uci_apply`
  without being granted `exec` (a root shell) or a broad ubus `uci.*` scope just to look. Its
  policy scope mirrors `uci_apply` (`<config>[.<section>[.<option>]]`), so one grant reasons
  about reads and writes symmetrically.

### Fixed

- `wg_new_client` names the server field that is actually absent. A section with an address
  and port but no keypair -- a VPN server that was never set up -- reported "missing
  address_v4, public_key or port", sending you to check all three. It now names only what is
  missing and, when there is no keypair at all, says the server has probably never been
  configured.

## v0.4.0

**An optional TOTP second factor for the tools that can change or read anything.** Opt-in per
policy — absent means off, so every existing configuration behaves exactly as before.

### Added

- `mfa_tools` and `mfa_window` on a policy. Naming a tool there additionally requires an
  unexpired TOTP unlock; `'*'` covers every tool the policy grants.
- `openwrt-mcp mfa enrol <client>` prints a QR-scannable `otpauth://` URI once, and
  `openwrt-mcp mfa status` shows who is enrolled and what is gated.
- An `mfa_unlock` tool taking a 6-digit code.

### Why a window rather than a code per call

A broad grant plus a stolen bearer token is root on the router. The token is something the
workstation has; a TOTP code is something the operator has, elsewhere.

But an agent works in bursts, and a control that demands six digits per call gets switched
off — a control too annoying to leave on protects nothing. So one code opens a time-boxed
window and the gated tools work normally until it lapses, the way `sudo` does.

### Decisions worth knowing

- `mfa_unlock` is itself ungated, or satisfying the factor would deadlock behind the factor.
  Safe because it grants nothing without a valid current code.
- The check runs **after** authorisation, so an unauthorised caller learns nothing about which
  tools are gated.
- Unenrolled and wrong-code fail with identical text; distinguishing them tells an attacker
  which clients are worth attacking.
- Codes are single-use. Without that a code is good for its whole ~90-second acceptance span.
- Unlocks live in memory only, so a restart re-locks everything.
- `mfa_tools` naming a tool the policy does not grant is rejected at load — a typo would
  otherwise sit there looking like protection.
- The secret is stored recoverably, because TOTP is symmetric, unlike bearer tokens which are
  kept only as digests. Hence mode 0600, and `enrol` is CLI-only. **Run it yourself**: a
  secret that passes through anyone else is not a second factor.

### Fixed before release

- A freshly enrolled client was rejected with "invalid code" on a **running** daemon. The
  secret file was read once at startup, and `mfa enrol` is a separate process writing it, so
  enrolment silently needed a restart. It now reloads on change, the way `allow` already did.
  Rotating a secret closes any window opened under the old one.
- The `otpauth://` account now names the router (`claude-code@GL-BE14000`). Without it, two
  routers produce identical authenticator entries and the only way to pair them up is trying
  each code against each router — which is precisely how this was found.

### Verified

End to end on hardware: `exec` denied, a real code unlocked for 15m, `exec` worked, the same
code was refused as replayed, and `ubus_call` — not listed in `mfa_tools` — was unaffected
throughout.

76 tests. TOTP is checked against RFC 6238's own vectors, because a hand-rolled
implementation that is subtly wrong still agrees with itself: enrolment and unlock would
match while no real authenticator app could produce an accepted code. Nine mutations all
killed, including gate-always-allows, accepts-any-code, replay-removed, window-never-expires,
reload-removed and 0600→0644.

## v0.3.2

**Fixes a bug that hid the status page on any router not in "router" net mode.** Worth
upgrading if you run GL.iNet firmware and the page never appeared.

### Fixed

- `menu.d/openwrt-mcp.json` declared `show_mode: ["router"]`, copied from AdGuard Home
  without checking whether it applied. It does not: openwrt-mcp exposes `ubus` and `uci`,
  which exist in every net mode, so there is no mode in which the daemon runs but its status
  page should be invisible. The key is now omitted, matching `plugins`, and the page appears
  in every mode.

Found by installing on a second device — a Slate 7 Pro (GL-BE10000) running firmware 4.8.4
in **ap** mode. Everything worked except the visible part: the package installed, the RPC
answered, `ui.get_menu_list` returned the entry and the view was served, but the nav had no
item. AdGuard Home, Tailscale and ZeroTier were missing too — all declaring
`show_mode: ["router"]` — so the SPA was faithfully honouring a declaration that was wrong.

### Verified

The published `.ipk` installed unchanged on the Slate 7 Pro: different SoC (mt7987 vs
mt7988), different firmware (4.8.4 vs 4.9.0), same `aarch64_cortex-a53`. Auth matrix, scope
gate, response pruning, the RPC module and its access gate all behaved as on the Flint 4, and
the page now renders in both router and ap mode.

## v0.3.1

Documentation only — **no functional change from v0.3.0**, so there is no reason to upgrade
unless you want the version string to match. The binary differs only in that string.

- README now leads with a screenshot of the MCP Server page in GL.iNet's admin panel,
  captured from a real Flint 4 rather than mocked up.
- The screenshot shows the recommended *narrow* grant, and its audit tail includes a genuine
  refusal — `ubus_call` on `dnsmasq.metrics` denied against scopes covering `network.*`,
  `iwinfo.*`, `system.*` and `gl-clients.*`, with the `allow` line that would cover it. An
  earlier capture showed `scope: *`, which contradicted the README's own advice to start
  narrow.

## v0.3.0

A status page inside the router's own web UI, under **Applications → MCP Server**: daemon
state, paired clients, standing policies and the recent audit tail. Read-only.

### Added

- `openwrt-mcp status [--json] [--audit N]` — daemon state, pairings, grants and recent
  audit entries. `--json` is what the web UI consumes.
- An oui-httpd RPC module at `/usr/lib/oui-httpd/rpc/openwrt-mcp` exposing
  `openwrt-mcp.status`, plus the view and menu entry the GL.iNet SPA loads.

### Why the UI is read-only

`pair`, `allow` and `unpair` stay command-line only, so nothing reachable over the network
can widen a grant — the same property that keeps them out of the MCP tool list. The page
shows and explains grants; it never issues them.

Status is a CLI subcommand rather than a second HTTP endpoint for the same reason. The
daemon's only listener is loopback and reachability is explicitly not treated as identity,
so a second HTTP surface would mean either exposing policy and audit data to every process
on the router, or storing a bearer token on the router for the UI to present. oui-httpd
already runs as root and can read the state directory anyway, so a CLI read grants its
caller nothing new.

### Notes for anyone building a GL.iNet view

No GL.iNet SDK or bundler is needed. The SPA fetches a view as text, `eval`s it, and uses
the resulting value as the route component, so a plain IIFE returning a Vue 2 options object
is sufficient. The shipped views' `module.exports=…` form works only because a direct `eval`
inherits the enclosing webpack wrapper's scope. Vue is 2.6.12, so render functions avoid
needing a template compiler at eval time.

`running` in the report asks `/health` and requires the daemon to identify itself, rather
than just dialling the port — 8730 is an ordinary port for something else to hold, and an
`ssh -L` answers it happily.

## v0.2.0

First release with a downloadable package. The `.ipk` on the release page installs without a
Go toolchain or the OpenWrt SDK.

Verified on a GL.iNet Flint 4 (GL-BE14000), OpenWrt 21.02-SNAPSHOT / GL firmware 4.9.0.

### It installs on someone else's machine now

`v0.1.0` could not be installed by anyone but the author:

- `Makefile` hardcoded `GO ?= /usr/local/go/bin/go`, so Go from apt, brew or asdf failed
  with `make: *** Error 127` on the first command.
- The `files/` tree — the procd init script and the default UCI config — had **never been
  committed**. An unanchored `.gitignore` pattern swallowed it, so a fresh clone could not
  run `make install` at all.
- SSH key auth was assumed but never documented, while `make install` pipes over
  non-interactive ssh and a factory router has no `authorized_keys`.
- `$TOK` appeared in the connect instructions and was never defined.

### Added

- `.ipk` packaging. The daemon survives a firmware upgrade via `/lib/upgrade/keep.d`, and
  `/etc/config/openwrt-mcp` is a conffile so upgrades never clobber live policies.
- `uci_apply` creates and deletes whole sections, not just options. A change with `type` and
  no `option` creates a named section; `delete` with no `option` removes one. Adding a static
  lease or a firewall rule is now one rollback-armed call rather than a root shell.
  Section-level changes take the scope `<config>.<section>`, distinct from
  `<config>.<section>.<option>`.
- Response pruning for oversized ubus replies. `gl-clients list` measured 100,587 bytes on a
  49-client network; replies over 8 KB now have arrays capped at 16 elements, pruned from the
  decoded tree so the result stays valid JSON. That call is now 43,676 bytes.
- CI: vet, tests, cross-build, and assertions that the package contains the four files the
  router needs and declares its conffile.

### Fixed

- `make install` failed with `ETXTBSY` on every install after the first — `cat >` cannot
  overwrite a running executable. It now writes a sidecar and renames.
- Pruning no longer touches replies small enough to read whole. The first version capped a
  17-element list in 196 bytes (`iwinfo devices`), discarded a real interface and made the
  reply longer.

### Documented

Findings from the Flint 4 `gl-*` surface, including why `gl_screen.*` should not be granted
(its ubus `set` bypasses the Lua validation layer and corrupts the value type) and that the
screen passcode is stored in plaintext under `/tmp`.

### Known limitations

The `.ipk` targets `opkg`. Stock OpenWrt 24.10+ moved to `apk` and is untested; GL.iNet
firmware 4.x is opkg-based, so this does not affect the Flint range.

## v0.1.0

Initial implementation: resident MCP server under procd, six generic tools over `ubus`/`uci`,
bearer auth, standing policies with deny-by-default, audit log, and `uci_apply` rollback.
Written against a GL.iNet Flint 2.
