# Security Architecture

`openwrt-mcp` is designed for long-running production OpenWrt routers where network availability and least privilege take precedence over convenience.

## Core Security Controls

1. **Loopback-Only Binding**: The daemon refuses to start if `option listen` resolves to any non-loopback IP. Remote access must go over SSH port forwarding (`ssh -N -L 8730:127.0.0.1:8730 root@router`).
2. **Bearer Token Auth (Hash-Only)**: Tokens are 256-bit random values printed once at `pair` time and stored only as SHA-256 hex digests in `/etc/openwrt-mcp/tokens` (`0600`). Verification uses `crypto/subtle.ConstantTimeCompare`.
3. **Browser / CSRF Defence**: Non-loopback `Origin` headers are rejected with `403 Forbidden`.
4. **No Arbitrary Shell Execution by Default**:
   - All subprocesses use `exec.CommandContext` directly (never `sh -c`).
   - The `exec` tool is globally disabled by default (`option allow_exec '0'`). Even if a policy names `exec`, the daemon denies it unless the router administrator explicitly enables `option allow_exec '1'` in `/etc/config/openwrt-mcp`.
5. **Local-Only High-Risk Approvals**:
   - High-risk mutations (`uci_apply`, mutating `ubus_call`, `wg_new_client`, `exec`) require single-use local approval via the `0600` Unix domain socket `/etc/openwrt-mcp/control/admin.sock` (`openwrt-mcp pending|approve|reject|revoke`).
   - Approvals are bound to `(client, tool, canonicalized args)`. Any parameter change requires a new approval.
   - Approvals expire after `approval_ttl` (default `120s`), are single-use under one mutex critical section (preventing concurrent double-consumption), are capped globally (`32`) and per-client (`8`), and are completely cleared on daemon restart.
   - AI agents cannot approve requests over MCP, and LuCI exposes only a redacted pending count (never approval actions or arguments).
6. **Optional TOTP MFA**: Policies may require a 6-digit TOTP code (`mfa_tools`, `mfa_window`) enrolled via CLI (`openwrt-mcp mfa enrol`).
7. **Sensitive Data Redaction**:
   - `uci_get` redacts credential options (`password`, `passwd`, `secret`, `token`, `key`, `psk`, `private_key`, `preshared_key`, `passphrase`, `auth_secret`, etc.) before returning output.
   - `logread` and `system_logs` scrub inline `bearer`, `password=`, `secret=`, `token=`, `psk=`, and `private_key=` values.
   - `status --luci` strips audit details, rollback confirm tokens, MFA secrets, and token digests so no credential material ever reaches a browser.
8. **Audit Trail**: Every allowed, denied, and failed call — plus every local `approve`, `reject`, `revoke`, and `uci_rollback` event — is appended to JSONL with size-based multi-generation rotation (`audit_max_mb`, `audit_generations`) and correlated by `approval` ID.
