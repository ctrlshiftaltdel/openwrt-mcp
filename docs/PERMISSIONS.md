# Three-Level Permission Model

Deny-by-default: paired clients have zero permissions until an explicit policy is configured in `/etc/config/openwrt-mcp`.

## Level 1: Observer (`profile 'observer'`, alias `'readonly'`)

Designed for continuous monitoring and diagnostics by AI agents.

- **Allowed tools**:
  - 11 structured JSON read-only tools: `system_status`, `network_status`, `interface_status`, `dhcp_leases`, `routing_table`, `dns_status`, `firewall_status`, `ipv6_status`, `service_status`, `system_logs`, `resource_usage`.
  - `logread` (redacted).
  - `ubus_call` **strictly limited** to the explicit zero-argument read-only whitelist:
    - `system.board`, `system.info`
    - `network.interface.dump`, `network.interface.lan.status`, `network.interface.wan.status`, `network.interface.wan6.status`, `network.device.status`
    - `service.list`
    - `dhcp.ipv4leases`, `dhcp.ipv6leases`
    - `iwinfo.devices`
  - Optional redacted `uci_get` ONLY when explicit `list uci_scopes` are configured (unrestricted `*` is forbidden).
- **Hard restrictions**:
  - Broad wildcards (`network.*`, `system.*`, `*`) are rejected at config parse time.
  - Observer profiles shadow any earlier write grants for the same client — even after expiry, the client stays restricted until the observer policy is removed.
  - Cannot mutate state or call `exec`.

```sh
openwrt-mcp observer inspector 30d
```

## Level 2: Operator (`profile 'operator'`)

Designed for scoped router configuration management with human-in-the-loop safety.

- **Allowed tools**: All Observer read tools + `uci_get`, `uci_apply`, `uci_confirm`, and scoped `ubus_call`.
- **Default scopes**: Read whitelist + `dhcp.*`, `network.*`, `firewall.*`, `service.event`, `uci.reload_config` (customizable via `list scopes`).
- **Hard restrictions**:
  - `exec` is rejected inside `operator` policies.
  - High-risk mutations require local SSH approval (`openwrt-mcp approve <id>`).
  - Supports TOTP MFA (`list mfa_tools 'uci_apply'`).
  - All `uci_apply` mutations arm an automatic rollback timer (default 90s) backed by persistent snapshots. `uci_confirm` is bound to the originating client and does not require a second approval.

```sh
openwrt-mcp operator ops-agent 7d
```

## Level 3: Administrator (`profile 'admin'`)

Disabled by default; intended only for explicit, short-lived maintenance windows.

- Must specify an explicit `option expires` timestamp (permanent grants are rejected).
- Must explicitly list every granted tool and scope (least privilege).
- High-risk operations require per-call local approval.
- `exec` remains disabled unless `option allow_exec '1'` is also set in `config server`.
