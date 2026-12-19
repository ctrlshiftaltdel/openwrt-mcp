package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Overridable paths for unit testing without root or Linux /proc.
var (
	dhcpLeasesPath = "/tmp/dhcp.leases"
	procMeminfo    = "/proc/meminfo"
	procUptime     = "/proc/uptime"
	procLoadavg    = "/proc/loadavg"
	procNetDev     = "/proc/net/dev"
	procNetRoute   = "/proc/net/route"
	resolvConfPath = "/tmp/resolv.conf.d/resolv.conf.auto"
)

type emptyIn struct{}

type pagingIn struct {
	Limit  int `json:"limit,omitempty" jsonschema:"maximum number of items to return (default 50, max 200)"`
	Offset int `json:"offset,omitempty" jsonschema:"number of items to skip for pagination (default 0)"`
}

type interfaceStatusIn struct {
	Name string `json:"name,omitempty" jsonschema:"optional OpenWrt logical interface name, e.g. 'wan', 'lan', 'wan6'. Omit to return all interfaces."`
}

type routingTableIn struct {
	Family string `json:"family,omitempty" jsonschema:"address family: 'all', 'ipv4', or 'ipv6' (default 'all')"`
	Limit  int    `json:"limit,omitempty" jsonschema:"maximum routes per family (default 100, max 500)"`
}

type serviceStatusIn struct {
	Name   string `json:"name,omitempty" jsonschema:"optional procd service name, e.g. 'dnsmasq', 'firewall', 'dropbear'"`
	Limit  int    `json:"limit,omitempty" jsonschema:"maximum services to return when name is omitted (default 50, max 200)"`
	Offset int    `json:"offset,omitempty" jsonschema:"pagination offset (default 0)"`
}

type systemLogsIn struct {
	Lines   int    `json:"lines,omitempty" jsonschema:"number of recent log lines to fetch (default 50, max 500)"`
	Offset  int    `json:"offset,omitempty" jsonschema:"skip this many matching lines from the start (default 0)"`
	Pattern string `json:"pattern,omitempty" jsonschema:"case-insensitive substring filter"`
	Level   string `json:"level,omitempty" jsonschema:"optional severity filter, e.g. 'err', 'warn', 'notice', 'info'"`
}

func clampLimit(v, def, max int) int {
	if v <= 0 {
		return def
	}
	if v > max {
		return max
	}
	return v
}

func jsonText(v any) (string, error) {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimRight(b.String(), "\n"), nil
}

func ubusJSON(ctx context.Context, object, method string, args string) (map[string]any, error) {
	argv := []string{"ubus", "call", object, method}
	if args != "" {
		argv = append(argv, args)
	}
	out, err := run(ctx, defaultCmdTimeout, argv...)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		return nil, fmt.Errorf("decode ubus %s.%s: %w", object, method, err)
	}
	return m, nil
}

func (s *Server) registerObserverTools(srv *mcp.Server, client string) {
	addTool(s, srv, client, "system_status",
		"Return structured JSON system status: hostname, board/model, OpenWrt release, kernel, uptime, load averages, and memory summary.",
		func(in emptyIn) []string { return nil },
		handleSystemStatus)

	addTool(s, srv, client, "network_status",
		"Return structured JSON summary of logical network interfaces (WAN/LAN/IPv6 state, proto, device, addresses, DNS, gateway).",
		func(in pagingIn) []string { return nil },
		handleNetworkStatus)

	addTool(s, srv, client, "interface_status",
		"Return structured JSON status for one logical interface or all interfaces, enriched with /proc/net/dev RX/TX counters.",
		func(in interfaceStatusIn) []string { return nil },
		handleInterfaceStatus)

	addTool(s, srv, client, "dhcp_leases",
		"Return structured JSON IPv4 and IPv6 DHCP leases with pagination support.",
		func(in pagingIn) []string { return nil },
		handleDHCPLeases)

	addTool(s, srv, client, "routing_table",
		"Return structured JSON IPv4/IPv6 routing table entries with family filter and entry limit.",
		func(in routingTableIn) []string { return nil },
		handleRoutingTable)

	addTool(s, srv, client, "dns_status",
		"Return structured JSON DNS resolver status (dnsmasq service state, upstream resolv.conf, redacted UCI DNS settings).",
		func(in emptyIn) []string { return nil },
		handleDNSStatus)

	addTool(s, srv, client, "firewall_status",
		"Return structured JSON firewall backend detection (fw4/nftables or fw3/iptables), defaults, zones, and rule counts.",
		func(in pagingIn) []string { return nil },
		handleFirewallStatus)

	addTool(s, srv, client, "ipv6_status",
		"Return structured JSON IPv6 connectivity summary: interface IPv6 addresses, delegated prefixes, IPv6 gateways, and odhcpd status.",
		func(in emptyIn) []string { return nil },
		handleIPv6Status)

	addTool(s, srv, client, "service_status",
		"Return structured JSON procd service status from ubus service list, with optional name filter and pagination.",
		func(in serviceStatusIn) []string { return nil },
		handleServiceStatus)

	addTool(s, srv, client, "system_logs",
		"Return structured JSON redacted system log entries with line limit, offset, pattern, and severity filters.",
		func(in systemLogsIn) []string { return nil },
		handleSystemLogs)

	addTool(s, srv, client, "resource_usage",
		"Return structured JSON CPU, memory, disk, and openwrt-mcp daemon resource usage.",
		func(in emptyIn) []string { return nil },
		handleResourceUsage)
}

func handleSystemStatus(ctx context.Context, _ emptyIn) (string, string, error) {
	res := map[string]any{
		"time": time.Now().UTC().Format(time.RFC3339),
	}
	var warnings []string
	if board, err := ubusJSON(ctx, "system", "board", ""); err == nil {
		res["board"] = board
	} else {
		if h, herr := os.Hostname(); herr == nil {
			res["hostname"] = h
		}
		warnings = append(warnings, "ubus system.board unavailable: "+err.Error())
	}
	if info, err := ubusJSON(ctx, "system", "info", ""); err == nil {
		res["info"] = info
	} else {
		warnings = append(warnings, "ubus system.info unavailable: "+err.Error())
	}
	if up, err := readProcUptime(); err == nil {
		res["uptime_sec"] = up
	}
	if load, err := readProcLoadavg(); err == nil {
		res["loadavg"] = load
	}
	if len(warnings) > 0 {
		res["warnings"] = warnings
	}
	out, err := jsonText(res)
	return out, "system_status", err
}

func handleNetworkStatus(ctx context.Context, in pagingIn) (string, string, error) {
	limit := clampLimit(in.Limit, 50, 200)
	offset := max(in.Offset, 0)
	dump, err := ubusJSON(ctx, "network.interface", "dump", "")
	if err != nil {
		return "", "network_status", fmt.Errorf("ubus network.interface.dump failed: %w", err)
	}
	rawIfaces, _ := dump["interface"].([]any)
	summaries := make([]map[string]any, 0, len(rawIfaces))
	upCount := 0
	for _, item := range rawIfaces {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		up, _ := m["up"].(bool)
		if up {
			upCount++
		}
		summaries = append(summaries, summarizeInterface(m))
	}
	total := len(summaries)
	page, truncated := paginateSlice(summaries, offset, limit)
	out, err := jsonText(map[string]any{
		"total":      total,
		"up_count":   upCount,
		"offset":     offset,
		"limit":      limit,
		"truncated":  truncated,
		"interfaces": page,
	})
	return out, fmt.Sprintf("%d interfaces (%d up)", total, upCount), err
}

func summarizeInterface(m map[string]any) map[string]any {
	s := map[string]any{
		"name":    m["interface"],
		"up":      m["up"],
		"proto":   m["proto"],
		"device":  m["l3_device"],
		"uptime":  m["uptime"],
		"ipv4":    extractAddrs(m["ipv4-address"]),
		"ipv6":    extractAddrs(m["ipv6-address"]),
		"dns":     m["dns-server"],
		"pending": m["pending"],
	}
	if s["device"] == nil || s["device"] == "" {
		s["device"] = m["device"]
	}
	if routes, ok := m["route"].([]any); ok {
		for _, r := range routes {
			rm, _ := r.(map[string]any)
			if rm["target"] == "0.0.0.0" || rm["target"] == "::" {
				if nh, ok := rm["nexthop"].(string); ok && nh != "" {
					s["gateway"] = nh
					break
				}
			}
		}
	}
	return s
}

func extractAddrs(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	var out []string
	for _, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		addr, _ := m["address"].(string)
		mask, hasMask := m["mask"].(float64)
		if addr != "" {
			if hasMask {
				out = append(out, fmt.Sprintf("%s/%d", addr, int(mask)))
			} else {
				out = append(out, addr)
			}
		}
	}
	return out
}

func handleInterfaceStatus(ctx context.Context, in interfaceStatusIn) (string, string, error) {
	devStats, _ := readProcNetDev()
	if in.Name != "" {
		if strings.ContainsAny(in.Name, " /.;&|") {
			return "", "", fmt.Errorf("invalid interface name %q", in.Name)
		}
		st, err := ubusJSON(ctx, "network.interface."+in.Name, "status", "")
		if err != nil {
			return "", "interface_status", err
		}
		summary := summarizeInterface(st)
		if dev, _ := summary["device"].(string); dev != "" {
			if stats, ok := devStats[dev]; ok {
				summary["counters"] = stats
			}
		}
		out, err := jsonText(summary)
		return out, "interface " + in.Name, err
	}

	dump, err := ubusJSON(ctx, "network.interface", "dump", "")
	if err != nil {
		return "", "interface_status", err
	}
	rawIfaces, _ := dump["interface"].([]any)
	var list []map[string]any
	for _, item := range rawIfaces {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		summary := summarizeInterface(m)
		if dev, _ := summary["device"].(string); dev != "" {
			if stats, ok := devStats[dev]; ok {
				summary["counters"] = stats
			}
		}
		list = append(list, summary)
	}
	out, err := jsonText(map[string]any{"interfaces": list})
	return out, fmt.Sprintf("%d interfaces", len(list)), err
}

func handleDHCPLeases(ctx context.Context, in pagingIn) (string, string, error) {
	limit := clampLimit(in.Limit, 50, 200)
	offset := max(in.Offset, 0)
	var warnings []string

	var v4 []map[string]any
	if f, err := os.Open(dhcpLeasesPath); err == nil {
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) < 4 {
				continue
			}
			exp, _ := strconv.ParseInt(fields[0], 10, 64)
			host := fields[3]
			if host == "*" {
				host = ""
			}
			v4 = append(v4, map[string]any{
				"expires_unix": exp,
				"mac":          fields[1],
				"ip":           fields[2],
				"hostname":     host,
			})
		}
	} else {
		warnings = append(warnings, "ipv4 leases unavailable: "+err.Error())
	}

	var v6 any
	if raw6, err := ubusJSON(ctx, "dhcp", "ipv6leases", ""); err == nil {
		v6 = raw6["device"]
	} else {
		warnings = append(warnings, "ipv6 leases unavailable (odhcpd may not be active)")
	}

	total := len(v4)
	page, truncated := paginateSlice(v4, offset, limit)
	res := map[string]any{
		"ipv4_total":  total,
		"offset":      offset,
		"limit":       limit,
		"truncated":   truncated,
		"ipv4_leases": page,
	}
	if v6 != nil {
		res["ipv6_leases"] = v6
	}
	if len(warnings) > 0 {
		res["warnings"] = warnings
	}
	out, err := jsonText(res)
	return out, fmt.Sprintf("%d ipv4 leases", total), err
}

func handleRoutingTable(ctx context.Context, in routingTableIn) (string, string, error) {
	family := strings.ToLower(strings.TrimSpace(in.Family))
	if family == "" {
		family = "all"
	}
	limit := clampLimit(in.Limit, 100, 500)
	res := map[string]any{"family": family}
	var warnings []string

	if family == "all" || family == "ipv4" {
		if out, err := run(ctx, defaultCmdTimeout, "ip", "-4", "route", "show"); err == nil {
			lines, trunc := splitLimitedLines(out, limit)
			res["ipv4"] = lines
			res["ipv4_truncated"] = trunc
		} else if routes, perr := readProcNetRoute(limit); perr == nil {
			res["ipv4"] = routes
		} else {
			warnings = append(warnings, "ipv4 routes unavailable: "+err.Error())
		}
	}
	if family == "all" || family == "ipv6" {
		if out, err := run(ctx, defaultCmdTimeout, "ip", "-6", "route", "show"); err == nil {
			lines, trunc := splitLimitedLines(out, limit)
			res["ipv6"] = lines
			res["ipv6_truncated"] = trunc
		} else {
			warnings = append(warnings, "ipv6 routes unavailable: "+err.Error())
		}
	}
	if len(warnings) > 0 {
		res["warnings"] = warnings
	}
	out, err := jsonText(res)
	return out, "routing_table (" + family + ")", err
}

func handleDNSStatus(ctx context.Context, _ emptyIn) (string, string, error) {
	res := map[string]any{}
	var warnings []string

	if svc, err := ubusJSON(ctx, "service", "list", `{"name":"dnsmasq"}`); err == nil {
		_, running := svc["dnsmasq"]
		res["dnsmasq_running"] = running
	} else {
		warnings = append(warnings, "service list unavailable: "+err.Error())
	}

	var resolvers []string
	for _, p := range []string{resolvConfPath, "/etc/resolv.conf"} {
		if b, err := os.ReadFile(p); err == nil {
			for _, line := range strings.Split(string(b), "\n") {
				line = strings.TrimSpace(line)
				if strings.HasPrefix(line, "nameserver ") {
					resolvers = append(resolvers, strings.TrimSpace(strings.TrimPrefix(line, "nameserver ")))
				}
			}
			if len(resolvers) > 0 {
				res["resolv_source"] = p
				break
			}
		}
	}
	res["upstream_nameservers"] = resolvers

	if out, err := run(ctx, defaultCmdTimeout, "uci", "show", "dhcp.@dnsmasq[0]"); err == nil {
		res["dnsmasq_uci"] = strings.Split(strings.TrimSpace(redactUCIShow(out)), "\n")
	} else {
		warnings = append(warnings, "uci dhcp.@dnsmasq[0] unavailable")
	}
	if len(warnings) > 0 {
		res["warnings"] = warnings
	}
	out, err := jsonText(res)
	return out, "dns_status", err
}

func handleFirewallStatus(ctx context.Context, in pagingIn) (string, string, error) {
	limit := clampLimit(in.Limit, 50, 200)
	backend := "unknown"
	if _, err := exec.LookPath("fw4"); err == nil {
		backend = "fw4 (nftables)"
	} else if _, err := exec.LookPath("nft"); err == nil {
		backend = "nftables"
	} else if _, err := exec.LookPath("fw3"); err == nil {
		backend = "fw3 (iptables)"
	} else if _, err := exec.LookPath("iptables"); err == nil {
		backend = "iptables"
	}

	res := map[string]any{"backend": backend}
	var warnings []string

	if out, err := run(ctx, defaultCmdTimeout, "uci", "show", "firewall"); err == nil {
		redactedOut := redactUCIShow(out)
		zones := map[string]map[string]any{}
		defaults := map[string]string{}
		ruleCount, redirectCount, forwardCount := 0, 0, 0
		for _, line := range strings.Split(redactedOut, "\n") {
			eq := strings.IndexByte(line, '=')
			if eq <= 0 {
				continue
			}
			lhs, val := line[:eq], strings.Trim(line[eq+1:], "'\"")
			parts := strings.Split(lhs, ".")
			if len(parts) == 2 {
				switch val {
				case "rule":
					ruleCount++
				case "redirect":
					redirectCount++
				case "forwarding":
					forwardCount++
				case "zone":
					zones[parts[1]] = map[string]any{"section": parts[1]}
				}
			} else if len(parts) == 3 {
				sec, opt := parts[1], parts[2]
				if strings.HasPrefix(sec, "@defaults") {
					defaults[opt] = val
				} else if z, ok := zones[sec]; ok {
					z[opt] = val
				}
			}
		}
		zoneList := make([]map[string]any, 0, len(zones))
		for _, z := range zones {
			zoneList = append(zoneList, z)
		}
		sort.Slice(zoneList, func(i, j int) bool {
			return fmt.Sprint(zoneList[i]["name"]) < fmt.Sprint(zoneList[j]["name"])
		})
		if len(zoneList) > limit {
			zoneList = zoneList[:limit]
		}
		res["defaults"] = defaults
		res["zones"] = zoneList
		res["counts"] = map[string]int{
			"zones":       len(zones),
			"rules":       ruleCount,
			"redirects":   redirectCount,
			"forwardings": forwardCount,
		}
	} else {
		warnings = append(warnings, "uci firewall config unavailable: "+err.Error())
	}

	if len(warnings) > 0 {
		res["warnings"] = warnings
	}
	out, err := jsonText(res)
	return out, "firewall_status (" + backend + ")", err
}

func handleIPv6Status(ctx context.Context, _ emptyIn) (string, string, error) {
	res := map[string]any{}
	var warnings []string

	dump, err := ubusJSON(ctx, "network.interface", "dump", "")
	if err != nil {
		return "", "ipv6_status", err
	}
	rawIfaces, _ := dump["interface"].([]any)
	var v6Ifaces []map[string]any
	for _, item := range rawIfaces {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		addrs := extractAddrs(m["ipv6-address"])
		prefixes := extractAddrs(m["ipv6-prefix"])
		assigned := extractAddrs(m["ipv6-prefix-assignment"])
		if len(addrs) == 0 && len(prefixes) == 0 && len(assigned) == 0 {
			continue
		}
		entry := map[string]any{
			"name":     m["interface"],
			"up":       m["up"],
			"proto":    m["proto"],
			"device":   m["l3_device"],
			"ipv6":     addrs,
			"prefixes": prefixes,
			"assigned": assigned,
		}
		v6Ifaces = append(v6Ifaces, entry)
	}
	res["interfaces"] = v6Ifaces
	if svc, err := ubusJSON(ctx, "service", "list", `{"name":"odhcpd"}`); err == nil {
		_, running := svc["odhcpd"]
		res["odhcpd_running"] = running
	} else {
		warnings = append(warnings, "odhcpd service status unavailable")
	}
	if len(warnings) > 0 {
		res["warnings"] = warnings
	}
	out, err := jsonText(res)
	return out, fmt.Sprintf("%d ipv6 interfaces", len(v6Ifaces)), err
}

func handleServiceStatus(ctx context.Context, in serviceStatusIn) (string, string, error) {
	args := ""
	if in.Name != "" {
		if strings.ContainsAny(in.Name, " \"'\\/;") {
			return "", "", fmt.Errorf("invalid service name %q", in.Name)
		}
		b, _ := json.Marshal(map[string]string{"name": in.Name})
		args = string(b)
	}
	raw, err := ubusJSON(ctx, "service", "list", args)
	if err != nil {
		return "", "service_status", err
	}
	names := make([]string, 0, len(raw))
	for k := range raw {
		names = append(names, k)
	}
	sort.Strings(names)

	items := make([]map[string]any, 0, len(names))
	for _, name := range names {
		svcObj, _ := raw[name].(map[string]any)
		instMap, _ := svcObj["instances"].(map[string]any)
		running := false
		for _, inst := range instMap {
			im, _ := inst.(map[string]any)
			if r, _ := im["running"].(bool); r {
				running = true
				break
			}
		}
		items = append(items, map[string]any{
			"name":           name,
			"running":        running,
			"instance_count": len(instMap),
		})
	}
	limit := clampLimit(in.Limit, 50, 200)
	offset := max(in.Offset, 0)
	page, truncated := paginateSlice(items, offset, limit)
	out, err := jsonText(map[string]any{
		"total":     len(items),
		"offset":    offset,
		"limit":     limit,
		"truncated": truncated,
		"services":  page,
	})
	return out, fmt.Sprintf("%d services", len(items)), err
}

func handleSystemLogs(ctx context.Context, in systemLogsIn) (string, string, error) {
	lines := clampLimit(in.Lines, 50, 500)
	offset := max(in.Offset, 0)
	fetch := lines + offset
	if fetch > 2000 {
		fetch = 2000
	}
	raw, err := run(ctx, defaultCmdTimeout, "logread", "-l", fmt.Sprint(fetch))
	if err != nil {
		return "", "system_logs", err
	}
	pat := strings.ToLower(in.Pattern)
	lvl := strings.ToLower(in.Level)
	var matched []string
	for _, line := range strings.Split(strings.TrimRight(raw, "\n"), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		// Redact BEFORE applying pattern/level filters so callers cannot probe secrets.
		clean := redactLogLine(line)
		low := strings.ToLower(clean)
		if pat != "" && !strings.Contains(low, pat) {
			continue
		}
		if lvl != "" && !strings.Contains(low, "."+lvl+" ") && !strings.Contains(low, " "+lvl+" ") {
			continue
		}
		matched = append(matched, clean)
	}
	page, truncated := paginateSlice(matched, offset, lines)
	out, err := jsonText(map[string]any{
		"total_matched": len(matched),
		"offset":        offset,
		"limit":         lines,
		"truncated":     truncated,
		"entries":       page,
	})
	return out, fmt.Sprintf("%d log entries", len(page)), err
}

func handleResourceUsage(ctx context.Context, _ emptyIn) (string, string, error) {
	res := map[string]any{
		"cpu_cores": runtime.NumCPU(),
	}
	if load, err := readProcLoadavg(); err == nil {
		res["loadavg"] = load
	}
	if mem, err := readProcMeminfo(); err == nil {
		res["memory_kb"] = mem
	}
	if out, err := run(ctx, 10*time.Second, "df", "-Pk"); err == nil {
		res["disk"] = parseDFOutput(out)
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	self := map[string]any{
		"goroutines":    runtime.NumGoroutine(),
		"heap_alloc_kb": ms.HeapAlloc / 1024,
		"sys_kb":        ms.Sys / 1024,
	}
	if rss, ok := readSelfRSSKB(); ok {
		self["rss_kb"] = rss
	}
	res["daemon"] = self
	out, err := jsonText(res)
	return out, "resource_usage", err
}

// ---------------------------------------------------------------- /proc & helpers

func paginateSlice[T any](items []T, offset, limit int) ([]T, bool) {
	if offset >= len(items) {
		return []T{}, false
	}
	end := offset + limit
	truncated := false
	if end < len(items) {
		truncated = true
	} else {
		end = len(items)
	}
	return items[offset:end], truncated
}

func splitLimitedLines(s string, limit int) ([]string, bool) {
	var lines []string
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		if l != "" {
			lines = append(lines, l)
		}
	}
	if len(lines) > limit {
		return lines[:limit], true
	}
	return lines, false
}

func readProcUptime() (float64, error) {
	b, err := os.ReadFile(procUptime)
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(string(b))
	if len(fields) == 0 {
		return 0, fmt.Errorf("empty uptime")
	}
	return strconv.ParseFloat(fields[0], 64)
}

func readProcLoadavg() ([]string, error) {
	b, err := os.ReadFile(procLoadavg)
	if err != nil {
		return nil, err
	}
	fields := strings.Fields(string(b))
	if len(fields) < 3 {
		return nil, fmt.Errorf("short loadavg")
	}
	return fields[:3], nil
}

func readProcMeminfo() (map[string]int64, error) {
	f, err := os.Open(procMeminfo)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	want := map[string]bool{
		"MemTotal": true, "MemFree": true, "MemAvailable": true, "Buffers": true, "Cached": true,
	}
	out := map[string]int64{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		k := strings.TrimSuffix(fields[0], ":")
		if !want[k] {
			continue
		}
		if v, err := strconv.ParseInt(fields[1], 10, 64); err == nil {
			out[k] = v
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no meminfo fields")
	}
	return out, nil
}

func readProcNetDev() (map[string]map[string]uint64, error) {
	f, err := os.Open(procNetDev)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := map[string]map[string]uint64{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		dev := strings.TrimSpace(line[:colon])
		fields := strings.Fields(line[colon+1:])
		if len(fields) < 10 {
			continue
		}
		rxBytes, _ := strconv.ParseUint(fields[0], 10, 64)
		rxPkts, _ := strconv.ParseUint(fields[1], 10, 64)
		txBytes, _ := strconv.ParseUint(fields[8], 10, 64)
		txPkts, _ := strconv.ParseUint(fields[9], 10, 64)
		out[dev] = map[string]uint64{
			"rx_bytes":   rxBytes,
			"rx_packets": rxPkts,
			"tx_bytes":   txBytes,
			"tx_packets": txPkts,
		}
	}
	return out, nil
}

func readProcNetRoute(limit int) ([]string, error) {
	f, err := os.Open(procNetRoute)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 8 {
			continue
		}
		out = append(out, fmt.Sprintf("iface=%s dest=%s gw=%s mask=%s metric=%s",
			fields[0], fields[1], fields[2], fields[7], fields[6]))
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

func parseDFOutput(out string) []map[string]any {
	var res []map[string]any
	lines := strings.Split(out, "\n")
	for i, line := range lines {
		if i == 0 {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		mount := fields[5]
		if mount != "/" && mount != "/tmp" && mount != "/overlay" && mount != "/boot" {
			continue
		}
		res = append(res, map[string]any{
			"filesystem": fields[0],
			"total_kb":   fields[1],
			"used_kb":    fields[2],
			"avail_kb":   fields[3],
			"use_pct":    fields[4],
			"mount":      mount,
		})
	}
	return res
}

func readSelfRSSKB() (int64, bool) {
	return readProcessRSSKB(os.Getpid())
}

func readProcessRSSKB(pid int) (int64, bool) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if v, err := strconv.ParseInt(fields[1], 10, 64); err == nil {
					return v, true
				}
			}
		}
	}
	return 0, false
}
