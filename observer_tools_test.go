package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func installStubRouterEnv(t *testing.T) {
	t.Helper()
	binDir := t.TempDir()
	dataDir := t.TempDir()

	writeFile(t, filepath.Join(dataDir, "dhcp.leases"),
		"1799999999 aa:bb:cc:dd:ee:01 192.168.1.101 laptop *\n"+
			"1799999999 aa:bb:cc:dd:ee:02 192.168.1.102 phone *\n"+
			"1799999999 aa:bb:cc:dd:ee:03 192.168.1.103 * *\n")
	writeFile(t, filepath.Join(dataDir, "meminfo"),
		"MemTotal:        2048000 kB\nMemFree:         1024000 kB\nMemAvailable:    1500000 kB\n")
	writeFile(t, filepath.Join(dataDir, "uptime"), "12345.67 45678.90\n")
	writeFile(t, filepath.Join(dataDir, "loadavg"), "0.12 0.08 0.05 1/120 4321\n")
	writeFile(t, filepath.Join(dataDir, "netdev"),
		"Inter-|   Receive\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets\n"+
			"  eth0: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n")
	writeFile(t, filepath.Join(dataDir, "resolv.conf"), "nameserver 1.1.1.1\nnameserver 8.8.8.8\n")

	origLeases, origMem, origUp, origLoad, origDev, origResolv :=
		dhcpLeasesPath, procMeminfo, procUptime, procLoadavg, procNetDev, resolvConfPath
	dhcpLeasesPath = filepath.Join(dataDir, "dhcp.leases")
	procMeminfo = filepath.Join(dataDir, "meminfo")
	procUptime = filepath.Join(dataDir, "uptime")
	procLoadavg = filepath.Join(dataDir, "loadavg")
	procNetDev = filepath.Join(dataDir, "netdev")
	resolvConfPath = filepath.Join(dataDir, "resolv.conf")
	t.Cleanup(func() {
		dhcpLeasesPath, procMeminfo, procUptime, procLoadavg, procNetDev, resolvConfPath =
			origLeases, origMem, origUp, origLoad, origDev, origResolv
	})

	ubusScript := `#!/bin/sh
if [ "$1" = "call" ]; then
  case "$2.$3" in
    system.board)
      echo '{"kernel":"6.6.73","hostname":"j3160-router","model":"Intel Celeron J3160","release":{"distribution":"OpenWrt","version":"24.10.0"}}'
      ;;
    system.info)
      echo '{"uptime":12345,"load":[7864,5242,3276],"memory":{"total":2097152000,"free":1048576000}}'
      ;;
    network.interface.dump)
      echo '{"interface":[{"interface":"lan","up":true,"proto":"static","l3_device":"br-lan","uptime":12345,"ipv4-address":[{"address":"192.168.1.1","mask":24}],"ipv6-address":[{"address":"fd00::1","mask":64}]},{"interface":"wan","up":true,"proto":"dhcp","l3_device":"eth0","uptime":12000,"ipv4-address":[{"address":"203.0.113.2","mask":24}],"route":[{"target":"0.0.0.0","nexthop":"203.0.113.1"}],"dns-server":["1.1.1.1"]},{"interface":"wan6","up":true,"proto":"dhcpv6","l3_device":"eth0","ipv6-address":[{"address":"2001:db8::2","mask":128}],"ipv6-prefix":[{"address":"2001:db8:1::","mask":56}]}]}'
      ;;
    network.interface.wan.status)
      echo '{"interface":"wan","up":true,"proto":"dhcp","l3_device":"eth0","ipv4-address":[{"address":"203.0.113.2","mask":24}]}'
      ;;
    service.list)
      echo '{"dnsmasq":{"instances":{"cfg01":{"running":true}}},"odhcpd":{"instances":{"main":{"running":true}}},"openwrt-mcp":{"instances":{"inst1":{"running":true}}}}'
      ;;
    dhcp.ipv6leases)
      echo '{"device":{"br-lan":{"leases":[]}}}'
      ;;
    *)
      echo '{}'
      ;;
  esac
  exit 0
fi
echo 'system'
`
	uciScript := `#!/bin/sh
case "$2" in
  firewall)
    printf "firewall.@defaults[0]=defaults\nfirewall.@defaults[0].input='REJECT'\nfirewall.@zone[0]=zone\nfirewall.@zone[0].name='lan'\nfirewall.@rule[0]=rule\nfirewall.@rule[0].name='Allow-DHCP'\n"
    ;;
  dhcp.@dnsmasq[0])
    printf "dhcp.@dnsmasq[0]=dnsmasq\ndhcp.@dnsmasq[0].domain='lan'\n"
    ;;
  *)
    printf "wireless.radio0.key='SuperSecretKey'\nwireless.radio0.ssid='MyWiFi'\n"
    ;;
esac
`
	logreadScript := `#!/bin/sh
printf "Sat Dec 19 10:00:01 2026 daemon.info dnsmasq[123]: started\n"
printf "Sat Dec 19 10:00:02 2026 auth.err openwrt-mcp[456]: failed bearer topsecret999\n"
`
	ipScript := `#!/bin/sh
if [ "$1" = "-4" ]; then
  printf "default via 203.0.113.1 dev eth0\n192.168.1.0/24 dev br-lan scope link\n"
else
  printf "default via fe80::1 dev eth0\n2001:db8:1::/56 dev br-lan\n"
fi
`
	for name, body := range map[string]string{
		"ubus":    ubusScript,
		"uci":     uciScript,
		"logread": logreadScript,
		"ip":      ipScript,
	} {
		if err := os.WriteFile(filepath.Join(binDir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestAllObserverToolsReturnStructuredJSON(t *testing.T) {
	installStubRouterEnv(t)
	ctx := context.Background()

	checks := []struct {
		name string
		fn   func() (string, string, error)
		want string
	}{
		{"system_status", func() (string, string, error) { return handleSystemStatus(ctx, emptyIn{}) }, "j3160-router"},
		{"network_status", func() (string, string, error) { return handleNetworkStatus(ctx, pagingIn{Limit: 2}) }, `"truncated": true`},
		{"interface_status", func() (string, string, error) { return handleInterfaceStatus(ctx, interfaceStatusIn{Name: "wan"}) }, `"rx_bytes": 1000`},
		{"dhcp_leases", func() (string, string, error) { return handleDHCPLeases(ctx, pagingIn{Limit: 2}) }, `"ipv4_total": 3`},
		{"routing_table", func() (string, string, error) { return handleRoutingTable(ctx, routingTableIn{Family: "all"}) }, "203.0.113.1"},
		{"dns_status", func() (string, string, error) { return handleDNSStatus(ctx, emptyIn{}) }, "1.1.1.1"},
		{"firewall_status", func() (string, string, error) { return handleFirewallStatus(ctx, pagingIn{}) }, "Allow-DHCP"},
		{"ipv6_status", func() (string, string, error) { return handleIPv6Status(ctx, emptyIn{}) }, "2001:db8:1::/56"},
		{"service_status", func() (string, string, error) { return handleServiceStatus(ctx, serviceStatusIn{}) }, "dnsmasq"},
		{"system_logs", func() (string, string, error) { return handleSystemLogs(ctx, systemLogsIn{Lines: 10}) }, "<redacted>"},
		{"resource_usage", func() (string, string, error) { return handleResourceUsage(ctx, emptyIn{}) }, "MemTotal"},
	}

	for _, c := range checks {
		t.Run(c.name, func(t *testing.T) {
			out, _, err := c.fn()
			if err != nil {
				t.Fatalf("%s failed: %v", c.name, err)
			}
			if !json.Valid([]byte(out)) {
				t.Fatalf("%s did not return valid JSON:\n%s", c.name, out)
			}
			if c.name == "firewall_status" {
				// firewall_status counts rules rather than printing rule names
				if !strings.Contains(out, `"rules": 1`) {
					t.Fatalf("firewall_status missing rule count:\n%s", out)
				}
				return
			}
			if !strings.Contains(out, c.want) {
				t.Fatalf("%s output missing %q:\n%s", c.name, c.want, out)
			}
			if c.name == "system_logs" && strings.Contains(out, "topsecret999") {
				t.Fatalf("system_logs leaked bearer token:\n%s", out)
			}
		})
	}
}

type bearerRoundTripper struct {
	token string
	base  http.RoundTripper
}

func (b bearerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	if b.token != "" {
		clone.Header.Set("Authorization", "Bearer "+b.token)
	}
	return b.base.RoundTrip(clone)
}

func TestMCPClientEndToEndAuthRBACAndApproval(t *testing.T) {
	installStubRouterEnv(t)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "openwrt-mcp")
	writeFile(t, cfgPath, `
config server
	option listen '127.0.0.1:0'
	option audit '`+filepath.Join(dir, "audit.jsonl")+`'
	option approval_ttl '60'
	option allow_exec '0'

config policy
	option client 'obs-client'
	option profile 'observer'

config policy
	option client 'ops-client'
	option profile 'operator'
`)

	ts, err := LoadTokens(filepath.Join(dir, "tokens"))
	if err != nil {
		t.Fatal(err)
	}
	obsToken, err := ts.Mint("obs-client")
	if err != nil {
		t.Fatal(err)
	}
	opsToken, err := ts.Mint("ops-client")
	if err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(cfgPath, dir)
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := httptest.NewServer(srv.Handler())
	t.Cleanup(func() {
		httpSrv.CloseClientConnections()
		httpSrv.Close()
	})

	// 1. Unauthenticated request must return 401.
	resp, err := http.Post(httpSrv.URL+"/mcp", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d, want 401", resp.StatusCode)
	}

	// 2. Connect real MCP client as observer.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	connectClient := func(token string) *mcp.ClientSession {
		c := mcp.NewClient(&mcp.Implementation{Name: "test-agent", Version: "1.0"}, nil)
		tr := &mcp.StreamableClientTransport{
			Endpoint: httpSrv.URL + "/mcp",
			HTTPClient: &http.Client{
				Transport: bearerRoundTripper{token: token, base: httpSrv.Client().Transport},
			},
		}
		sess, err := c.Connect(ctx, tr, nil)
		if err != nil {
			t.Fatalf("MCP Connect failed: %v", err)
		}
		t.Cleanup(func() { _ = sess.Close() })
		return sess
	}

	obsSess := connectClient(obsToken)

	// Observer can call system_status.
	res, err := obsSess.CallTool(ctx, &mcp.CallToolParams{Name: "system_status", Arguments: map[string]any{}})
	if err != nil || res.IsError {
		t.Fatalf("observer system_status failed: err=%v res=%+v", err, res)
	}
	gotText := res.Content[0].(*mcp.TextContent).Text
	if !strings.Contains(gotText, "j3160-router") {
		t.Fatalf("unexpected system_status output: %s", gotText)
	}

	// Observer is DENIED exec and mutating ubus_call.
	denyExec, err := obsSess.CallTool(ctx, &mcp.CallToolParams{Name: "exec", Arguments: map[string]any{"argv": []string{"id"}}})
	if err != nil || !denyExec.IsError {
		t.Fatalf("observer exec should be denied: err=%v res=%+v", err, denyExec)
	}
	denyReboot, err := obsSess.CallTool(ctx, &mcp.CallToolParams{
		Name:      "ubus_call",
		Arguments: map[string]any{"object": "system", "method": "reboot"},
	})
	if err != nil || !denyReboot.IsError {
		t.Fatalf("observer system.reboot should be denied: err=%v res=%+v", err, denyReboot)
	}

	// 3. Operator calling high-risk ubus_call (uci.reload_config) requires local approval.
	opsSess := connectClient(opsToken)
	pendingRes, err := opsSess.CallTool(ctx, &mcp.CallToolParams{
		Name:      "ubus_call",
		Arguments: map[string]any{"object": "uci", "method": "reload_config"},
	})
	if err != nil || !pendingRes.IsError {
		t.Fatalf("expected approval required error: err=%v res=%+v", err, pendingRes)
	}
	pendingMsg := pendingRes.Content[0].(*mcp.TextContent).Text
	if !strings.Contains(pendingMsg, "operator approval required:") {
		t.Fatalf("unexpected pending message: %s", pendingMsg)
	}
	// Approve locally via approval queue control.
	var tickets []ticket
	if err := json.Unmarshal([]byte(srv.approvals.control("pending", time.Now(), srv.audit)), &tickets); err != nil || len(tickets) != 1 {
		t.Fatalf("expected 1 pending ticket, got %+v (%v)", tickets, err)
	}
	if out := srv.approvals.control("approve "+tickets[0].ID, time.Now(), srv.audit); !strings.HasPrefix(out, "approve ") {
		t.Fatalf("approve failed: %s", out)
	}
	// Retry identical call -> succeeds!
	okRes, err := opsSess.CallTool(ctx, &mcp.CallToolParams{
		Name:      "ubus_call",
		Arguments: map[string]any{"object": "uci", "method": "reload_config"},
	})
	if err != nil || okRes.IsError {
		t.Fatalf("approved call failed: err=%v res=%+v", err, okRes)
	}
}
