package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestReadOnlyOverridesEarlierGrants(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "policy")
	if err := appendPolicy(file, "observer", "ubus_call,exec,uci_get", "*", "never"); err != nil {
		t.Fatal(err)
	}
	if err := appendPolicy(file, "observer", "", "", "1d"); err != nil {
		t.Fatal(err)
	}
	if err := appendPolicy(file, "observer", "exec", "*", "never"); err == nil {
		t.Fatal("allowed broadening the inspection profile")
	}
	c, err := LoadConfig(file)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for _, scope := range readMethods {
		if p, _ := c.AuthorisePolicy("observer", "ubus_call", []string{scope}, now); p == nil || !p.ReadOnly {
			t.Fatal(scope)
		}
	}
	for _, tool := range observerTools {
		if p, _ := c.AuthorisePolicy("observer", tool, nil, now); p == nil || !p.ReadOnly {
			t.Fatalf("observer should be allowed %s", tool)
		}
	}
	for _, tool := range []string{"exec", "uci_get", "uci_apply", "uci_confirm", "wg_new_client", "ubus_call"} {
		if ok, _ := c.Authorise("observer", tool, []string{"network.interface.wan.down"}, now); ok {
			t.Fatal(tool)
		}
	}
	if ok, _ := c.Authorise("observer", "exec", []string{"reboot"}, now.Add(48*time.Hour)); ok {
		t.Fatal("expired profile resurrected earlier grant")
	}
}

func TestThreeLevelProfiles(t *testing.T) {
	dir := t.TempDir()
	// Observer rejects wildcard scopes
	badObs := filepath.Join(dir, "bad_obs")
	writeFile(t, badObs, "config policy\n\toption client 'obs'\n\toption profile 'observer'\n\tlist scopes 'network.*'\n")
	if _, err := LoadConfig(badObs); err == nil {
		t.Fatal("observer profile accepted wildcard scope")
	}

	// Operator rejects exec
	badOp := filepath.Join(dir, "bad_op")
	writeFile(t, badOp, "config policy\n\toption client 'op'\n\toption profile 'operator'\n\tlist tools 'exec'\n")
	if _, err := LoadConfig(badOp); err == nil {
		t.Fatal("operator profile accepted exec tool")
	}

	// Admin requires explicit expires
	badAdmin := filepath.Join(dir, "bad_admin")
	writeFile(t, badAdmin, "config policy\n\toption client 'adm'\n\toption profile 'admin'\n\tlist tools 'uci_apply'\n\tlist scopes 'network.*'\n")
	if _, err := LoadConfig(badAdmin); err == nil {
		t.Fatal("admin profile accepted permanent grant without expires")
	}

	// Valid observer with explicit uci_scopes + valid operator + valid short-lived admin
	good := filepath.Join(dir, "good")
	writeFile(t, good, `
config server
	option approval_ttl '90'
	option allow_exec '0'

config policy
	option client 'obs1'
	option profile 'observer'
	list uci_scopes 'dhcp.lan'

config policy
	option client 'ops1'
	option profile 'operator'

config policy
	option client 'adm1'
	option profile 'admin'
	list tools 'uci_apply'
	list scopes 'system.*'
	option expires '2099-01-01T00:00:00Z'
`)
	cfg, err := LoadConfig(good)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.ApprovalTTL != 90*time.Second {
		t.Fatalf("ApprovalTTL = %v, want 90s", cfg.ApprovalTTL)
	}
	if cfg.AllowExec {
		t.Fatal("AllowExec should be false by default")
	}
	now := time.Now()
	if ok, _ := cfg.Authorise("obs1", "uci_get", []string{"dhcp.lan"}, now); !ok {
		t.Fatal("obs1 should read explicitly authorized dhcp.lan")
	}
	if ok, _ := cfg.Authorise("obs1", "uci_get", []string{"wireless.default_radio0"}, now); ok {
		t.Fatal("obs1 should not read unauthorized wireless config")
	}
	if ok, _ := cfg.Authorise("ops1", "uci_apply", []string{"dhcp.pi.ip"}, now); !ok {
		t.Fatal("ops1 should be allowed dhcp.* uci_apply")
	}
	if ok, _ := cfg.Authorise("ops1", "exec", []string{"reboot"}, now); ok {
		t.Fatal("ops1 must not be allowed exec")
	}
	if ok, _ := cfg.Authorise("adm1", "uci_apply", []string{"system.cfg01.hostname"}, now); !ok {
		t.Fatal("adm1 should be allowed system.* uci_apply")
	}
}

func TestApprovalClassification(t *testing.T) {
	if !safeQuery("ubus_call", ubusCallIn{Object: "system", Method: "info"}) {
		t.Fatal("system.info should be available")
	}
	for _, tool := range observerTools {
		if !safeQuery(tool, nil) {
			t.Fatalf("observer tool %s should not require approval", tool)
		}
	}
	// uci_confirm is bound to the originating client + unguessable token from an already-approved uci_apply.
	if !safeQuery("uci_confirm", uciConfirmIn{Token: "tok"}) {
		t.Fatal("uci_confirm should not require a second approval that would block rollback confirmation")
	}
	for _, in := range []ubusCallIn{
		{Object: "system", Method: "reboot"},
		{Object: "system", Method: "info", Args: map[string]any{"x": true}},
		{Object: "network", Method: "interface.wan.status"},
		{Object: "network.interface.wan", Method: "down"},
	} {
		if safeQuery("ubus_call", in) {
			t.Fatal(in)
		}
	}
	for _, name := range []string{"exec", "uci_apply", "wg_new_client", "new_tool"} {
		if safeQuery(name, nil) {
			t.Fatal(name)
		}
	}
}

func TestApprovalBoundToRequestAndConsumedOnce(t *testing.T) {
	var q approvalQueue
	a := NewAuditor(filepath.Join(t.TempDir(), "audit"), 1)
	now := time.Now()
	args := execIn{Argv: []string{"example", "one"}}
	id, err := q.check("ops", "exec", args, now)
	if err == nil || id == "" {
		t.Fatal("missing review")
	}
	var list []ticket
	if err := json.Unmarshal([]byte(q.control("pending", now, a)), &list); err != nil ||
		len(list) != 1 || list[0].ID != id || !strings.Contains(string(list[0].Args), "one") {
		t.Fatal("operator cannot inspect arguments", err)
	}
	var sum approvalSummary
	if err := json.Unmarshal([]byte(q.control("count", now, a)), &sum); err != nil || sum.Pending != 1 || sum.Approved != 0 {
		t.Fatalf("unexpected count summary: %+v %v", sum, err)
	}
	q.control("approve "+id, now, a)
	if _, err := q.check("ops", "exec", execIn{Argv: []string{"example", "two"}}, now); err == nil {
		t.Fatal("argument substitution")
	}
	if _, err := q.check("other", "exec", args, now); err == nil {
		t.Fatal("client substitution")
	}
	if _, err := q.check("ops", "other", args, now); err == nil {
		t.Fatal("tool substitution")
	}
	var successes atomic.Int32
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			if _, err := q.check("ops", "exec", args, now); err == nil {
				successes.Add(1)
			}
		})
	}
	wg.Wait()
	if successes.Load() != 1 {
		t.Fatal(successes.Load())
	}
}

func TestApprovalExpiryRejectionRevokeAndPerClientCap(t *testing.T) {
	var q approvalQueue
	q.setTTL(30 * time.Second)
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	a := NewAuditor(auditPath, 1)
	now := time.Now()

	// Expiry respects configured TTL
	id, _ := q.check("a", "exec", "arg", now)
	q.control("approve "+id, now, a)
	id2, err := q.check("a", "exec", "arg", now.Add(30*time.Second))
	if err == nil || id == id2 {
		t.Fatal("expired ticket accepted")
	}

	// Rejection
	q.control("reject "+id2, now.Add(30*time.Second), a)
	if !strings.HasPrefix(q.control("approve "+id2, now.Add(30*time.Second), a), "error:") {
		t.Fatal("rejected ticket resurrected")
	}

	// Revoke an already-approved ticket before consumption
	id3, _ := q.check("a", "exec", "arg3", now)
	q.control("approve "+id3, now, a)
	if out := q.control("revoke "+id3, now, a); out != "revoke "+id3 {
		t.Fatalf("revoke failed: %q", out)
	}
	if _, err := q.check("a", "exec", "arg3", now); err == nil {
		t.Fatal("revoked ticket was still consumed")
	}

	// Audit log contains approval correlation ID
	rawAudit, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawAudit), `"approval":"`+id3+`"`) {
		t.Fatalf("audit log missing approval correlation ID %s:\n%s", id3, string(rawAudit))
	}

	// Per-client queue cap prevents one client from exhausting the queue
	var q2 approvalQueue
	for i := 0; i < maxPendingPerClient; i++ {
		if _, err := q2.check("flooder", "exec", i, now); err == nil {
			t.Fatal("expected pending error")
		}
	}
	if _, err := q2.check("flooder", "exec", 999, now); err == nil || !strings.Contains(err.Error(), "queue full for client") {
		t.Fatalf("expected per-client cap error, got %v", err)
	}
	// Another client can still enqueue
	if idOther, err := q2.check("other", "exec", 1, now); idOther == "" || err == nil {
		t.Fatalf("other client blocked by flooder: id=%q err=%v", idOther, err)
	}
}

func TestSensitiveRedaction(t *testing.T) {
	rawUCI := strings.Join([]string{
		"wireless.default_radio0=wifi-iface",
		"wireless.default_radio0.ssid='HomeWiFi'",
		"wireless.default_radio0.key='SuperSecretWiFiPass!'",
		"network.wg0.private_key='aabbccddeeff'",
		"network.wg0.public_key='safe-pub-key'",
		"uhttpd.main.password='admin123'",
	}, "\n")
	got := redactUCIShow(rawUCI)
	for _, leak := range []string{"SuperSecretWiFiPass!", "aabbccddeeff", "admin123"} {
		if strings.Contains(got, leak) {
			t.Fatalf("UCI redaction leaked %q:\n%s", leak, got)
		}
	}
	if !strings.Contains(got, "HomeWiFi") || !strings.Contains(got, "safe-pub-key") {
		t.Fatalf("UCI redaction over-redacted safe values:\n%s", got)
	}

	logLine := "auth failed bearer tok123456 password=mysecret ok"
	redactedLog := redactLogLine(logLine)
	if strings.Contains(redactedLog, "tok123456") || strings.Contains(redactedLog, "mysecret") {
		t.Fatalf("log redaction leaked secrets: %q", redactedLog)
	}
}
