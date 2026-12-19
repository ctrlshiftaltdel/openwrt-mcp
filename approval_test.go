package main

import (
	"encoding/json"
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
	for _, tool := range []string{"exec", "uci_get", "uci_apply", "uci_confirm", "wg_new_client", "ubus_call"} {
		if ok, _ := c.Authorise("observer", tool, []string{"network.interface.wan.down"}, now); ok {
			t.Fatal(tool)
		}
	}
	if ok, _ := c.Authorise("observer", "exec", []string{"reboot"}, now.Add(48*time.Hour)); ok {
		t.Fatal("expired profile resurrected earlier grant")
	}
}

func TestApprovalClassification(t *testing.T) {
	if !safeQuery("ubus_call", ubusCallIn{Object: "system", Method: "info"}) {
		t.Fatal("system.info should be available")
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
	for _, name := range []string{"exec", "uci_apply", "uci_confirm", "wg_new_client", "new_tool"} {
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

func TestApprovalExpiryAndRejection(t *testing.T) {
	var q approvalQueue
	a := NewAuditor(filepath.Join(t.TempDir(), "audit"), 1)
	now := time.Now()
	id, _ := q.check("a", "exec", "arg", now)
	q.control("approve "+id, now, a)
	id2, err := q.check("a", "exec", "arg", now.Add(approvalTTL))
	if err == nil || id == id2 {
		t.Fatal("expired ticket accepted")
	}
	q.control("reject "+id2, now.Add(approvalTTL), a)
	if !strings.HasPrefix(q.control("approve "+id2, now.Add(approvalTTL), a), "error:") {
		t.Fatal("rejected ticket resurrected")
	}
}
