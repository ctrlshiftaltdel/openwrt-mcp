package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type sequenceProber struct {
	mu      sync.Mutex
	results []ProbeResult
	calls   int
}

func (p *sequenceProber) Check(_ context.Context, _ []string, _ time.Duration) ProbeResult {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	if len(p.results) == 0 {
		return ProbeResult{OK: false, Err: "no scripted result"}
	}
	idx := p.calls - 1
	if idx >= len(p.results) {
		idx = len(p.results) - 1
	}
	return p.results[idx]
}

func (p *sequenceProber) Calls() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls
}

func newProbeTestServer(t *testing.T, prober Prober, cfgExtra string) (*Server, string, string) {
	t.Helper()
	stateDir := t.TempDir()
	cfgDir := t.TempDir()
	cfgFile := filepath.Join(stateDir, "openwrt-mcp.cfg")
	writeFile(t, cfgFile, "config server\n\toption audit '"+filepath.Join(stateDir, "audit.jsonl")+"'\n"+cfgExtra)
	writeFile(t, filepath.Join(cfgDir, "network"), "original-network\n")
	writeFile(t, filepath.Join(cfgDir, "system"), "original-system\n")
	s, err := NewServer(cfgFile, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	s.uciConfigDir = cfgDir
	s.prober = prober
	return s, stateDir, cfgDir
}

func waitForCondition(t *testing.T, timeout time.Duration, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("condition not met within %s", timeout)
}

func TestProbeConfigParsingAndValidation(t *testing.T) {
	if err := validateProbeTarget("baidu.com"); err != nil {
		t.Fatalf("expected bare hostname to be valid: %v", err)
	}
	if err := validateProbeTarget("127.0.0.1:443"); err != nil {
		t.Fatalf("expected IP:port to be valid: %v", err)
	}
	if err := validateProbeTarget("127.0.0.1:99999"); err == nil {
		t.Fatal("expected out-of-range port to fail")
	}
	if err := validateProbeTarget(""); err == nil {
		t.Fatal("expected empty target to fail")
	}

	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "openwrt-mcp")
	writeFile(t, cfgFile, `config server
	option rollback_probe '1'
	list rollback_probe_targets 'baidu.com'
	list rollback_probe_targets 'qq.com'
	list rollback_probe_configs 'network'
	list rollback_probe_configs 'firewall'
	option rollback_probe_grace '10'
	option rollback_probe_interval '4'
	option rollback_probe_timeout '2'
	option rollback_probe_retries '4'
`)
	cfg, err := LoadConfig(cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	p := cfg.RollbackProbe
	if !p.Enabled {
		t.Fatal("expected rollback_probe enabled")
	}
	if strings.Join(p.Targets, ",") != "baidu.com,qq.com" {
		t.Fatalf("unexpected targets: %v", p.Targets)
	}
	if strings.Join(p.Configs, ",") != "network,firewall" {
		t.Fatalf("unexpected configs: %v", p.Configs)
	}
	if p.Grace != 10*time.Second || p.Interval != 4*time.Second || p.Timeout != 2*time.Second || p.Retries != 4 {
		t.Fatalf("unexpected probe timings: %+v", p)
	}
	if !p.MatchesConfigs([]string{"network"}) {
		t.Fatal("expected network to match")
	}
	if p.MatchesConfigs([]string{"system"}) {
		t.Fatal("expected system not to match")
	}
}

func TestDefaultProberTCPAndHTTP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	res := (defaultProber{}).Check(context.Background(), []string{ln.Addr().String()}, 2*time.Second)
	if !res.OK || res.Target != ln.Addr().String() {
		t.Fatalf("expected TCP probe success, got %+v", res)
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer ts.Close()

	resHTTP := (defaultProber{}).Check(context.Background(), []string{ts.URL}, 2*time.Second)
	if !resHTTP.OK || resHTTP.Target != ts.URL {
		t.Fatalf("expected HTTP probe success, got %+v", resHTTP)
	}
}

func TestUCIProbePassBlocksPrematureConfirmThenAllows(t *testing.T) {
	prober := &sequenceProber{
		results: []ProbeResult{
			{OK: true, Target: "baidu.com", Latency: 15 * time.Millisecond}, // baseline
			{OK: true, Target: "qq.com", Latency: 20 * time.Millisecond},    // post-reload
		},
	}
	s, _, cfgDir := newProbeTestServer(t, prober, "\toption rollback_probe '1'\n\toption rollback_probe_grace '150ms'\n\toption rollback_probe_interval '2'\n\toption rollback_probe_retries '2'\n")
	// Set fast grace directly so test finishes in <300ms while exercising checking gate.
	s.mu.Lock()
	s.config.RollbackProbe.Grace = 120 * time.Millisecond
	s.config.RollbackProbe.Interval = 50 * time.Millisecond
	s.mu.Unlock()

	logFile := filepath.Join(t.TempDir(), "ops.log")
	installFakeUCIBin(t, cfgDir, logFile, "", "", false)

	out, _, err := s.uciApply(context.Background(), "ops", "appr-pass", uciApplyIn{
		Changes: []UCIChange{{Config: "network", Section: "wan", Option: "proto", Value: "dhcp"}},
		Timeout: 60,
	})
	if err != nil {
		t.Fatalf("uciApply: %v", err)
	}
	if !strings.Contains(out, "WAN GUARD ACTIVE") {
		t.Fatalf("expected WAN GUARD ACTIVE in output: %s", out)
	}

	s.mu.RLock()
	var tok string
	for k := range s.pending {
		tok = k
	}
	s.mu.RUnlock()

	// Premature confirm while probe is still checking must be rejected.
	if _, _, err := s.uciConfirm(context.Background(), "ops", tok); err == nil || !strings.Contains(err.Error(), "still in progress") {
		t.Fatalf("expected premature confirm rejection, got: %v", err)
	}

	// Wait until probe passes; change must NOT auto-confirm.
	waitForCondition(t, 2*time.Second, func() bool {
		s.mu.RLock()
		defer s.mu.RUnlock()
		p, ok := s.pending[tok]
		return ok && p.ProbeStatus == probeStatusPassed
	})

	// Explicit confirm now succeeds.
	if _, _, err := s.uciConfirm(context.Background(), "ops", tok); err != nil {
		t.Fatalf("uciConfirm after probe pass failed: %v", err)
	}
	if !strings.Contains(readFile(t, filepath.Join(cfgDir, "network")), "dhcp") {
		t.Fatal("expected confirmed change to persist")
	}
}

func TestUCIProbeOutageTriggersEarlyRollback(t *testing.T) {
	prober := &sequenceProber{
		results: []ProbeResult{
			{OK: true, Target: "baidu.com", Latency: 10 * time.Millisecond}, // baseline online
			{OK: false, Err: "dial timeout"},                                // attempt 1
			{OK: false, Err: "dial timeout"},                                // attempt 2
			{OK: false, Err: "dial timeout"},                                // attempt 3 -> rollback
		},
	}
	s, stateDir, cfgDir := newProbeTestServer(t, prober, "\toption rollback_probe '1'\n")
	s.mu.Lock()
	s.config.RollbackProbe.Grace = 20 * time.Millisecond
	s.config.RollbackProbe.Interval = 20 * time.Millisecond
	s.config.RollbackProbe.Retries = 3
	s.mu.Unlock()

	logFile := filepath.Join(t.TempDir(), "ops.log")
	installFakeUCIBin(t, cfgDir, logFile, "", "", false)

	_, _, err := s.uciApply(context.Background(), "ops", "appr-outage", uciApplyIn{
		Changes: []UCIChange{{Config: "network", Section: "wan", Option: "proto", Value: "broken"}},
		Timeout: 120, // long dead-man's timer; probe must roll back far earlier
	})
	if err != nil {
		t.Fatalf("uciApply: %v", err)
	}

	waitForCondition(t, 2*time.Second, func() bool {
		s.mu.RLock()
		defer s.mu.RUnlock()
		return len(s.pending) == 0
	})

	if got := readFile(t, filepath.Join(cfgDir, "network")); got != "original-network\n" {
		t.Fatalf("expected early rollback to restore network, got: %q", got)
	}
	auditRaw, err := os.ReadFile(filepath.Join(stateDir, "audit.jsonl"))
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if !strings.Contains(string(auditRaw), "connectivity_lost") {
		t.Fatalf("expected connectivity_lost in audit log, got:\n%s", string(auditRaw))
	}
}

func TestUCIProbeTransientFailureThenRecoverDoesNotRollback(t *testing.T) {
	prober := &sequenceProber{
		results: []ProbeResult{
			{OK: true, Target: "baidu.com", Latency: 10 * time.Millisecond},  // baseline
			{OK: false, Err: "pppoe redialing"},                              // attempt 1
			{OK: false, Err: "pppoe redialing"},                              // attempt 2
			{OK: true, Target: "douyin.com", Latency: 25 * time.Millisecond}, // attempt 3 recovers
		},
	}
	s, _, cfgDir := newProbeTestServer(t, prober, "\toption rollback_probe '1'\n")
	s.mu.Lock()
	s.config.RollbackProbe.Grace = 20 * time.Millisecond
	s.config.RollbackProbe.Interval = 20 * time.Millisecond
	s.config.RollbackProbe.Retries = 3
	s.mu.Unlock()

	logFile := filepath.Join(t.TempDir(), "ops.log")
	installFakeUCIBin(t, cfgDir, logFile, "", "", false)

	_, _, err := s.uciApply(context.Background(), "ops", "appr-flaky", uciApplyIn{
		Changes: []UCIChange{{Config: "network", Section: "wan", Option: "mtu", Value: "1492"}},
		Timeout: 60,
	})
	if err != nil {
		t.Fatalf("uciApply: %v", err)
	}

	s.mu.RLock()
	var tok string
	for k := range s.pending {
		tok = k
	}
	s.mu.RUnlock()

	waitForCondition(t, 2*time.Second, func() bool {
		s.mu.RLock()
		defer s.mu.RUnlock()
		p, ok := s.pending[tok]
		return ok && p.ProbeStatus == probeStatusPassed
	})
	if _, _, err := s.uciConfirm(context.Background(), "ops", tok); err != nil {
		t.Fatalf("uciConfirm after transient recovery failed: %v", err)
	}
}

func TestUCIProbeSkippedWhenBaselineAlreadyOffline(t *testing.T) {
	prober := &sequenceProber{
		results: []ProbeResult{
			{OK: false, Err: "network unreachable"}, // baseline already offline
		},
	}
	s, _, cfgDir := newProbeTestServer(t, prober, "\toption rollback_probe '1'\n")
	logFile := filepath.Join(t.TempDir(), "ops.log")
	installFakeUCIBin(t, cfgDir, logFile, "", "", false)

	out, _, err := s.uciApply(context.Background(), "ops", "appr-offline", uciApplyIn{
		Changes: []UCIChange{{Config: "network", Section: "wan", Option: "proto", Value: "pppoe"}},
		Timeout: 60,
	})
	if err != nil {
		t.Fatalf("uciApply: %v", err)
	}
	if !strings.Contains(out, "WAN GUARD SKIPPED") {
		t.Fatalf("expected WAN GUARD SKIPPED notice, got: %s", out)
	}

	s.mu.RLock()
	var tok string
	for k := range s.pending {
		tok = k
	}
	s.mu.RUnlock()

	// Must allow immediate confirm so operator can repair an already-offline router.
	if _, _, err := s.uciConfirm(context.Background(), "ops", tok); err != nil {
		t.Fatalf("uciConfirm should succeed when baseline was offline: %v", err)
	}
	if prober.Calls() != 1 {
		t.Fatalf("expected only baseline probe call, got %d", prober.Calls())
	}
}

func TestUCIProbeIgnoredForNonNetworkConfig(t *testing.T) {
	prober := &sequenceProber{
		results: []ProbeResult{{OK: false, Err: "should not be called"}},
	}
	s, _, cfgDir := newProbeTestServer(t, prober, "\toption rollback_probe '1'\n")
	logFile := filepath.Join(t.TempDir(), "ops.log")
	installFakeUCIBin(t, cfgDir, logFile, "", "", false)

	_, _, err := s.uciApply(context.Background(), "ops", "appr-sys", uciApplyIn{
		Changes: []UCIChange{{Config: "system", Section: "@system[0]", Option: "hostname", Value: "openwrt-main"}},
		Timeout: 60,
	})
	if err != nil {
		t.Fatalf("uciApply: %v", err)
	}
	if prober.Calls() != 0 {
		t.Fatalf("expected 0 probe calls for system config, got %d", prober.Calls())
	}

	s.mu.RLock()
	var tok string
	for k := range s.pending {
		tok = k
	}
	s.mu.RUnlock()
	if _, _, err := s.uciConfirm(context.Background(), "ops", tok); err != nil {
		t.Fatalf("uciConfirm: %v", err)
	}
}
