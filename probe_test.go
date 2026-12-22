package main

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"log"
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

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type sequenceProber struct {
	mu      sync.Mutex
	results []ProbeResult
	calls   int
	onCall  func(call int)
}

func (p *sequenceProber) Check(_ context.Context, _ []string, _ time.Duration) ProbeResult {
	p.mu.Lock()
	p.calls++
	call := p.calls
	hook := p.onCall
	var res ProbeResult
	if len(p.results) == 0 {
		res = ProbeResult{OK: false, Err: "no scripted result"}
	} else {
		idx := call - 1
		if idx >= len(p.results) {
			idx = len(p.results) - 1
		}
		res = p.results[idx]
	}
	p.mu.Unlock()
	if hook != nil {
		hook(call)
	}
	return res
}

func (p *sequenceProber) Calls() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls
}

func withFastProbeFloor(t *testing.T) {
	t.Helper()
	origGrace := minEffectiveProbeGrace
	origReserve := probeConfirmReserve
	origSlack := probeScheduleSlack
	origSettle := reloadSettleDelay
	origPoll := reloadPollInterval
	minEffectiveProbeGrace = 0
	probeConfirmReserve = 0
	probeScheduleSlack = 0
	reloadSettleDelay = 30 * time.Millisecond
	reloadPollInterval = 10 * time.Millisecond
	t.Cleanup(func() {
		minEffectiveProbeGrace = origGrace
		probeConfirmReserve = origReserve
		probeScheduleSlack = origSlack
		reloadSettleDelay = origSettle
		reloadPollInterval = origPoll
	})
}

func md5HexString(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

func newProbeTestServer(t *testing.T, prober Prober, cfgExtra string) (*Server, string, string) {
	t.Helper()
	stateDir := t.TempDir()
	cfgDir := t.TempDir()
	cfgFile := filepath.Join(stateDir, "openwrt-mcp.cfg")
	writeFile(t, cfgFile, "config server\n\toption audit '"+filepath.Join(stateDir, "audit.jsonl")+"'\n"+cfgExtra)
	writeFile(t, filepath.Join(cfgDir, "network"), "original-network\n")
	writeFile(t, filepath.Join(cfgDir, "system"), "original-system\n")
	md5File := filepath.Join(stateDir, "config.md5")
	writeFile(t, md5File,
		md5HexString("original-network\n")+"  /var/run/config.check/network\n"+
			md5HexString("original-system\n")+"  /var/run/config.check/system\n")
	t.Setenv("OPENWRT_MCP_TEST_MD5FILE", md5File)
	s, err := NewServer(cfgFile, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	s.uciConfigDir = cfgDir
	s.configMD5Path = md5File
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

// waitForRollbackAudit waits until rollback has cleared pending AND recorded
// the expected transaction audit event in audit.jsonl (avoiding races between
// delete(s.pending, token) and s.audit.Record inside rollback).
func waitForRollbackAudit(t *testing.T, s *Server, stateDir, approvalID, substr string, timeout time.Duration) string {
	t.Helper()
	var got string
	waitForCondition(t, timeout, func() bool {
		s.mu.RLock()
		pending := len(s.pending)
		s.mu.RUnlock()
		if pending != 0 {
			return false
		}
		raw, err := os.ReadFile(filepath.Join(stateDir, "audit.jsonl"))
		if err != nil {
			return false
		}
		text := string(raw)
		if approvalID != "" && !strings.Contains(text, approvalID) {
			return false
		}
		if substr != "" && !strings.Contains(text, substr) {
			return false
		}
		got = text
		return true
	})
	return got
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
	// Credentials (userinfo) must be rejected in both URL and bare formats.
	if err := validateProbeTarget("https" + "://alice:secret@127.0.0.1:443/check"); err == nil {
		t.Fatal("expected URL with userinfo to be rejected")
	}
	if err := validateProbeTarget("alice:secret@127.0.0.1:443"); err == nil {
		t.Fatal("expected bare target with @ credentials to be rejected")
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

func TestPlanProbeScheduleBudgetAndReloadFloor(t *testing.T) {
	cfg := defaultProbeConfig() // grace=15s, interval=5s, timeout=3s, retries=3, confirmReserve=5s, slack=1s

	// Windows < grace(15s) + probe(3s) + confirmReserve(5s) + slack(1s) = 24s must be rejected.
	for _, short := range []time.Duration{3 * time.Second, 18 * time.Second, 23 * time.Second} {
		if _, _, _, _, err := planProbeSchedule(cfg, short); err == nil {
			t.Fatalf("expected timeout %s to be rejected as too short", short)
		}
	}
	// 24s minimum window fits 1 retry with 1s scheduling slack.
	if _, _, _, retries24, err := planProbeSchedule(cfg, 24*time.Second); err != nil || retries24 != 1 {
		t.Fatalf("expected 24s minimum window to fit 1 retry, got retries=%d err=%v", retries24, err)
	}

	// 30s window: budget=24s -> 1 retry needs 18s (fits), 2 retries need 15+6+5=26s (exceeds).
	grace, interval, pto, retries, err := planProbeSchedule(cfg, 30*time.Second)
	if err != nil {
		t.Fatalf("30s window should fit 1 retry: %v", err)
	}
	if grace != 15*time.Second || interval != 5*time.Second || pto != 3*time.Second || retries != 1 {
		t.Fatalf("unexpected 30s schedule: grace=%s interval=%s timeout=%s retries=%d", grace, interval, pto, retries)
	}

	// 40s window: budget=34s -> 3 retries need 15 + 3*3 + 2*5 = 34s (exact fit with 1s slack).
	_, _, _, retries40, err := planProbeSchedule(cfg, 40*time.Second)
	if err != nil || retries40 != 3 {
		t.Fatalf("expected 40s window to fit 3 retries, got retries=%d err=%v", retries40, err)
	}

	// 90s default window: fits all 3 retries with full grace.
	grace90, _, _, retries90, err := planProbeSchedule(cfg, 90*time.Second)
	if err != nil || grace90 != 15*time.Second || retries90 != 3 {
		t.Fatalf("expected 90s window to fit 3 retries with 15s grace, got grace=%s retries=%d err=%v", grace90, retries90, err)
	}

	// Even if cfg.Grace is 0, production floor keeps grace >= 5s (> rpcd 2s + procd 1s trigger delay).
	// With probeTimeout=1s, confirmReserve=5s, slack=1s: 11s is rejected, 12s fits 1 retry.
	zeroGrace := cfg
	zeroGrace.Grace = 0
	zeroGrace.Timeout = 1 * time.Second
	if _, _, _, _, err := planProbeSchedule(zeroGrace, 11*time.Second); err == nil {
		t.Fatal("expected 11s window to be rejected under 5s reload grace floor + 1s slack")
	}
	g, _, _, retries12, err := planProbeSchedule(zeroGrace, 12*time.Second)
	if err != nil || g < 5*time.Second || retries12 != 1 {
		t.Fatalf("expected 12s minimum window with grace >= 5s and 1 retry, got grace=%s retries=%d err=%v", g, retries12, err)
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

	resHTTP := (defaultProber{}).Check(context.Background(), []string{ts.URL + "/check?token=SECRET_Q_TOKEN"}, 2*time.Second)
	if !resHTTP.OK {
		t.Fatalf("expected HTTP probe success, got %+v", resHTTP)
	}
	if strings.Contains(resHTTP.Target, "SECRET_Q_TOKEN") {
		t.Fatalf("probe result leaked query token: %q", resHTTP.Target)
	}
}

func TestUCIProbeNeverLeaksTargetSecretsAcrossOutputs(t *testing.T) {
	withFastProbeFloor(t)

	const secretToken = "TOPSECRET_PROBE_TOKEN_98765"
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer ts.Close()
	targetWithSecret := ts.URL + "/health?token=" + secretToken

	// Capture service logs safely across concurrent watchdog/rollback goroutines.
	logBuf := &syncBuffer{}
	origOut := log.Writer()
	log.SetOutput(logBuf)
	t.Cleanup(func() { log.SetOutput(origOut) })

	// 1. Success + premature confirm path with real HTTP target carrying query token.
	s, stateDir, cfgDir := newProbeTestServer(t, defaultProber{}, "\toption rollback_probe '1'\n")
	s.mu.Lock()
	s.config.RollbackProbe.Targets = []string{targetWithSecret}
	s.config.RollbackProbe.Grace = 120 * time.Millisecond
	s.config.RollbackProbe.Interval = 30 * time.Millisecond
	s.config.RollbackProbe.Timeout = 1 * time.Second
	s.config.RollbackProbe.Retries = 2
	s.mu.Unlock()

	logFile := filepath.Join(t.TempDir(), "ops.log")
	installFakeUCIBin(t, cfgDir, logFile, "", "", false)

	applyOut, _, err := s.uciApply(context.Background(), "ops", "appr-sec-ok", uciApplyIn{
		Changes: []UCIChange{{Config: "network", Section: "wan", Option: "proto", Value: "dhcp"}},
		Timeout: 60,
	})
	if err != nil {
		t.Fatalf("uciApply: %v", err)
	}
	if strings.Contains(applyOut, secretToken) {
		t.Fatalf("uci_apply response leaked secret token:\n%s", applyOut)
	}

	s.mu.RLock()
	var tok string
	for k := range s.pending {
		tok = k
	}
	s.mu.RUnlock()

	// Premature confirm error must not leak token.
	if _, _, err := s.uciConfirm(context.Background(), "ops", tok); err == nil {
		t.Fatal("expected premature confirm error")
	} else if strings.Contains(err.Error(), secretToken) {
		t.Fatalf("premature uci_confirm error leaked secret token: %v", err)
	}

	// Non-compact status report must not leak token.
	rbJSON, _ := json.Marshal(readRollbackReport(stateDir, time.Now()))
	if strings.Contains(string(rbJSON), secretToken) {
		t.Fatalf("status rollback JSON leaked secret token: %s", string(rbJSON))
	}

	waitForCondition(t, 2*time.Second, func() bool {
		s.mu.RLock()
		defer s.mu.RUnlock()
		p, ok := s.pending[tok]
		return ok && p.ProbeStatus == probeStatusPassed
	})
	rbJSONPassed, _ := json.Marshal(readRollbackReport(stateDir, time.Now()))
	if strings.Contains(string(rbJSONPassed), secretToken) {
		t.Fatalf("passed status rollback JSON leaked secret token: %s", string(rbJSONPassed))
	}
	if _, _, err := s.uciConfirm(context.Background(), "ops", tok); err != nil {
		t.Fatalf("uciConfirm: %v", err)
	}

	// 2. Failure -> early rollback path: close server after baseline so post-reload fails.
	failTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	failTarget := failTS.URL + "/check?token=" + secretToken
	s2, stateDir2, cfgDir2 := newProbeTestServer(t, defaultProber{}, "\toption rollback_probe '1'\n")
	s2.mu.Lock()
	s2.config.RollbackProbe.Targets = []string{failTarget}
	s2.config.RollbackProbe.Grace = 80 * time.Millisecond
	s2.config.RollbackProbe.Interval = 20 * time.Millisecond
	s2.config.RollbackProbe.Timeout = 200 * time.Millisecond
	s2.config.RollbackProbe.Retries = 2
	s2.mu.Unlock()
	installFakeUCIBin(t, cfgDir2, logFile, "", "", false)

	applyOut2, _, err := s2.uciApply(context.Background(), "ops", "appr-sec-fail", uciApplyIn{
		Changes: []UCIChange{{Config: "network", Section: "wan", Option: "proto", Value: "broken"}},
		Timeout: 60,
	})
	if err != nil {
		t.Fatalf("uciApply failure path: %v", err)
	}
	failTS.Close() // simulate WAN going down right after apply
	if strings.Contains(applyOut2, secretToken) {
		t.Fatalf("uci_apply failure-path response leaked secret token:\n%s", applyOut2)
	}

	waitForRollbackAudit(t, s2, stateDir2, "appr-sec-fail", "connectivity_lost", 3*time.Second)

	if strings.Contains(logBuf.String(), secretToken) {
		t.Fatalf("service log leaked secret token:\n%s", logBuf.String())
	}
	for _, stDir := range []string{stateDir, stateDir2} {
		if raw, err := os.ReadFile(filepath.Join(stDir, "audit.jsonl")); err == nil && strings.Contains(string(raw), secretToken) {
			t.Fatalf("audit log leaked secret token:\n%s", string(raw))
		}
	}
}

func TestUCIReloadFailureRestoresConfigsAndBlocksConfirm(t *testing.T) {
	withFastProbeFloor(t)

	prober := &sequenceProber{
		results: []ProbeResult{
			{OK: true, Target: "baidu.com", Latency: 10 * time.Millisecond},
			{OK: true, Target: "baidu.com", Latency: 10 * time.Millisecond},
		},
	}
	s, _, cfgDir := newProbeTestServer(t, prober, "\toption rollback_probe '1'\n")
	logFile := filepath.Join(t.TempDir(), "ops.log")
	// failOnReload=true: ubus call uci reload_config exits 1.
	installFakeUCIBin(t, cfgDir, logFile, "", "", true)

	_, _, err := s.uciApply(context.Background(), "ops", "appr-reload-fail", uciApplyIn{
		Changes: []UCIChange{{Config: "network", Section: "wan", Option: "proto", Value: "static"}},
		Timeout: 60,
	})
	if err == nil || !strings.Contains(err.Error(), "reload_config failed") {
		t.Fatalf("expected reload_config failure error, got: %v", err)
	}
	// Config must be restored and no pending confirmation left open.
	if got := readFile(t, filepath.Join(cfgDir, "network")); got != "original-network\n" {
		t.Fatalf("network was not restored after reload_config failure: %q", got)
	}
	s.mu.RLock()
	pendingCount := len(s.pending)
	s.mu.RUnlock()
	if pendingCount != 0 {
		t.Fatalf("expected 0 pending applies after reload_config rollback, got %d", pendingCount)
	}
}

func TestUCIShortTimeoutRejectedBeforeMutatingUCI(t *testing.T) {
	// Keep production reload grace floor (3s) and confirm reserve (5s) active!
	prober := &sequenceProber{
		results: []ProbeResult{{OK: true, Target: "baidu.com", Latency: 10 * time.Millisecond}},
	}
	s, _, cfgDir := newProbeTestServer(t, prober, "\toption rollback_probe '1'\n")
	logFile := filepath.Join(t.TempDir(), "ops.log")
	installFakeUCIBin(t, cfgDir, logFile, "", "", false)

	// timeout=3s with default 15s grace must be rejected upfront without touching network config.
	_, _, err := s.uciApply(context.Background(), "ops", "appr-short", uciApplyIn{
		Changes: []UCIChange{{Config: "network", Section: "wan", Option: "proto", Value: "broken"}},
		Timeout: 3,
	})
	if err == nil || !strings.Contains(err.Error(), "too short") {
		t.Fatalf("expected short-timeout rejection, got: %v", err)
	}
	if got := readFile(t, filepath.Join(cfgDir, "network")); got != "original-network\n" {
		t.Fatalf("network should not have been modified on rejected short timeout: %q", got)
	}
	if prober.Calls() != 0 {
		t.Fatalf("expected 0 probe calls when timeout is rejected upfront, got %d", prober.Calls())
	}
}

type stateProber struct {
	fn func() ProbeResult
}

func (p stateProber) Check(_ context.Context, _ []string, _ time.Duration) ProbeResult {
	return p.fn()
}

func TestUCIReloadCancelStillRestoresAndAllowsNextApply(t *testing.T) {
	withFastProbeFloor(t)

	logBuf := &syncBuffer{}
	origOut := log.Writer()
	log.SetOutput(logBuf)
	t.Cleanup(func() { log.SetOutput(origOut) })

	prober := &sequenceProber{
		results: []ProbeResult{{OK: true, Target: "baidu.com", Latency: 5 * time.Millisecond}},
	}
	s, stateDir, cfgDir := newProbeTestServer(t, prober, "\toption rollback_probe '1'\n")
	logFile := filepath.Join(t.TempDir(), "ops.log")
	installFakeUCIBin(t, cfgDir, logFile, "", "", false)

	// Override ubus so the FIRST reload_config writes a marker and blocks until canceled,
	// while subsequent reload_config calls succeed immediately.
	marker := filepath.Join(t.TempDir(), "reload_started")
	firstFlag := filepath.Join(t.TempDir(), "first_reload_done")
	binDir := t.TempDir()
	ubusScript := `#!/bin/sh
if [ "$1" = "call" ] && [ "$2" = "uci" ] && [ "$3" = "reload_config" ]; then
  if [ ! -f "` + firstFlag + `" ]; then
    touch "` + firstFlag + `"
    touch "` + marker + `"
    sleep 5
    exit 0
  fi
fi
echo '{}'
`
	if err := os.WriteFile(filepath.Join(binDir, "ubus"), []byte(ubusScript), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		_, _, err := s.uciApply(ctx, "ops", "appr-cancel", uciApplyIn{
			Changes: []UCIChange{{Config: "network", Section: "wan", Option: "proto", Value: "broken"}},
			Timeout: 60,
		})
		errCh <- err
	}()

	waitForCondition(t, 2*time.Second, func() bool {
		_, err := os.Stat(marker)
		return err == nil
	})
	// Capture the active token before canceling so we can also assert zero token leakage.
	s.mu.RLock()
	var tok string
	for k := range s.pending {
		tok = k
	}
	s.mu.RUnlock()

	cancel()
	err := <-errCh
	if err == nil || !strings.Contains(err.Error(), "reload_config failed") {
		t.Fatalf("expected reload_config failure on cancel, got: %v", err)
	}
	if tok != "" {
		if strings.Contains(err.Error(), tok) {
			t.Fatalf("cancel error leaked token: %v", err)
		}
		if strings.Contains(logBuf.String(), tok) {
			t.Fatalf("service log leaked token on cancel")
		}
	}
	// Original config must be restored, pending cleared, and next apply permitted.
	if got := readFile(t, filepath.Join(cfgDir, "network")); got != "original-network\n" {
		t.Fatalf("network was not restored after canceled reload: %q", got)
	}
	if _, statErr := os.Stat(filepath.Join(stateDir, "pending.json")); !os.IsNotExist(statErr) {
		t.Fatalf("pending.json should be cleaned up after restore")
	}
	s.mu.Lock()
	s.config.RollbackProbe.Grace = 20 * time.Millisecond
	s.config.RollbackProbe.Interval = 20 * time.Millisecond
	s.mu.Unlock()
	if _, _, err := s.uciApply(context.Background(), "ops", "appr-next", uciApplyIn{
		Changes: []UCIChange{{Config: "network", Section: "wan", Option: "mtu", Value: "1492"}},
		Timeout: 60,
	}); err != nil {
		t.Fatalf("subsequent uciApply should succeed after canceled reload restore: %v", err)
	}
	// Simulate reload_config updating config.md5 for the second apply.
	writeFile(t, s.configMD5Path, md5HexString(readFile(t, filepath.Join(cfgDir, "network")))+"  /var/run/config.check/network\n")
	s.mu.RLock()
	var nextTok string
	for k := range s.pending {
		nextTok = k
	}
	s.mu.RUnlock()
	waitForCondition(t, 2*time.Second, func() bool {
		s.mu.RLock()
		defer s.mu.RUnlock()
		p, ok := s.pending[nextTok]
		return ok && p.ProbeStatus == probeStatusPassed
	})
	if _, _, err := s.uciConfirm(context.Background(), "ops", nextTok); err != nil {
		t.Fatalf("confirm subsequent uciApply: %v", err)
	}
}

func TestUCIRestoreFailureNeverLeaksRollbackToken(t *testing.T) {
	withFastProbeFloor(t)

	logBuf := &syncBuffer{}
	origOut := log.Writer()
	log.SetOutput(logBuf)
	t.Cleanup(func() { log.SetOutput(origOut) })

	prober := &sequenceProber{
		results: []ProbeResult{{OK: true, Target: "baidu.com", Latency: 5 * time.Millisecond}},
	}
	s, stateDir, cfgDir := newProbeTestServer(t, prober, "\toption rollback_probe '1'\n")
	logFile := filepath.Join(t.TempDir(), "ops.log")
	installFakeUCIBin(t, cfgDir, logFile, "", "", false)

	// Stub ubus removes snapshot files before failing reload_config so restoreSnapshot fails.
	binDir := t.TempDir()
	ubusScript := `#!/bin/sh
if [ "$1" = "call" ] && [ "$2" = "uci" ] && [ "$3" = "reload_config" ]; then
  rm -f "` + filepath.Join(stateDir, "snapshots") + `"/*.tar.gz
  exit 1
fi
echo '{}'
`
	if err := os.WriteFile(filepath.Join(binDir, "ubus"), []byte(ubusScript), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	_, _, applyErr := s.uciApply(context.Background(), "ops", "appr-missing-snap", uciApplyIn{
		Changes: []UCIChange{{Config: "network", Section: "wan", Option: "proto", Value: "broken"}},
		Timeout: 60,
	})
	if applyErr == nil {
		t.Fatal("expected reload_config + restore failure")
	}

	// Read the actual generated token from pending.json on disk.
	rawPending, err := os.ReadFile(filepath.Join(stateDir, "pending.json"))
	if err != nil {
		t.Fatalf("expected pending.json preserved on restore failure: %v", err)
	}
	var pendingList []*pendingApply
	if err := json.Unmarshal(rawPending, &pendingList); err != nil || len(pendingList) != 1 {
		t.Fatalf("unexpected pending.json: %s", string(rawPending))
	}
	tok := pendingList[0].Token
	if strings.Contains(pendingList[0].Snapshot, tok) {
		t.Fatalf("snapshot path must not embed confirm token: %s", pendingList[0].Snapshot)
	}
	if strings.Contains(applyErr.Error(), tok) {
		t.Fatalf("uci_apply error leaked token: %v", applyErr)
	}
	if _, _, confirmErr := s.uciConfirm(context.Background(), "ops", tok); confirmErr == nil || strings.Contains(confirmErr.Error(), tok) {
		t.Fatalf("uci_confirm error missing or leaked token: %v", confirmErr)
	}
	rbJSON, _ := json.Marshal(readRollbackReport(stateDir, time.Now()))
	if strings.Contains(string(rbJSON), tok) {
		t.Fatalf("status --json rollback object leaked token: %s", string(rbJSON))
	}
	if strings.Contains(logBuf.String(), tok) {
		t.Fatalf("service log leaked token:\n%s", logBuf.String())
	}
	if auditRaw, err := os.ReadFile(filepath.Join(stateDir, "audit.jsonl")); err == nil && strings.Contains(string(auditRaw), tok) {
		t.Fatalf("audit log leaked token:\n%s", string(auditRaw))
	}

	// Also verify legacy snapshot filename containing the token is scrubbed during startup recovery.
	legacyState := t.TempDir()
	const legacyTok = "LEGACY_SECRET_ROLLBACK_TOKEN_XYZ123"
	legacySnap := filepath.Join(legacyState, "snapshots", "openwrt-mcp-rollback-"+legacyTok+".tar.gz")
	_ = os.MkdirAll(filepath.Dir(legacySnap), 0o700)
	writeFile(t, legacySnap, "corrupt-tar-bytes")
	writeFile(t, filepath.Join(legacyState, "pending.json"), `[{"token":"`+legacyTok+`","snapshot":"`+legacySnap+`","deadline":"2099-01-01T00:00:00Z","configs":["network"]}]`)
	s2 := &Server{
		statePath:    legacyState,
		uciConfigDir: filepath.Join(legacyState, "missing-cfg-dir"),
		audit:        NewAuditor(filepath.Join(legacyState, "audit.jsonl"), 1),
		pending:      map[string]*pendingApply{},
	}
	s2.recoverPending()
	rbLegacy, _ := json.Marshal(readRollbackReport(legacyState, time.Now()))
	if strings.Contains(string(rbLegacy), legacyTok) {
		t.Fatalf("legacy startup recovery status leaked token: %s", string(rbLegacy))
	}
	if strings.Contains(logBuf.String(), legacyTok) {
		t.Fatalf("legacy startup recovery log leaked token")
	}
	if auditRaw, err := os.ReadFile(filepath.Join(legacyState, "audit.jsonl")); err == nil && strings.Contains(string(auditRaw), legacyTok) {
		t.Fatalf("legacy startup recovery audit leaked token")
	}
}

func TestUCIDelayedReloadWaitUntilEffectiveBrokenAndHealthy(t *testing.T) {
	const (
		rawOldUCI  = "config interface 'wan'\n\toption proto 'static'\n"
		showOldUCI = "network.wan=interface\nnetwork.wan.proto='static'\n"
		showNewUCI = "network.wan=interface\nnetwork.wan.proto='dhcp'\n"
	)
	for _, tc := range []struct {
		name       string
		breakAfter bool
	}{
		{name: "broken_after_late_reload_rolls_back", breakAfter: true},
		{name: "healthy_after_late_reload_confirms", breakAfter: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withFastProbeFloor(t)

			var mu sync.Mutex
			effective := false
			prober := stateProber{
				fn: func() ProbeResult {
					mu.Lock()
					isEff := effective
					mu.Unlock()
					if isEff && tc.breakAfter {
						return ProbeResult{OK: false, Err: "timeout"}
					}
					return ProbeResult{OK: true, Target: "baidu.com", Latency: 5 * time.Millisecond}
				},
			}
			s, _, cfgDir := newProbeTestServer(t, prober, "\toption rollback_probe '1'\n")
			// Use real UCI syntax in /etc/config/network while `uci show network` emits
			// canonical key=value lines (matching OpenWrt's /sbin/reload_config input)
			// plus stderr noise that must NOT affect the MD5 digest.
			writeFile(t, filepath.Join(cfgDir, "network"), rawOldUCI)
			md5File := filepath.Join(t.TempDir(), "config.md5")
			writeFile(t, md5File, md5HexString(showOldUCI)+"  /var/run/config.check/network\n")
			s.configMD5Path = md5File
			t.Setenv("OPENWRT_MCP_TEST_MD5FILE", "")

			s.mu.Lock()
			s.config.RollbackProbe.Grace = 60 * time.Millisecond
			s.config.RollbackProbe.Interval = 20 * time.Millisecond
			s.config.RollbackProbe.Retries = 2
			s.mu.Unlock()

			logFile := filepath.Join(t.TempDir(), "ops.log")
			installFakeUCIBin(t, cfgDir, logFile, "", "", false)

			// Override uci & ubus: uci show emits canonical OpenWrt format (different from
			// raw /etc/config/network) + stderr warning; ubus does NOT auto-update config.md5.
			reloadMarker := filepath.Join(t.TempDir(), "reload_called")
			binDir := t.TempDir()
			uciScript := `#!/bin/sh
set -eu
CFGDIR="` + cfgDir + `"
cmd="$1"; shift
case "$cmd" in
  changes)
    for f in "$CFGDIR"/.staged_*; do [ -f "$f" ] && cat "$f"; done
    exit 0
    ;;
  set)
    key="${1%%=*}"; cfg="${key%%.*}"
    echo "$1" >> "$CFGDIR/.staged_$cfg"
    ;;
  revert)
    rm -f "$CFGDIR/.staged_$1"
    ;;
  commit)
    if [ -f "$CFGDIR/.staged_$1" ]; then
      cat "$CFGDIR/.staged_$1" >> "$CFGDIR/$1"
      rm -f "$CFGDIR/.staged_$1"
    fi
    ;;
  show)
    echo "uci: benign stderr warning" >&2
    if grep -q "proto=dhcp" "$CFGDIR/$1" 2>/dev/null; then
      printf "network.wan=interface\nnetwork.wan.proto='dhcp'\n"
    else
      printf "network.wan=interface\nnetwork.wan.proto='static'\n"
    fi
    ;;
esac
`
			ubusScript := `#!/bin/sh
if [ "$1" = "call" ] && [ "$2" = "uci" ] && [ "$3" = "reload_config" ]; then
  touch "` + reloadMarker + `"
fi
echo '{}'
`
			if err := os.WriteFile(filepath.Join(binDir, "uci"), []byte(uciScript), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(binDir, "ubus"), []byte(ubusScript), 0o755); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

			_, _, err := s.uciApply(context.Background(), "ops", "appr-late-"+tc.name, uciApplyIn{
				Changes: []UCIChange{{Config: "network", Section: "wan", Option: "proto", Value: "dhcp"}},
				Timeout: 60,
			})
			if err != nil {
				t.Fatalf("uciApply: %v", err)
			}
			if _, statErr := os.Stat(reloadMarker); statErr != nil {
				t.Fatalf("expected ubus reload_config to be called")
			}

			s.mu.RLock()
			var tok string
			for k := range s.pending {
				tok = k
			}
			s.mu.RUnlock()

			// Sleep past grace (60ms) while reload_config has NOT yet applied the new config.
			// Old network is still reachable, yet uci_confirm MUST remain blocked.
			time.Sleep(110 * time.Millisecond)
			if _, _, err := s.uciConfirm(context.Background(), "ops", tok); err == nil || !strings.Contains(err.Error(), "still in progress") {
				t.Fatalf("old network allowed premature confirm before reload took effect: err=%v", err)
			}

			// Now simulate /sbin/reload_config writing MD5 of `uci show network` output.
			mu.Lock()
			effective = true
			mu.Unlock()
			writeFile(t, md5File, md5HexString(showNewUCI)+"  /var/run/config.check/network\n")

			if tc.breakAfter {
				waitForCondition(t, 2*time.Second, func() bool {
					s.mu.RLock()
					defer s.mu.RUnlock()
					return len(s.pending) == 0
				})
				if got := readFile(t, filepath.Join(cfgDir, "network")); got != rawOldUCI {
					t.Fatalf("expected rollback after delayed outage, got: %q", got)
				}
			} else {
				waitForCondition(t, 2*time.Second, func() bool {
					s.mu.RLock()
					defer s.mu.RUnlock()
					p, ok := s.pending[tok]
					return ok && p.ProbeStatus == probeStatusPassed
				})
				if _, _, err := s.uciConfirm(context.Background(), "ops", tok); err != nil {
					t.Fatalf("healthy change should confirm after reload took effect: %v", err)
				}
			}
		})
	}
}

func TestUCIReloadStateFailClosedOnMissingAppearingAndPartial(t *testing.T) {
	t.Run("missing_baseline_refuses_before_mutating", func(t *testing.T) {
		withFastProbeFloor(t)
		prober := &sequenceProber{
			results: []ProbeResult{{OK: true, Target: "baidu.com", Latency: 5 * time.Millisecond}},
		}
		s, _, cfgDir := newProbeTestServer(t, prober, "\toption rollback_probe '1'\n")
		s.configMD5Path = filepath.Join(t.TempDir(), "missing-config.md5")
		logFile := filepath.Join(t.TempDir(), "ops.log")
		installFakeUCIBin(t, cfgDir, logFile, "", "", false)

		_, _, err := s.uciApply(context.Background(), "ops", "appr-no-md5", uciApplyIn{
			Changes: []UCIChange{{Config: "network", Section: "wan", Option: "proto", Value: "broken"}},
			Timeout: 60,
		})
		if err == nil || !strings.Contains(err.Error(), "baseline state is missing") {
			t.Fatalf("expected refusal on missing config.md5, got: %v", err)
		}
		if got := readFile(t, filepath.Join(cfgDir, "network")); got != "original-network\n" {
			t.Fatalf("network must not be mutated when config.md5 baseline is missing: %q", got)
		}
	})

	t.Run("missing_then_appears_never_reports_applied", func(t *testing.T) {
		withFastProbeFloor(t)
		cfgDir := t.TempDir()
		writeFile(t, filepath.Join(cfgDir, "network"), "network.wan.proto='dhcp'\n")
		logFile := filepath.Join(t.TempDir(), "ops.log")
		installFakeUCIBin(t, cfgDir, logFile, "", "", false)

		md5File := filepath.Join(t.TempDir(), "config.md5")
		rs := captureReloadState(context.Background(), md5File, []string{"network"})
		if rs.UnverifiableReason == "" {
			t.Fatal("expected UnverifiableReason when config.md5 is missing at capture time")
		}
		if ok, _ := rs.Applied(time.Now()); ok {
			t.Fatal("Applied must fail closed when config.md5 is missing")
		}

		// Even if config.md5 later appears with matching MD5 (simulating first-ever
		// reload_config run, which does NOT emit procd config.change events), Applied
		// must STILL return false.
		writeFile(t, md5File, md5HexString("network.wan.proto='dhcp'\n")+"  /var/run/config.check/network\n")
		if ok, _ := rs.Applied(time.Now().Add(time.Minute)); ok {
			t.Fatal("Applied must remain false when config.md5 appeared only after capture")
		}
	})

	t.Run("partial_multi_config_read_failure_blocks_confirm_and_rolls_back", func(t *testing.T) {
		withFastProbeFloor(t)
		prober := &sequenceProber{
			results: []ProbeResult{{OK: true, Target: "baidu.com", Latency: 5 * time.Millisecond}},
		}
		s, _, cfgDir := newProbeTestServer(t, prober, "\toption rollback_probe '1'\n")
		writeFile(t, filepath.Join(cfgDir, "firewall"), "original-firewall\n")
		md5File := filepath.Join(t.TempDir(), "config.md5")
		writeFile(t, md5File,
			md5HexString("original-network\n")+"  /var/run/config.check/network\n"+
				md5HexString("original-firewall\n")+"  /var/run/config.check/firewall\n")
		s.configMD5Path = md5File
		t.Setenv("OPENWRT_MCP_TEST_MD5FILE", "")

		s.mu.Lock()
		s.config.RollbackProbe.Grace = 30 * time.Millisecond
		s.config.RollbackProbe.Timeout = 100 * time.Millisecond
		s.config.RollbackProbe.Interval = 20 * time.Millisecond
		s.config.RollbackProbe.Retries = 1
		s.mu.Unlock()

		logFile := filepath.Join(t.TempDir(), "ops.log")
		installFakeUCIBin(t, cfgDir, logFile, "", "", false)

		// Stub uci where `uci show firewall` succeeds pre-commit (so verifyReloadBaseline
		// passes) and fails post-commit (so captureReloadState hits a partial read failure).
		fwCommittedFlag := filepath.Join(t.TempDir(), "fw_committed")
		binDir := t.TempDir()
		uciScript := `#!/bin/sh
set -eu
CFGDIR="` + cfgDir + `"
FWFLAG="` + fwCommittedFlag + `"
cmd="$1"; shift
case "$cmd" in
  changes)
    for f in "$CFGDIR"/.staged_*; do [ -f "$f" ] && cat "$f"; done
    exit 0
    ;;
  set)
    key="${1%%=*}"; cfg="${key%%.*}"
    echo "$1" >> "$CFGDIR/.staged_$cfg"
    ;;
  revert)
    rm -f "$CFGDIR/.staged_$1"
    ;;
  commit)
    if [ -f "$CFGDIR/.staged_$1" ]; then
      cat "$CFGDIR/.staged_$1" >> "$CFGDIR/$1"
      rm -f "$CFGDIR/.staged_$1"
    fi
    if [ "$1" = "firewall" ]; then
      touch "$FWFLAG"
    fi
    ;;
  show)
    if [ "$1" = "firewall" ] && [ -f "$FWFLAG" ]; then
      echo "uci: parse error" >&2
      exit 1
    fi
    cat "$CFGDIR/$1"
    ;;
esac
`
		if err := os.WriteFile(filepath.Join(binDir, "uci"), []byte(uciScript), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

		_, _, err := s.uciApply(context.Background(), "ops", "appr-partial", uciApplyIn{
			Changes: []UCIChange{
				{Config: "network", Section: "wan", Option: "proto", Value: "dhcp"},
				{Config: "firewall", Section: "wan", Option: "input", Value: "REJECT"},
			},
			Timeout: 1,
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

		// Even if network matches in config.md5 and grace elapses, partial failure on
		// firewall MUST keep uci_confirm blocked until rollback restores both configs.
		writeFile(t, md5File, md5HexString(readFile(t, filepath.Join(cfgDir, "network")))+"  /var/run/config.check/network\n")
		time.Sleep(150 * time.Millisecond)
		if _, _, err := s.uciConfirm(context.Background(), "ops", tok); err == nil || !strings.Contains(err.Error(), "still in progress") {
			t.Fatalf("partial reload verification failure must block confirm, got: %v", err)
		}

		waitForCondition(t, 2*time.Second, func() bool {
			s.mu.RLock()
			defer s.mu.RUnlock()
			return len(s.pending) == 0
		})
		if got := readFile(t, filepath.Join(cfgDir, "network")); got != "original-network\n" {
			t.Fatalf("network not rolled back: %q", got)
		}
		if got := readFile(t, filepath.Join(cfgDir, "firewall")); got != "original-firewall\n" {
			t.Fatalf("firewall not rolled back: %q", got)
		}
	})

	t.Run("unrelated_entry_present_target_missing_refuses", func(t *testing.T) {
		withFastProbeFloor(t)
		prober := &sequenceProber{
			results: []ProbeResult{{OK: true, Target: "baidu.com", Latency: 5 * time.Millisecond}},
		}
		s, _, cfgDir := newProbeTestServer(t, prober, "\toption rollback_probe '1'\n")
		// config.md5 has only an unrelated system entry; target network is missing.
		writeFile(t, s.configMD5Path, md5HexString("original-system\n")+"  /var/run/config.check/system\n")
		logFile := filepath.Join(t.TempDir(), "ops.log")
		installFakeUCIBin(t, cfgDir, logFile, "", "", false)

		_, _, err := s.uciApply(context.Background(), "ops", "appr-missing-target", uciApplyIn{
			Changes: []UCIChange{{Config: "network", Section: "wan", Option: "proto", Value: "broken"}},
			Timeout: 60,
		})
		if err == nil || !strings.Contains(err.Error(), "missing valid entry for network") {
			t.Fatalf("expected refusal when target network is missing from config.md5, got: %v", err)
		}
		if got := readFile(t, filepath.Join(cfgDir, "network")); got != "original-network\n" {
			t.Fatalf("network must not be mutated when absent from config.md5: %q", got)
		}
	})

	t.Run("multi_config_missing_one_entry_refuses", func(t *testing.T) {
		withFastProbeFloor(t)
		prober := &sequenceProber{
			results: []ProbeResult{{OK: true, Target: "baidu.com", Latency: 5 * time.Millisecond}},
		}
		s, _, cfgDir := newProbeTestServer(t, prober, "\toption rollback_probe '1'\n")
		writeFile(t, filepath.Join(cfgDir, "firewall"), "original-firewall\n")
		// config.md5 has network, but firewall is missing.
		writeFile(t, s.configMD5Path, md5HexString("original-network\n")+"  /var/run/config.check/network\n")
		logFile := filepath.Join(t.TempDir(), "ops.log")
		installFakeUCIBin(t, cfgDir, logFile, "", "", false)

		_, _, err := s.uciApply(context.Background(), "ops", "appr-missing-fw", uciApplyIn{
			Changes: []UCIChange{
				{Config: "network", Section: "wan", Option: "proto", Value: "dhcp"},
				{Config: "firewall", Section: "wan", Option: "input", Value: "REJECT"},
			},
			Timeout: 60,
		})
		if err == nil || !strings.Contains(err.Error(), "missing valid entry for firewall") {
			t.Fatalf("expected refusal when firewall is missing from config.md5, got: %v", err)
		}
		if got := readFile(t, filepath.Join(cfgDir, "network")); got != "original-network\n" {
			t.Fatalf("network must not be mutated on multi-config baseline refusal: %q", got)
		}
		if got := readFile(t, filepath.Join(cfgDir, "firewall")); got != "original-firewall\n" {
			t.Fatalf("firewall must not be mutated on multi-config baseline refusal: %q", got)
		}
	})

	t.Run("stale_or_corrupt_baseline_entry_refuses", func(t *testing.T) {
		withFastProbeFloor(t)
		prober := &sequenceProber{
			results: []ProbeResult{{OK: true, Target: "baidu.com", Latency: 5 * time.Millisecond}},
		}
		s, _, cfgDir := newProbeTestServer(t, prober, "\toption rollback_probe '1'\n")
		logFile := filepath.Join(t.TempDir(), "ops.log")
		installFakeUCIBin(t, cfgDir, logFile, "", "", false)

		// 1. Stale digest (valid 32-hex MD5, but does not match current uci show network).
		writeFile(t, s.configMD5Path, md5HexString("outdated-network\n")+"  /var/run/config.check/network\n")
		if _, _, err := s.uciApply(context.Background(), "ops", "appr-stale", uciApplyIn{
			Changes: []UCIChange{{Config: "network", Section: "wan", Option: "proto", Value: "dhcp"}},
			Timeout: 60,
		}); err == nil || !strings.Contains(err.Error(), "stale or out of sync") {
			t.Fatalf("expected stale baseline refusal, got: %v", err)
		}

		// 2. Corrupt non-hex digest must be rejected.
		writeFile(t, s.configMD5Path, "not-a-valid-md5  /var/run/config.check/network\n"+md5HexString("original-system\n")+"  /var/run/config.check/system\n")
		if _, _, err := s.uciApply(context.Background(), "ops", "appr-corrupt", uciApplyIn{
			Changes: []UCIChange{{Config: "network", Section: "wan", Option: "proto", Value: "dhcp"}},
			Timeout: 60,
		}); err == nil || !strings.Contains(err.Error(), "missing valid entry for network") {
			t.Fatalf("expected corrupt digest refusal, got: %v", err)
		}
		if got := readFile(t, filepath.Join(cfgDir, "network")); got != "original-network\n" {
			t.Fatalf("network must not be mutated on stale/corrupt baseline: %q", got)
		}
	})
}

func TestUCIReloadStateDriftDisappearAndReStabilize(t *testing.T) {
	t.Run("match_then_revert_during_grace_blocks_confirm_and_rolls_back", func(t *testing.T) {
		withFastProbeFloor(t)
		prober := &sequenceProber{
			results: []ProbeResult{{OK: true, Target: "baidu.com", Latency: 5 * time.Millisecond}},
		}
		s, _, cfgDir := newProbeTestServer(t, prober, "\toption rollback_probe '1'\n")
		md5File := s.configMD5Path
		t.Setenv("OPENWRT_MCP_TEST_MD5FILE", "")
		s.mu.Lock()
		s.config.RollbackProbe.Grace = 250 * time.Millisecond
		s.config.RollbackProbe.Timeout = 100 * time.Millisecond
		s.config.RollbackProbe.Interval = 30 * time.Millisecond
		s.config.RollbackProbe.Retries = 1
		s.mu.Unlock()

		logFile := filepath.Join(t.TempDir(), "ops.log")
		installFakeUCIBin(t, cfgDir, logFile, "", "", false)

		if _, _, err := s.uciApply(context.Background(), "ops", "appr-revert-grace", uciApplyIn{
			Changes: []UCIChange{{Config: "network", Section: "wan", Option: "proto", Value: "dhcp"}},
			Timeout: 1,
		}); err != nil {
			t.Fatalf("uciApply: %v", err)
		}
		s.mu.RLock()
		var tok string
		for k := range s.pending {
			tok = k
		}
		s.mu.RUnlock()

		// Briefly match new config.md5, let settle (30ms) pass while still inside grace (250ms),
		// then revert config.md5 back to old digest before grace finishes.
		newMD5 := md5HexString(readFile(t, filepath.Join(cfgDir, "network")))
		oldMD5 := md5HexString("original-network\n")
		writeFile(t, md5File, newMD5+"  /var/run/config.check/network\n")
		time.Sleep(80 * time.Millisecond)
		writeFile(t, md5File, oldMD5+"  /var/run/config.check/network\n")

		// Past grace (250ms), confirm must stay blocked because config.md5 reverted.
		time.Sleep(240 * time.Millisecond)
		if _, _, err := s.uciConfirm(context.Background(), "ops", tok); err == nil || !strings.Contains(err.Error(), "still in progress") {
			t.Fatalf("reverted config.md5 must block confirm, got: %v", err)
		}
		waitForCondition(t, 2*time.Second, func() bool {
			s.mu.RLock()
			defer s.mu.RUnlock()
			return len(s.pending) == 0
		})
		if got := readFile(t, filepath.Join(cfgDir, "network")); got != "original-network\n" {
			t.Fatalf("expected rollback after config.md5 reverted, got: %q", got)
		}
	})

	t.Run("match_then_disappear_then_restabilize_confirms", func(t *testing.T) {
		withFastProbeFloor(t)
		reloadSettleDelay = 80 * time.Millisecond
		prober := &sequenceProber{
			results: []ProbeResult{
				{OK: true, Target: "baidu.com", Latency: 5 * time.Millisecond},
				{OK: true, Target: "qq.com", Latency: 5 * time.Millisecond},
			},
		}
		s, _, cfgDir := newProbeTestServer(t, prober, "\toption rollback_probe '1'\n")
		md5File := s.configMD5Path
		t.Setenv("OPENWRT_MCP_TEST_MD5FILE", "")
		s.mu.Lock()
		s.config.RollbackProbe.Grace = 120 * time.Millisecond
		s.config.RollbackProbe.Timeout = 100 * time.Millisecond
		s.config.RollbackProbe.Interval = 30 * time.Millisecond
		s.config.RollbackProbe.Retries = 2
		s.mu.Unlock()

		logFile := filepath.Join(t.TempDir(), "ops.log")
		installFakeUCIBin(t, cfgDir, logFile, "", "", false)

		if _, _, err := s.uciApply(context.Background(), "ops", "appr-restabilize", uciApplyIn{
			Changes: []UCIChange{{Config: "network", Section: "wan", Option: "proto", Value: "dhcp"}},
			Timeout: 5,
		}); err != nil {
			t.Fatalf("uciApply: %v", err)
		}
		s.mu.RLock()
		var tok string
		for k := range s.pending {
			tok = k
		}
		s.mu.RUnlock()

		newMD5 := md5HexString(readFile(t, filepath.Join(cfgDir, "network")))
		// Match briefly, then delete config.md5 before grace expires.
		writeFile(t, md5File, newMD5+"  /var/run/config.check/network\n")
		time.Sleep(40 * time.Millisecond)
		_ = os.Remove(md5File)
		time.Sleep(140 * time.Millisecond)
		if _, _, err := s.uciConfirm(context.Background(), "ops", tok); err == nil || !strings.Contains(err.Error(), "still in progress") {
			t.Fatalf("missing config.md5 must keep confirm blocked, got: %v", err)
		}

		// Re-write matching config.md5; settle timer must restart and then allow probe + confirm.
		writeFile(t, md5File, newMD5+"  /var/run/config.check/network\n")
		waitForCondition(t, 2*time.Second, func() bool {
			s.mu.RLock()
			defer s.mu.RUnlock()
			p, ok := s.pending[tok]
			return ok && p.ProbeStatus == probeStatusPassed
		})
		if _, _, err := s.uciConfirm(context.Background(), "ops", tok); err != nil {
			t.Fatalf("uciConfirm after re-stabilization failed: %v", err)
		}
	})
}

func TestUCIProbeMinimumWindowWorksWithRealTimers(t *testing.T) {
	origGrace, origReserve, origSlack, origSettle, origPoll := minEffectiveProbeGrace, probeConfirmReserve, probeScheduleSlack, reloadSettleDelay, reloadPollInterval
	minEffectiveProbeGrace = 0
	probeConfirmReserve = 400 * time.Millisecond
	probeScheduleSlack = 100 * time.Millisecond
	reloadSettleDelay = 200 * time.Millisecond
	reloadPollInterval = 10 * time.Millisecond
	t.Cleanup(func() {
		minEffectiveProbeGrace, probeConfirmReserve, probeScheduleSlack, reloadSettleDelay, reloadPollInterval = origGrace, origReserve, origSlack, origSettle, origPoll
	})

	prober := &sequenceProber{
		results: []ProbeResult{
			{OK: true, Target: "baidu.com", Latency: 5 * time.Millisecond},
			{OK: true, Target: "qq.com", Latency: 5 * time.Millisecond},
		},
	}
	s, _, cfgDir := newProbeTestServer(t, prober, "\toption rollback_probe '1'\n")
	s.mu.Lock()
	// Exact minimum window for Timeout=1s: grace(400ms) + probe(100ms) + confirmReserve(400ms) + slack(100ms) = 1000ms.
	s.config.RollbackProbe.Grace = 400 * time.Millisecond
	s.config.RollbackProbe.Timeout = 100 * time.Millisecond
	s.config.RollbackProbe.Interval = 50 * time.Millisecond
	s.config.RollbackProbe.Retries = 2
	s.mu.Unlock()

	logFile := filepath.Join(t.TempDir(), "ops.log")
	installFakeUCIBin(t, cfgDir, logFile, "", "", false)

	if _, _, err := s.uciApply(context.Background(), "ops", "appr-min-win", uciApplyIn{
		Changes: []UCIChange{{Config: "network", Section: "wan", Option: "proto", Value: "dhcp"}},
		Timeout: 1,
	}); err != nil {
		t.Fatalf("exact minimum window should be accepted: %v", err)
	}
	s.mu.RLock()
	var tok string
	var deadline time.Time
	for k, p := range s.pending {
		tok = k
		deadline = p.Deadline
	}
	s.mu.RUnlock()

	waitForCondition(t, 900*time.Millisecond, func() bool {
		s.mu.RLock()
		defer s.mu.RUnlock()
		p, ok := s.pending[tok]
		return ok && p.ProbeStatus == probeStatusPassed
	})
	if prober.Calls() < 2 {
		t.Fatalf("expected baseline + at least 1 post-reload probe on minimum window, got %d calls", prober.Calls())
	}
	if rem := time.Until(deadline); rem < probeConfirmReserve {
		t.Fatalf("confirm buffer eroded on minimum window: remaining %s < reserve %s", rem, probeConfirmReserve)
	}
	if _, _, err := s.uciConfirm(context.Background(), "ops", tok); err != nil {
		t.Fatalf("uciConfirm on minimum window failed: %v", err)
	}

	// Removing the 100ms slack (grace=500ms -> 500+100+400+100=1100ms > 1000ms) must be rejected upfront.
	s.mu.Lock()
	s.config.RollbackProbe.Grace = 500 * time.Millisecond
	s.mu.Unlock()
	if _, _, err := s.uciApply(context.Background(), "ops", "appr-no-slack", uciApplyIn{
		Changes: []UCIChange{{Config: "network", Section: "wan", Option: "mtu", Value: "1492"}},
		Timeout: 1,
	}); err == nil || !strings.Contains(err.Error(), "too short") {
		t.Fatalf("expected zero-slack window to be rejected upfront, got: %v", err)
	}
}

func TestUCIProbeParallelGraceAndDynamicRetryBudget(t *testing.T) {
	// Direct boundary checks on remainingProbeRetries with production 5s reserve.
	if got := remainingProbeRetries(5500*time.Millisecond, 2*time.Second, 1*time.Second, 3); got != 0 {
		t.Fatalf("expected 0 retries when remaining < probe+reserve, got %d", got)
	}
	if got := remainingProbeRetries(6*time.Second, 2*time.Second, 1*time.Second, 3); got != 1 {
		t.Fatalf("expected 1 retry for exact 6s remaining, got %d", got)
	}
	if got := remainingProbeRetries(9*time.Second, 2*time.Second, 1*time.Second, 3); got != 2 {
		t.Fatalf("expected 2 retries for 9s remaining (budget 4s == 2*1s+2s), got %d", got)
	}

	t.Run("immediate_match_runs_settle_in_parallel_and_preserves_confirm_buffer", func(t *testing.T) {
		origGrace, origReserve, origSlack, origSettle, origPoll := minEffectiveProbeGrace, probeConfirmReserve, probeScheduleSlack, reloadSettleDelay, reloadPollInterval
		minEffectiveProbeGrace = 0
		probeConfirmReserve = 1000 * time.Millisecond
		probeScheduleSlack = 0
		reloadSettleDelay = 300 * time.Millisecond
		reloadPollInterval = 10 * time.Millisecond
		t.Cleanup(func() {
			minEffectiveProbeGrace, probeConfirmReserve, probeScheduleSlack, reloadSettleDelay, reloadPollInterval = origGrace, origReserve, origSlack, origSettle, origPoll
		})

		prober := &sequenceProber{
			results: []ProbeResult{
				{OK: true, Target: "baidu.com", Latency: 5 * time.Millisecond},
				{OK: true, Target: "baidu.com", Latency: 5 * time.Millisecond},
			},
		}
		s, _, cfgDir := newProbeTestServer(t, prober, "\toption rollback_probe '1'\n")
		s.mu.Lock()
		s.config.RollbackProbe.Grace = 500 * time.Millisecond
		s.config.RollbackProbe.Timeout = 100 * time.Millisecond
		s.config.RollbackProbe.Interval = 50 * time.Millisecond
		s.config.RollbackProbe.Retries = 1
		s.mu.Unlock()

		logFile := filepath.Join(t.TempDir(), "ops.log")
		installFakeUCIBin(t, cfgDir, logFile, "", "", false)

		if _, _, err := s.uciApply(context.Background(), "ops", "appr-imm", uciApplyIn{
			Changes: []UCIChange{{Config: "network", Section: "wan", Option: "proto", Value: "dhcp"}},
			Timeout: 2, // 2000ms >= 500ms grace + 100ms probe + 1000ms confirm reserve
		}); err != nil {
			t.Fatalf("uciApply: %v", err)
		}
		s.mu.RLock()
		var tok string
		var deadline time.Time
		for k, p := range s.pending {
			tok = k
			deadline = p.Deadline
		}
		s.mu.RUnlock()
		armedAt := deadline.Add(-2 * time.Second)
		t.Cleanup(func() {
			s.mu.Lock()
			if p, ok := s.pending[tok]; ok {
				if p.timer != nil {
					p.timer.Stop()
				}
				if p.probeCancel != nil {
					p.probeCancel()
				}
				delete(s.pending, tok)
			}
			s.mu.Unlock()
		})

		waitForCondition(t, 1500*time.Millisecond, func() bool {
			s.mu.RLock()
			defer s.mu.RUnlock()
			p, ok := s.pending[tok]
			return ok && p.ProbeStatus == probeStatusPassed
		})
		elapsed := time.Since(armedAt)
		remaining := time.Until(deadline)
		// Parallel settle (300ms) finishes inside grace (500ms), so pass occurs near
		// 500ms after armedAt (well before sequential 500+300=800ms) and preserves >= 1000ms reserve.
		if elapsed > 720*time.Millisecond {
			t.Fatalf("settle appears serialized after grace: passed in %s after armedAt (expected ~500ms)", elapsed)
		}
		if remaining < probeConfirmReserve {
			t.Fatalf("confirm buffer eroded: remaining %s < reserve %s", remaining, probeConfirmReserve)
		}
		if _, _, err := s.uciConfirm(context.Background(), "ops", tok); err != nil {
			t.Fatalf("uciConfirm: %v", err)
		}
	})

	t.Run("delayed_match_insufficient_budget_preserves_rollback", func(t *testing.T) {
		origGrace, origReserve, origSlack, origSettle, origPoll := minEffectiveProbeGrace, probeConfirmReserve, probeScheduleSlack, reloadSettleDelay, reloadPollInterval
		minEffectiveProbeGrace = 0
		probeConfirmReserve = 600 * time.Millisecond
		probeScheduleSlack = 0
		reloadSettleDelay = 150 * time.Millisecond
		reloadPollInterval = 10 * time.Millisecond
		t.Cleanup(func() {
			minEffectiveProbeGrace, probeConfirmReserve, probeScheduleSlack, reloadSettleDelay, reloadPollInterval = origGrace, origReserve, origSlack, origSettle, origPoll
		})

		prober := &sequenceProber{
			results: []ProbeResult{{OK: true, Target: "baidu.com", Latency: 5 * time.Millisecond}},
		}
		s, _, cfgDir := newProbeTestServer(t, prober, "\toption rollback_probe '1'\n")
		md5File := s.configMD5Path
		t.Setenv("OPENWRT_MCP_TEST_MD5FILE", "") // do not auto-update on reload
		s.mu.Lock()
		s.config.RollbackProbe.Grace = 150 * time.Millisecond
		s.config.RollbackProbe.Timeout = 100 * time.Millisecond
		s.config.RollbackProbe.Interval = 50 * time.Millisecond
		s.config.RollbackProbe.Retries = 1
		s.mu.Unlock()

		logFile := filepath.Join(t.TempDir(), "ops.log")
		installFakeUCIBin(t, cfgDir, logFile, "", "", false)

		if _, _, err := s.uciApply(context.Background(), "ops", "appr-late-budget", uciApplyIn{
			Changes: []UCIChange{{Config: "network", Section: "wan", Option: "proto", Value: "dhcp"}},
			Timeout: 1, // 1000ms >= 150ms grace + 100ms probe + 600ms reserve
		}); err != nil {
			t.Fatalf("uciApply: %v", err)
		}

		// Update config.md5 late at 400ms -> settle finishes at ~550ms -> remaining ~450ms
		// < 100ms probe + 600ms confirm reserve => 0 retries allowed, rollback preserved.
		time.Sleep(400 * time.Millisecond)
		writeFile(t, md5File, md5HexString(readFile(t, filepath.Join(cfgDir, "network")))+"  /var/run/config.check/network\n")

		waitForCondition(t, 2*time.Second, func() bool {
			s.mu.RLock()
			defer s.mu.RUnlock()
			return len(s.pending) == 0
		})
		if prober.Calls() != 1 {
			t.Fatalf("expected only baseline probe when post-reload budget is exhausted, got %d calls", prober.Calls())
		}
		if got := readFile(t, filepath.Join(cfgDir, "network")); got != "original-network\n" {
			t.Fatalf("expected automatic rollback when reload exceeded budget, got: %q", got)
		}
	})

	t.Run("delayed_match_shrinks_retries_to_fit_remaining_budget", func(t *testing.T) {
		origGrace, origReserve, origSlack, origSettle, origPoll := minEffectiveProbeGrace, probeConfirmReserve, probeScheduleSlack, reloadSettleDelay, reloadPollInterval
		minEffectiveProbeGrace = 0
		probeConfirmReserve = 1000 * time.Millisecond
		probeScheduleSlack = 0
		reloadSettleDelay = 100 * time.Millisecond
		reloadPollInterval = 10 * time.Millisecond
		t.Cleanup(func() {
			minEffectiveProbeGrace, probeConfirmReserve, probeScheduleSlack, reloadSettleDelay, reloadPollInterval = origGrace, origReserve, origSlack, origSettle, origPoll
		})

		prober := &sequenceProber{
			results: []ProbeResult{
				{OK: true, Target: "baidu.com", Latency: 5 * time.Millisecond}, // baseline
				{OK: false, Err: "timeout"},                                    // post-reload fails
			},
		}
		s, stateDir, cfgDir := newProbeTestServer(t, prober, "\toption rollback_probe '1'\n")
		md5File := s.configMD5Path
		t.Setenv("OPENWRT_MCP_TEST_MD5FILE", "")
		s.mu.Lock()
		s.config.RollbackProbe.Grace = 100 * time.Millisecond
		s.config.RollbackProbe.Timeout = 100 * time.Millisecond
		s.config.RollbackProbe.Interval = 250 * time.Millisecond
		s.config.RollbackProbe.Retries = 3 // initially fits 100 + 3*100 + 2*250 = 900ms <= 1000ms
		s.mu.Unlock()

		logFile := filepath.Join(t.TempDir(), "ops.log")
		installFakeUCIBin(t, cfgDir, logFile, "", "", false)

		if _, _, err := s.uciApply(context.Background(), "ops", "appr-shrink", uciApplyIn{
			Changes: []UCIChange{{Config: "network", Section: "wan", Option: "proto", Value: "broken"}},
			Timeout: 2, // 2000ms
		}); err != nil {
			t.Fatalf("uciApply: %v", err)
		}

		// Update config.md5 late at 600ms -> settle finishes at ~700ms -> remaining ~1300ms
		// -> budget ~300ms -> shrinks retries from 3 to 1 (2 retries would need 450ms).
		time.Sleep(600 * time.Millisecond)
		writeFile(t, md5File, md5HexString(readFile(t, filepath.Join(cfgDir, "network")))+"  /var/run/config.check/network\n")

		waitForRollbackAudit(t, s, stateDir, "appr-shrink", "connectivity_lost", 2*time.Second)
		if prober.Calls() != 2 {
			t.Fatalf("expected 1 baseline + 1 shrunk post-reload probe (2 total), got %d", prober.Calls())
		}
	})
}

func TestUCIConcurrentExternalStagingDuringBaselineProbeAbortsCleanly(t *testing.T) {
	withFastProbeFloor(t)

	var cfgDir string
	prober := &sequenceProber{
		results: []ProbeResult{{OK: true, Target: "baidu.com", Latency: 10 * time.Millisecond}},
		onCall: func(call int) {
			if call == 1 {
				// Simulate another process staging network.lan.mtu=1400 during baseline probe.
				writeFile(t, filepath.Join(cfgDir, ".staged_network"), "network.lan.mtu=1400\n")
			}
		},
	}
	var s *Server
	s, _, cfgDir = newProbeTestServer(t, prober, "\toption rollback_probe '1'\n")
	logFile := filepath.Join(t.TempDir(), "ops.log")
	installFakeUCIBin(t, cfgDir, logFile, "", "", false)

	_, _, err := s.uciApply(context.Background(), "ops", "appr-race-stage", uciApplyIn{
		Changes: []UCIChange{{Config: "network", Section: "wan", Option: "proto", Value: "dhcp"}},
		Timeout: 60,
	})
	if err == nil || !strings.Contains(err.Error(), "uncommitted UCI changes") {
		t.Fatalf("expected uncommitted UCI changes error after baseline probe, got: %v", err)
	}
	// Neither our change nor the external staged edit may be committed.
	if got := readFile(t, filepath.Join(cfgDir, "network")); got != "original-network\n" {
		t.Fatalf("network was unexpectedly committed: %q", got)
	}
	// The external process's staged edit must remain intact (not reverted).
	if staged := readFile(t, filepath.Join(cfgDir, ".staged_network")); !strings.Contains(staged, "network.lan.mtu=1400") {
		t.Fatalf("external staged edit was lost or modified: %q", staged)
	}
}

func TestUCIProbePassBlocksPrematureConfirmThenAllows(t *testing.T) {
	withFastProbeFloor(t)

	prober := &sequenceProber{
		results: []ProbeResult{
			{OK: true, Target: "baidu.com", Latency: 15 * time.Millisecond}, // baseline
			{OK: true, Target: "qq.com", Latency: 20 * time.Millisecond},    // post-reload
		},
	}
	s, _, cfgDir := newProbeTestServer(t, prober, "\toption rollback_probe '1'\n")
	s.mu.Lock()
	s.config.RollbackProbe.Grace = 120 * time.Millisecond
	s.config.RollbackProbe.Interval = 50 * time.Millisecond
	s.config.RollbackProbe.Retries = 2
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
	withFastProbeFloor(t)

	prober := &sequenceProber{
		results: []ProbeResult{
			{OK: true, Target: "baidu.com", Latency: 10 * time.Millisecond}, // baseline online
			{OK: false, Err: "timeout"},                                     // attempt 1
			{OK: false, Err: "timeout"},                                     // attempt 2
			{OK: false, Err: "timeout"},                                     // attempt 3 -> rollback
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
		Timeout: 120,
	})
	if err != nil {
		t.Fatalf("uciApply: %v", err)
	}

	waitForRollbackAudit(t, s, stateDir, "appr-outage", "connectivity_lost", 2*time.Second)

	if got := readFile(t, filepath.Join(cfgDir, "network")); got != "original-network\n" {
		t.Fatalf("expected early rollback to restore network, got: %q", got)
	}
}

func TestUCIConfirmReverifiesReloadStateAfterProbePassed(t *testing.T) {
	t.Run("target_config_changes_after_pass_rejects_confirm_and_preserves_snapshot", func(t *testing.T) {
		withFastProbeFloor(t)
		prober := &sequenceProber{
			results: []ProbeResult{
				{OK: true, Target: "baidu.com", Latency: 5 * time.Millisecond},
				{OK: true, Target: "qq.com", Latency: 5 * time.Millisecond},
			},
		}
		s, _, cfgDir := newProbeTestServer(t, prober, "\toption rollback_probe '1'\n")
		s.mu.Lock()
		s.config.RollbackProbe.Grace = 40 * time.Millisecond
		s.config.RollbackProbe.Timeout = 100 * time.Millisecond
		s.config.RollbackProbe.Interval = 20 * time.Millisecond
		s.config.RollbackProbe.Retries = 1
		s.mu.Unlock()

		logFile := filepath.Join(t.TempDir(), "ops.log")
		installFakeUCIBin(t, cfgDir, logFile, "", "", false)

		if _, _, err := s.uciApply(context.Background(), "ops", "appr-postpass-drift", uciApplyIn{
			Changes: []UCIChange{{Config: "network", Section: "wan", Option: "proto", Value: "dhcp"}},
			Timeout: 1,
		}); err != nil {
			t.Fatalf("uciApply: %v", err)
		}
		s.mu.RLock()
		var tok, snap string
		for k, p := range s.pending {
			tok = k
			snap = p.Snapshot
		}
		s.mu.RUnlock()

		waitForCondition(t, 2*time.Second, func() bool {
			s.mu.RLock()
			defer s.mu.RUnlock()
			p, ok := s.pending[tok]
			return ok && p.ProbeStatus == probeStatusPassed
		})

		// External process modifies & reloads network after WAN probe passed.
		writeFile(t, filepath.Join(cfgDir, "network"), "external-unverified-network\n")
		writeFile(t, s.configMD5Path, md5HexString("external-unverified-network\n")+"  /var/run/config.check/network\n")

		if _, _, err := s.uciConfirm(context.Background(), "ops", tok); err == nil || !strings.Contains(err.Error(), "no longer matches") {
			t.Fatalf("expected confirm rejection after post-pass target drift, got: %v", err)
		}
		// Snapshot and pending rollback MUST be preserved.
		if _, statErr := os.Stat(snap); statErr != nil {
			t.Fatalf("snapshot must be preserved when confirm is rejected: %v", statErr)
		}
		s.mu.RLock()
		_, stillPending := s.pending[tok]
		s.mu.RUnlock()
		if !stillPending {
			t.Fatal("pending apply must remain armed after rejected confirm")
		}

		// Rollback timer fires and restores original network.
		waitForCondition(t, 2*time.Second, func() bool {
			s.mu.RLock()
			defer s.mu.RUnlock()
			return len(s.pending) == 0
		})
		if got := readFile(t, filepath.Join(cfgDir, "network")); got != "original-network\n" {
			t.Fatalf("expected rollback to restore original network, got: %q", got)
		}
	})

	t.Run("config_md5_disappears_after_pass_rejects_confirm_and_preserves_snapshot", func(t *testing.T) {
		withFastProbeFloor(t)
		prober := &sequenceProber{
			results: []ProbeResult{
				{OK: true, Target: "baidu.com", Latency: 5 * time.Millisecond},
				{OK: true, Target: "qq.com", Latency: 5 * time.Millisecond},
			},
		}
		s, _, cfgDir := newProbeTestServer(t, prober, "\toption rollback_probe '1'\n")
		s.mu.Lock()
		s.config.RollbackProbe.Grace = 40 * time.Millisecond
		s.config.RollbackProbe.Timeout = 100 * time.Millisecond
		s.config.RollbackProbe.Interval = 20 * time.Millisecond
		s.config.RollbackProbe.Retries = 1
		s.mu.Unlock()

		logFile := filepath.Join(t.TempDir(), "ops.log")
		installFakeUCIBin(t, cfgDir, logFile, "", "", false)

		if _, _, err := s.uciApply(context.Background(), "ops", "appr-postpass-missing", uciApplyIn{
			Changes: []UCIChange{{Config: "network", Section: "wan", Option: "proto", Value: "dhcp"}},
			Timeout: 1,
		}); err != nil {
			t.Fatalf("uciApply: %v", err)
		}
		s.mu.RLock()
		var tok, snap string
		for k, p := range s.pending {
			tok = k
			snap = p.Snapshot
		}
		s.mu.RUnlock()

		waitForCondition(t, 2*time.Second, func() bool {
			s.mu.RLock()
			defer s.mu.RUnlock()
			p, ok := s.pending[tok]
			return ok && p.ProbeStatus == probeStatusPassed
		})

		// Remove config.md5 after probe passed.
		_ = os.Remove(s.configMD5Path)
		if _, _, err := s.uciConfirm(context.Background(), "ops", tok); err == nil || !strings.Contains(err.Error(), "no longer matches") {
			t.Fatalf("expected confirm rejection when config.md5 disappears after pass, got: %v", err)
		}
		if _, statErr := os.Stat(snap); statErr != nil {
			t.Fatalf("snapshot must be preserved when config.md5 disappears: %v", statErr)
		}

		waitForCondition(t, 2*time.Second, func() bool {
			s.mu.RLock()
			defer s.mu.RUnlock()
			return len(s.pending) == 0
		})
		if got := readFile(t, filepath.Join(cfgDir, "network")); got != "original-network\n" {
			t.Fatalf("expected rollback to restore original network, got: %q", got)
		}
	})

	t.Run("unrelated_config_change_after_pass_still_confirms", func(t *testing.T) {
		withFastProbeFloor(t)
		prober := &sequenceProber{
			results: []ProbeResult{
				{OK: true, Target: "baidu.com", Latency: 5 * time.Millisecond},
				{OK: true, Target: "qq.com", Latency: 5 * time.Millisecond},
			},
		}
		s, _, cfgDir := newProbeTestServer(t, prober, "\toption rollback_probe '1'\n")
		s.mu.Lock()
		s.config.RollbackProbe.Grace = 40 * time.Millisecond
		s.config.RollbackProbe.Timeout = 100 * time.Millisecond
		s.config.RollbackProbe.Interval = 20 * time.Millisecond
		s.config.RollbackProbe.Retries = 1
		s.mu.Unlock()

		logFile := filepath.Join(t.TempDir(), "ops.log")
		installFakeUCIBin(t, cfgDir, logFile, "", "", false)

		if _, _, err := s.uciApply(context.Background(), "ops", "appr-postpass-unrelated", uciApplyIn{
			Changes: []UCIChange{{Config: "network", Section: "wan", Option: "proto", Value: "dhcp"}},
			Timeout: 60,
		}); err != nil {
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

		// Update ONLY unrelated system entry in config.md5; target network digest stays intact.
		netMD5 := md5HexString(readFile(t, filepath.Join(cfgDir, "network")))
		writeFile(t, s.configMD5Path,
			netMD5+"  /var/run/config.check/network\n"+
				md5HexString("unrelated-system-change\n")+"  /var/run/config.check/system\n")

		if _, _, err := s.uciConfirm(context.Background(), "ops", tok); err != nil {
			t.Fatalf("unrelated config.md5 change should not block confirm: %v", err)
		}
	})

	t.Run("offline_skipped_and_probe_disabled_unaffected_by_config_md5", func(t *testing.T) {
		withFastProbeFloor(t)

		// 1. Baseline offline (skipped_offline): removing config.md5 must NOT block confirm.
		sOff, _, cfgDirOff := newProbeTestServer(t, &sequenceProber{results: []ProbeResult{{OK: false, Err: "offline"}}}, "\toption rollback_probe '1'\n")
		logFile := filepath.Join(t.TempDir(), "ops.log")
		installFakeUCIBin(t, cfgDirOff, logFile, "", "", false)
		if _, _, err := sOff.uciApply(context.Background(), "ops", "appr-off-nomd5", uciApplyIn{
			Changes: []UCIChange{{Config: "network", Section: "wan", Option: "proto", Value: "pppoe"}},
			Timeout: 60,
		}); err != nil {
			t.Fatalf("offline uciApply: %v", err)
		}
		_ = os.Remove(sOff.configMD5Path)
		sOff.mu.RLock()
		var tokOff string
		for k := range sOff.pending {
			tokOff = k
		}
		sOff.mu.RUnlock()
		if _, _, err := sOff.uciConfirm(context.Background(), "ops", tokOff); err != nil {
			t.Fatalf("offline skipped confirm should succeed without config.md5: %v", err)
		}

		// 2. Probe disabled: removing config.md5 must NOT block confirm.
		sDis, _, cfgDirDis := newProbeTestServer(t, &sequenceProber{results: []ProbeResult{{OK: false, Err: "unused"}}}, "\toption rollback_probe '0'\n")
		installFakeUCIBin(t, cfgDirDis, logFile, "", "", false)
		if _, _, err := sDis.uciApply(context.Background(), "ops", "appr-dis-nomd5", uciApplyIn{
			Changes: []UCIChange{{Config: "network", Section: "wan", Option: "proto", Value: "dhcp"}},
			Timeout: 60,
		}); err != nil {
			t.Fatalf("disabled uciApply: %v", err)
		}
		_ = os.Remove(sDis.configMD5Path)
		sDis.mu.RLock()
		var tokDis string
		for k := range sDis.pending {
			tokDis = k
		}
		sDis.mu.RUnlock()
		if _, _, err := sDis.uciConfirm(context.Background(), "ops", tokDis); err != nil {
			t.Fatalf("probe-disabled confirm should succeed without config.md5: %v", err)
		}
	})

	t.Run("target_committed_without_reload_rejects_confirm_and_preserves_snapshot", func(t *testing.T) {
		withFastProbeFloor(t)
		prober := &sequenceProber{
			results: []ProbeResult{
				{OK: true, Target: "baidu.com", Latency: 5 * time.Millisecond},
				{OK: true, Target: "qq.com", Latency: 5 * time.Millisecond},
			},
		}
		s, _, cfgDir := newProbeTestServer(t, prober, "\toption rollback_probe '1'\n")
		s.mu.Lock()
		s.config.RollbackProbe.Grace = 40 * time.Millisecond
		s.config.RollbackProbe.Timeout = 100 * time.Millisecond
		s.config.RollbackProbe.Interval = 20 * time.Millisecond
		s.config.RollbackProbe.Retries = 1
		s.mu.Unlock()

		logFile := filepath.Join(t.TempDir(), "ops.log")
		installFakeUCIBin(t, cfgDir, logFile, "", "", false)

		if _, _, err := s.uciApply(context.Background(), "ops", "appr-postpass-diskcommit", uciApplyIn{
			Changes: []UCIChange{{Config: "network", Section: "wan", Option: "proto", Value: "dhcp"}},
			Timeout: 1,
		}); err != nil {
			t.Fatalf("uciApply: %v", err)
		}
		s.mu.RLock()
		var tok, snap string
		for k, p := range s.pending {
			tok = k
			snap = p.Snapshot
		}
		s.mu.RUnlock()

		waitForCondition(t, 2*time.Second, func() bool {
			s.mu.RLock()
			defer s.mu.RUnlock()
			p, ok := s.pending[tok]
			return ok && p.ProbeStatus == probeStatusPassed
		})

		// External process commits a new network config to disk WITHOUT running
		// reload_config, so /var/run/config.md5 still holds the old WAN-verified MD5.
		writeFile(t, filepath.Join(cfgDir, "network"), "external-committed-without-reload\n")

		if _, _, err := s.uciConfirm(context.Background(), "ops", tok); err == nil || !strings.Contains(err.Error(), "no longer matches") || !strings.Contains(err.Error(), "changed after WAN verification") {
			t.Fatalf("expected confirm rejection when on-disk config changed without reload, got: %v", err)
		}
		// Snapshot and pending rollback MUST be preserved.
		if _, statErr := os.Stat(snap); statErr != nil {
			t.Fatalf("snapshot must be preserved when confirm is rejected: %v", statErr)
		}
		s.mu.RLock()
		_, stillPending := s.pending[tok]
		s.mu.RUnlock()
		if !stillPending {
			t.Fatal("pending apply must remain armed after rejected confirm")
		}

		// Rollback timer fires and restores original network.
		waitForCondition(t, 2*time.Second, func() bool {
			s.mu.RLock()
			defer s.mu.RUnlock()
			return len(s.pending) == 0
		})
		if got := readFile(t, filepath.Join(cfgDir, "network")); got != "original-network\n" {
			t.Fatalf("expected rollback to restore original network, got: %q", got)
		}
	})

	t.Run("verify_live_matches_direct_timeout_bounded", func(t *testing.T) {
		withFastProbeFloor(t)
		reloadSettleDelay = 0
		md5File := filepath.Join(t.TempDir(), "config.md5")
		expected := md5HexString("network.wan.proto='dhcp'\n")
		writeFile(t, md5File, expected+"  /var/run/config.check/network\n")
		rs := &ReloadState{
			MD5FilePath:  md5File,
			ExpectedMD5s: map[string]string{"network": expected},
		}

		// Expired deadline must fail immediately without running uci show.
		now := time.Now()
		if ok, detail := rs.VerifyLiveMatches(context.Background(), now, now); ok || !strings.Contains(detail, "expired") {
			t.Fatalf("expected expired deadline rejection, got ok=%v detail=%q", ok, detail)
		}

		// Direct process timeout (`exec sleep 5` so no grandchild holds stdout)
		// must be canceled promptly at the remaining confirmation deadline.
		binDir := t.TempDir()
		slowUCI := "#!/bin/sh\nexec sleep 5\n"
		if err := os.WriteFile(filepath.Join(binDir, "uci"), []byte(slowUCI), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

		started := time.Now()
		ok, detail := rs.VerifyLiveMatches(context.Background(), started, started.Add(150*time.Millisecond))
		elapsed := time.Since(started)
		if ok || !strings.Contains(detail, "unable to verify committed config network") {
			t.Fatalf("expected timeout failure from slow uci show, got ok=%v detail=%q", ok, detail)
		}
		if elapsed > 600*time.Millisecond {
			t.Fatalf("VerifyLiveMatches blocked for %s instead of bounding to remaining deadline", elapsed)
		}
	})

	t.Run("child_holding_stdout_pipe_rejects_confirm_and_preserves_rollback", func(t *testing.T) {
		withFastProbeFloor(t)
		prober := &sequenceProber{
			results: []ProbeResult{
				{OK: true, Target: "baidu.com", Latency: 5 * time.Millisecond},
				{OK: true, Target: "qq.com", Latency: 5 * time.Millisecond},
			},
		}
		s, _, cfgDir := newProbeTestServer(t, prober, "\toption rollback_probe '1'\n")
		s.mu.Lock()
		s.config.RollbackProbe.Grace = 40 * time.Millisecond
		s.config.RollbackProbe.Timeout = 100 * time.Millisecond
		s.config.RollbackProbe.Interval = 20 * time.Millisecond
		s.config.RollbackProbe.Retries = 1
		s.mu.Unlock()

		logFile := filepath.Join(t.TempDir(), "ops.log")
		installFakeUCIBin(t, cfgDir, logFile, "", "", false)

		if _, _, err := s.uciApply(context.Background(), "ops", "appr-child-pipe", uciApplyIn{
			Changes: []UCIChange{{Config: "network", Section: "wan", Option: "proto", Value: "dhcp"}},
			Timeout: 1,
		}); err != nil {
			t.Fatalf("uciApply: %v", err)
		}
		s.mu.RLock()
		var tok, snap string
		for k, p := range s.pending {
			tok = k
			snap = p.Snapshot
		}
		s.mu.RUnlock()

		waitForCondition(t, 2*time.Second, func() bool {
			s.mu.RLock()
			defer s.mu.RUnlock()
			p, ok := s.pending[tok]
			return ok && p.ProbeStatus == probeStatusPassed
		})

		// Replace `uci` with a wrapper whose `show` subcommand prints the exact
		// matching config and exits 0, while a background child keeps stdout open
		// for 2s (longer than the 1s rollback deadline). WaitDelay must reject the
		// result promptly, preserve the snapshot, and let rollback restore network.
		binDir := t.TempDir()
		pipeHoldUCI := `#!/bin/sh
CFGDIR="` + cfgDir + `"
cmd="$1"; shift
case "$cmd" in
  show)
    cat "$CFGDIR/$1"
    sleep 2 &
    exit 0
    ;;
  revert)
    rm -f "$CFGDIR/.staged_$1"
    exit 0
    ;;
esac
exit 0
`
		if err := os.WriteFile(filepath.Join(binDir, "uci"), []byte(pipeHoldUCI), 0o755); err != nil {
			t.Fatal(err)
		}
		origPath := os.Getenv("PATH")
		t.Setenv("PATH", binDir+string(os.PathListSeparator)+origPath)

		started := time.Now()
		_, _, err := s.uciConfirm(context.Background(), "ops", tok)
		elapsed := time.Since(started)
		// Restore PATH before rollback runs fake ubus -> uci show.
		t.Setenv("PATH", origPath)

		if err == nil || !strings.Contains(err.Error(), "no longer matches") {
			t.Fatalf("expected confirm rejection when child holds stdout pipe open, got: %v", err)
		}
		if elapsed > 800*time.Millisecond {
			t.Fatalf("uciConfirm blocked for %s waiting on leaked stdout pipe", elapsed)
		}
		if _, statErr := os.Stat(snap); statErr != nil {
			t.Fatalf("snapshot must be preserved when confirm is rejected: %v", statErr)
		}
		s.mu.RLock()
		_, stillPending := s.pending[tok]
		s.mu.RUnlock()
		if !stillPending {
			t.Fatal("pending apply must remain armed after rejected confirm")
		}

		// Rollback timer fires and restores original network.
		waitForCondition(t, 2*time.Second, func() bool {
			s.mu.RLock()
			defer s.mu.RUnlock()
			return len(s.pending) == 0
		})
		if got := readFile(t, filepath.Join(cfgDir, "network")); got != "original-network\n" {
			t.Fatalf("expected rollback to restore original network, got: %q", got)
		}
	})
}

func TestUCIProbeTransientFailureThenRecoverDoesNotRollback(t *testing.T) {
	withFastProbeFloor(t)

	prober := &sequenceProber{
		results: []ProbeResult{
			{OK: true, Target: "baidu.com", Latency: 10 * time.Millisecond},  // baseline
			{OK: false, Err: "timeout"},                                      // attempt 1
			{OK: false, Err: "timeout"},                                      // attempt 2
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
	withFastProbeFloor(t)

	prober := &sequenceProber{
		results: []ProbeResult{
			{OK: false, Err: "unreachable"}, // baseline already offline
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
