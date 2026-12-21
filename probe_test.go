package main

import (
	"bytes"
	"context"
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
	origSettle := reloadSettleDelay
	origPoll := reloadPollInterval
	minEffectiveProbeGrace = 0
	probeConfirmReserve = 0
	reloadSettleDelay = 30 * time.Millisecond
	reloadPollInterval = 10 * time.Millisecond
	t.Cleanup(func() {
		minEffectiveProbeGrace = origGrace
		probeConfirmReserve = origReserve
		reloadSettleDelay = origSettle
		reloadPollInterval = origPoll
	})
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
	cfg := defaultProbeConfig() // grace=15s, interval=5s, timeout=3s, retries=3, confirmReserve=5s

	// 3s and 18s windows cannot fit grace(15s) + probe(3s) + confirmReserve(5s) = 23s.
	for _, short := range []time.Duration{3 * time.Second, 18 * time.Second, 22 * time.Second} {
		if _, _, _, _, err := planProbeSchedule(cfg, short); err == nil {
			t.Fatalf("expected timeout %s to be rejected as too short", short)
		}
	}

	// 30s window: budget=25s -> 1 retry needs 18s (fits), 2 retries need 15+6+5=26s (exceeds).
	grace, interval, pto, retries, err := planProbeSchedule(cfg, 30*time.Second)
	if err != nil {
		t.Fatalf("30s window should fit 1 retry: %v", err)
	}
	if grace != 15*time.Second || interval != 5*time.Second || pto != 3*time.Second || retries != 1 {
		t.Fatalf("unexpected 30s schedule: grace=%s interval=%s timeout=%s retries=%d", grace, interval, pto, retries)
	}

	// 39s window: budget=34s -> 3 retries need 15 + 3*3 + 2*5 = 34s (exact fit).
	_, _, _, retries39, err := planProbeSchedule(cfg, 39*time.Second)
	if err != nil || retries39 != 3 {
		t.Fatalf("expected 39s window to fit 3 retries, got retries=%d err=%v", retries39, err)
	}

	// 90s default window: fits all 3 retries with full grace.
	grace90, _, _, retries90, err := planProbeSchedule(cfg, 90*time.Second)
	if err != nil || grace90 != 15*time.Second || retries90 != 3 {
		t.Fatalf("expected 90s window to fit 3 retries with 15s grace, got grace=%s retries=%d err=%v", grace90, retries90, err)
	}

	// Even if cfg.Grace is 0, production floor keeps grace >= 5s (> rpcd 2s + procd 1s trigger delay).
	zeroGrace := cfg
	zeroGrace.Grace = 0
	if _, _, _, _, err := planProbeSchedule(zeroGrace, 10*time.Second); err == nil {
		t.Fatal("expected 10s window to be rejected under 5s reload grace floor")
	}
	g, _, _, _, err := planProbeSchedule(zeroGrace, 20*time.Second)
	if err != nil || g < 5*time.Second {
		t.Fatalf("expected grace >= 5s floor, got grace=%s err=%v", g, err)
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

	waitForCondition(t, 3*time.Second, func() bool {
		s2.mu.RLock()
		defer s2.mu.RUnlock()
		return len(s2.pending) == 0
	})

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
			md5File := filepath.Join(t.TempDir(), "config.md5")
			oldSum, err := fileMD5Hex(filepath.Join(cfgDir, "network"))
			if err != nil {
				t.Fatal(err)
			}
			writeFile(t, md5File, oldSum+"  "+filepath.Join(cfgDir, "network")+"\n")
			s.configMD5Path = md5File

			s.mu.Lock()
			s.config.RollbackProbe.Grace = 60 * time.Millisecond
			s.config.RollbackProbe.Interval = 20 * time.Millisecond
			s.config.RollbackProbe.Retries = 2
			s.mu.Unlock()

			logFile := filepath.Join(t.TempDir(), "ops.log")
			installFakeUCIBin(t, cfgDir, logFile, "", "", false)

			// Stub ubus records when reload_config was invoked so we time from that event.
			reloadMarker := filepath.Join(t.TempDir(), "reload_called")
			binDir := t.TempDir()
			ubusScript := `#!/bin/sh
if [ "$1" = "call" ] && [ "$2" = "uci" ] && [ "$3" = "reload_config" ]; then
  touch "` + reloadMarker + `"
fi
echo '{}'
`
			if err := os.WriteFile(filepath.Join(binDir, "ubus"), []byte(ubusScript), 0o755); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

			_, _, err = s.uciApply(context.Background(), "ops", "appr-late-"+tc.name, uciApplyIn{
				Changes: []UCIChange{{Config: "network", Section: "wan", Option: "proto", Value: "newval"}},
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

			// Now simulate /sbin/reload_config finishing and the new config taking effect.
			newSum, err := fileMD5Hex(filepath.Join(cfgDir, "network"))
			if err != nil {
				t.Fatal(err)
			}
			mu.Lock()
			effective = true
			mu.Unlock()
			writeFile(t, md5File, newSum+"  "+filepath.Join(cfgDir, "network")+"\n")

			if tc.breakAfter {
				waitForCondition(t, 2*time.Second, func() bool {
					s.mu.RLock()
					defer s.mu.RUnlock()
					return len(s.pending) == 0
				})
				if got := readFile(t, filepath.Join(cfgDir, "network")); got != "original-network\n" {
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
