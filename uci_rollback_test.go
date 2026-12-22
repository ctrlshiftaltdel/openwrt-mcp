package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// installFakeUCIBin puts stub `uci` and `ubus` executables on PATH that operate on cfgDir.
// failOnCommit (if non-empty) causes `uci commit <name>` to fail after writing.
// failOnReload causes `ubus call uci reload_config` to fail.
func installFakeUCIBin(t *testing.T, cfgDir, logFile, failOnStage, failOnCommit string, failOnReload bool) {
	t.Helper()
	binDir := t.TempDir()
	uciScript := `#!/bin/sh
set -eu
CFGDIR="` + cfgDir + `"
LOGFILE="` + logFile + `"
FAIL_STAGE="` + failOnStage + `"
FAIL_COMMIT="` + failOnCommit + `"
echo "uci $*" >> "$LOGFILE"
cmd="$1"
shift
case "$cmd" in
  changes)
    for f in "$CFGDIR"/.staged_*; do
      [ -f "$f" ] && cat "$f"
    done
    exit 0
    ;;
  set)
    arg="$1"
    key="${arg%%=*}"
    cfg="${key%%.*}"
    if [ -n "$FAIL_STAGE" ] && [ "$key" = "$FAIL_STAGE" ]; then
      echo "simulated stage failure on $key" >&2
      exit 1
    fi
    echo "$arg" >> "$CFGDIR/.staged_$cfg"
    ;;
  delete)
    key="$1"
    cfg="${key%%.*}"
    echo "delete:$key" >> "$CFGDIR/.staged_$cfg"
    ;;
  revert)
    cfg="$1"
    rm -f "$CFGDIR/.staged_$cfg"
    ;;
  commit)
    cfg="$1"
    if [ -n "$FAIL_COMMIT" ] && [ "$cfg" = "$FAIL_COMMIT" ]; then
      echo "simulated commit failure on $cfg" >&2
      exit 1
    fi
    if [ -f "$CFGDIR/.staged_$cfg" ]; then
      cat "$CFGDIR/.staged_$cfg" >> "$CFGDIR/$cfg"
      rm -f "$CFGDIR/.staged_$cfg"
    fi
    ;;
  show)
    cfg="$1"
    if [ -f "$CFGDIR/.show_$cfg" ]; then
      cat "$CFGDIR/.show_$cfg"
    elif [ -f "$CFGDIR/$cfg" ]; then
      cat "$CFGDIR/$cfg"
    else
      echo "uci: Entry not found" >&2
      exit 1
    fi
    ;;
esac
`
	reloadExit := "0"
	if failOnReload {
		reloadExit = "1"
	}
	ubusScript := `#!/bin/sh
echo "ubus $*" >> "` + logFile + `"
if [ "$1" = "call" ] && [ "$2" = "uci" ] && [ "$3" = "reload_config" ]; then
  if [ "` + reloadExit + `" != "0" ]; then
    exit ` + reloadExit + `
  fi
  if [ -n "${OPENWRT_MCP_TEST_MD5FILE:-}" ] && [ -f "${OPENWRT_MCP_TEST_MD5FILE}" ]; then
    tmp="${OPENWRT_MCP_TEST_MD5FILE}.tmp"
    : > "$tmp"
    for f in "` + cfgDir + `"/*; do
      [ -f "$f" ] || continue
      name="${f##*/}"
      if command -v md5sum >/dev/null 2>&1; then
        sum=$(uci show "$name" 2>/dev/null | md5sum | awk '{print $1}')
      else
        sum=$(uci show "$name" 2>/dev/null | md5 -q)
      fi
      printf '%s  /var/run/config.check/%s\n' "$sum" "$name" >> "$tmp"
    done
    mv "$tmp" "$OPENWRT_MCP_TEST_MD5FILE"
  fi
  echo '{}'
  exit 0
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
}

func newTestUCIServer(t *testing.T) (*Server, string, string) {
	t.Helper()
	stateDir := t.TempDir()
	cfgDir := t.TempDir()
	cfgFile := filepath.Join(stateDir, "openwrt-mcp.cfg")
	writeFile(t, cfgFile, "config server\n\toption audit '"+filepath.Join(stateDir, "audit.jsonl")+"'\n\toption rollback_probe '0'\n")
	writeFile(t, filepath.Join(cfgDir, "network"), "original-network\n")
	writeFile(t, filepath.Join(cfgDir, "dhcp"), "original-dhcp\n")
	s, err := NewServer(cfgFile, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	s.uciConfigDir = cfgDir
	return s, stateDir, cfgDir
}

func TestUCIPersistentSnapshotAndClientBoundConfirm(t *testing.T) {
	s, stateDir, cfgDir := newTestUCIServer(t)
	logFile := filepath.Join(t.TempDir(), "ops.log")
	installFakeUCIBin(t, cfgDir, logFile, "", "", false)

	out, _, err := s.uciApply(context.Background(), "ops-a", "appr-123", uciApplyIn{
		Changes: []UCIChange{
			{Config: "network", Section: "lan", Option: "ipaddr", Value: "192.168.10.1"},
			{Config: "dhcp", Section: "pi", Option: "ip", Value: "192.168.10.50"},
		},
		Timeout: 60,
	})
	if err != nil {
		t.Fatalf("uciApply: %v", err)
	}
	if !strings.Contains(out, "ROLLBACK ARMED") {
		t.Fatalf("unexpected output: %s", out)
	}

	// Verify snapshot is stored inside stateDir/snapshots (persistent), NOT /tmp.
	s.mu.RLock()
	var tok string
	var snap string
	for k, p := range s.pending {
		tok = k
		snap = p.Snapshot
	}
	s.mu.RUnlock()
	if !strings.HasPrefix(snap, filepath.Join(stateDir, "snapshots")) {
		t.Fatalf("snapshot not stored in persistent statePath: %s", snap)
	}
	if _, err := os.Stat(snap); err != nil {
		t.Fatalf("snapshot missing on disk: %v", err)
	}

	// Wrong client cannot confirm another client's pending apply.
	if _, _, err := s.uciConfirm(context.Background(), "ops-b", tok); err == nil || !strings.Contains(err.Error(), "belongs to client") {
		t.Fatalf("expected client-binding error, got: %v", err)
	}

	// Concurrent apply while pending is rejected.
	if _, _, err := s.uciApply(context.Background(), "ops-a", "appr-456", uciApplyIn{
		Changes: []UCIChange{{Config: "dhcp", Section: "lan", Option: "start", Value: "100"}},
	}); err == nil {
		t.Fatal("expected busy error on concurrent apply")
	}

	// Originating client confirms cleanly.
	if _, _, err := s.uciConfirm(context.Background(), "ops-a", tok); err != nil {
		t.Fatalf("uciConfirm: %v", err)
	}
	if _, err := os.Stat(snap); !os.IsNotExist(err) {
		t.Fatalf("snapshot should be removed after confirm")
	}
	if _, err := os.Stat(s.pendingPath()); !os.IsNotExist(err) {
		t.Fatalf("pending.json should be removed after confirm")
	}
}

func TestUCIPartialCommitFailureRestoresAllConfigs(t *testing.T) {
	s, _, cfgDir := newTestUCIServer(t)
	logFile := filepath.Join(t.TempDir(), "ops.log")
	// network commits, then dhcp fails commit -> BOTH network and dhcp must be restored!
	installFakeUCIBin(t, cfgDir, logFile, "", "network", false)

	_, _, err := s.uciApply(context.Background(), "ops", "appr-1", uciApplyIn{
		Changes: []UCIChange{
			{Config: "dhcp", Section: "pi", Option: "ip", Value: "192.168.10.50"},
			{Config: "network", Section: "lan", Option: "ipaddr", Value: "192.168.10.1"},
		},
	})
	if err == nil {
		t.Fatal("expected commit failure")
	}
	// dhcp was committed first (sorted order: dhcp, network), then network failed.
	// dhcp MUST have been restored back to original-dhcp!
	if got := readFile(t, filepath.Join(cfgDir, "dhcp")); got != "original-dhcp\n" {
		t.Fatalf("dhcp was not restored after partial commit failure: %q", got)
	}
	if got := readFile(t, filepath.Join(cfgDir, "network")); got != "original-network\n" {
		t.Fatalf("network was modified: %q", got)
	}
	if _, err := os.Stat(s.pendingPath()); !os.IsNotExist(err) {
		t.Fatal("pending.json should be cleaned up after successful rollback of failed commit")
	}
}

func TestUCIPartialStageFailureRevertsAllConfigs(t *testing.T) {
	s, _, cfgDir := newTestUCIServer(t)
	logFile := filepath.Join(t.TempDir(), "ops.log")
	installFakeUCIBin(t, cfgDir, logFile, "network.lan.ipaddr", "", false)

	_, _, err := s.uciApply(context.Background(), "ops", "appr-2", uciApplyIn{
		Changes: []UCIChange{
			{Config: "dhcp", Section: "pi", Option: "ip", Value: "192.168.10.50"},
			{Config: "network", Section: "lan", Option: "ipaddr", Value: "192.168.10.1"},
		},
	})
	if err == nil {
		t.Fatal("expected staging failure")
	}
	// Staged file for dhcp must also be reverted, not left behind!
	if _, err := os.Stat(filepath.Join(cfgDir, ".staged_dhcp")); !os.IsNotExist(err) {
		t.Fatal("staged dhcp file was not reverted when later config failed staging")
	}
}

func TestUCIStartupRecoveryAndFailedRecoveryPreservesData(t *testing.T) {
	s, stateDir, cfgDir := newTestUCIServer(t)
	logFile := filepath.Join(t.TempDir(), "ops.log")
	installFakeUCIBin(t, cfgDir, logFile, "", "", false)

	_, _, err := s.uciApply(context.Background(), "ops", "appr-reboot", uciApplyIn{
		Changes: []UCIChange{
			{Config: "network", Section: "lan", Option: "ipaddr", Value: "10.0.0.1"},
		},
		Timeout: 300,
	})
	if err != nil {
		t.Fatalf("uciApply: %v", err)
	}
	// Stop timer to simulate daemon crash / router reboot before timeout.
	s.mu.Lock()
	for _, p := range s.pending {
		p.timer.Stop()
	}
	s.mu.Unlock()

	if !strings.Contains(readFile(t, filepath.Join(cfgDir, "network")), "10.0.0.1") {
		t.Fatal("expected committed change before recovery")
	}

	// Simulate restart where snapshot extraction fails (unwritable/missing config dir) ->
	// must preserve pending.json & snapshot, mark RollbackFailed, and block uci_confirm!
	s2 := &Server{
		statePath:    stateDir,
		uciConfigDir: filepath.Join(stateDir, "does-not-exist"),
		audit:        NewAuditor(filepath.Join(stateDir, "audit.jsonl"), 1),
		pending:      map[string]*pendingApply{},
	}
	s2.recoverPending()
	if _, err := os.Stat(s2.pendingPath()); err != nil {
		t.Fatalf("pending.json was deleted despite failed recovery: %v", err)
	}
	raw, _ := os.ReadFile(s2.pendingPath())
	var failed []*pendingApply
	if err := json.Unmarshal(raw, &failed); err != nil || len(failed) != 1 || failed[0].LastError == "" || !failed[0].RollbackFailed {
		t.Fatalf("expected failed entry with LastError and RollbackFailed preserved, got: %s", string(raw))
	}
	if _, err := os.Stat(failed[0].Snapshot); err != nil {
		t.Fatalf("snapshot was deleted despite failed recovery: %v", err)
	}
	if _, _, err := s2.uciConfirm(context.Background(), "ops", failed[0].Token); err == nil || !strings.Contains(err.Error(), "automatic rollback failed") {
		t.Fatalf("expected uciConfirm to refuse failed-rollback entry, got: %v", err)
	}

	// Now simulate healthy restart -> recovery succeeds and cleans up.
	s2.uciConfigDir = cfgDir
	s2.pending = map[string]*pendingApply{}
	s2.recoverPending()
	if got := readFile(t, filepath.Join(cfgDir, "network")); got != "original-network\n" {
		t.Fatalf("network not restored on recovery: %q", got)
	}
	if _, err := os.Stat(s2.pendingPath()); !os.IsNotExist(err) {
		t.Fatal("pending.json should be removed after successful recovery")
	}

	// Verify uciChangeConfigs strips values and redactLogLine handles quoted & repeated secrets.
	if cfgs := uciChangeConfigs("wireless.@wifi-iface[0].key='SuperSecretPSK'\n-network.lan.ipaddr\n"); strings.Join(cfgs, ",") != "network,wireless" {
		t.Fatalf("unexpected uciChangeConfigs: %v", cfgs)
	}
	redactedLine := redactLogLine(`auth password="s1" and password='s2' and bearer tok123 bearer tok456`)
	if strings.Contains(redactedLine, "s1") || strings.Contains(redactedLine, "s2") || strings.Contains(redactedLine, "tok123") || strings.Contains(redactedLine, "tok456") {
		t.Fatalf("redactLogLine leaked secret: %s", redactedLine)
	}

	// Verify automatic timer rollback works end-to-end.
	s3, _, cfgDir3 := newTestUCIServer(t)
	installFakeUCIBin(t, cfgDir3, logFile, "", "", false)
	if _, _, err := s3.uciApply(context.Background(), "ops", "appr-timer", uciApplyIn{
		Changes: []UCIChange{{Config: "dhcp", Section: "pi", Option: "ip", Value: "10.0.0.5"}},
		Timeout: 1,
	}); err != nil {
		t.Fatalf("uciApply timer test: %v", err)
	}
	time.Sleep(1500 * time.Millisecond)
	if got := readFile(t, filepath.Join(cfgDir3, "dhcp")); got != "original-dhcp\n" {
		t.Fatalf("timer rollback did not restore dhcp: %q", got)
	}
}
