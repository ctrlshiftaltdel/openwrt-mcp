package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestCompareSemver(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"0.6.0", "0.6.0", 0},
		{"v0.6.0", "0.6.0", 0},
		{"v0.7.0", "0.6.0", 1},
		{"0.6.0", "v0.7.0", -1},
		{"0.10.0", "0.9.9", 1},
		{"1.0.0", "0.99.99", 1},
		{"0.7.0", "0.7.0-rc1", 1},
		{"0.7.0-rc1", "0.7.0", -1},
		{"0.7.0-rc2", "0.7.0-rc1", 1},
	}
	for _, tc := range cases {
		if got := compareSemver(tc.a, tc.b); got != tc.want {
			t.Errorf("compareSemver(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestUpdateConfigParsing(t *testing.T) {
	dir := t.TempDir()

	// Default values when config does not exist.
	cfg, err := LoadConfig(filepath.Join(dir, "missing"))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.AutoUpdate {
		t.Fatalf("expected AutoUpdate default true")
	}
	if cfg.UpdateInterval != 7*24*time.Hour {
		t.Fatalf("expected UpdateInterval default 7d, got %s", cfg.UpdateInterval)
	}
	if cfg.UpdateRepo != defaultUpdateRepo {
		t.Fatalf("expected UpdateRepo %q, got %q", defaultUpdateRepo, cfg.UpdateRepo)
	}

	// Custom values in UCI config.
	cfgPath := filepath.Join(dir, "openwrt-mcp")
	uci := `config server
	option listen '127.0.0.1:8730'
	option auto_update '0'
	option update_interval '3d'
	option update_repo 'example/custom-mcp'
`
	if err := os.WriteFile(cfgPath, []byte(uci), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err = LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AutoUpdate {
		t.Fatalf("expected AutoUpdate=false")
	}
	if cfg.UpdateInterval != 3*24*time.Hour {
		t.Fatalf("expected UpdateInterval=72h, got %s", cfg.UpdateInterval)
	}
	if cfg.UpdateRepo != "example/custom-mcp" {
		t.Fatalf("expected UpdateRepo=example/custom-mcp, got %q", cfg.UpdateRepo)
	}

	// Plain integer days (e.g. "14") and invalid values fallback safely.
	uci2 := `config server
	option auto_update '1'
	option update_interval '14'
	option update_repo '../bad/repo'
`
	if err := os.WriteFile(cfgPath, []byte(uci2), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err = LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.AutoUpdate || cfg.UpdateInterval != 14*24*time.Hour {
		t.Fatalf("unexpected parsed config: auto=%v interval=%s", cfg.AutoUpdate, cfg.UpdateInterval)
	}
	if cfg.UpdateRepo != defaultUpdateRepo {
		t.Fatalf("invalid update_repo should fall back to default, got %q", cfg.UpdateRepo)
	}

	// Out-of-range intervals are rejected by parseUpdateInterval.
	if _, err := parseUpdateInterval("5m"); err == nil {
		t.Fatalf("expected 5m to be rejected as below minimum")
	}
	if _, err := parseUpdateInterval("400d"); err == nil {
		t.Fatalf("expected 400d to be rejected as above maximum")
	}
}

func TestParseSHA256SUMS(t *testing.T) {
	h1 := sha256Hex([]byte("one"))
	h2 := sha256Hex([]byte("two"))
	raw := fmt.Sprintf("# comment\n%s  openwrt-mcp.amd64\n%s *dist/openwrt-mcp_0.7.0_x86_64.ipk\ninvalid line\n", h1, h2)
	m := parseSHA256SUMS(raw)
	if m["openwrt-mcp.amd64"] != h1 {
		t.Fatalf("missing or wrong hash for openwrt-mcp.amd64: %q", m["openwrt-mcp.amd64"])
	}
	if m["openwrt-mcp_0.7.0_x86_64.ipk"] != h2 {
		t.Fatalf("missing or wrong hash for ipk: %q", m["openwrt-mcp_0.7.0_x86_64.ipk"])
	}
	if len(m) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(m))
	}
}

func TestSetUpdateConfig(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "openwrt-mcp")
	initial := `config server
	option listen '127.0.0.1:8730'
	option auto_update '1'
	option update_interval '7d'

config policy
	option client 'inspector'
	option profile 'observer'
	option enabled '1'
`
	if err := os.WriteFile(cfgPath, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	off := false
	if err := setUpdateConfig(cfgPath, &off, "14", "ctrlshiftaltdel/openwrt-mcp"); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AutoUpdate {
		t.Fatalf("expected AutoUpdate=false after setUpdateConfig")
	}
	if cfg.UpdateInterval != 14*24*time.Hour {
		t.Fatalf("expected UpdateInterval=14d, got %s", cfg.UpdateInterval)
	}
	if len(cfg.Policies) != 1 || cfg.Policies[0].Client != "inspector" {
		t.Fatalf("existing policy should be preserved, got %+v", cfg.Policies)
	}
}

func newMockReleaseServer(t *testing.T, tag string, files map[string][]byte, includeSums bool) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/releases/latest"):
			var assets []githubAsset
			for name, data := range files {
				assets = append(assets, githubAsset{
					Name:               name,
					BrowserDownloadURL: srv.URL + "/download/" + name,
					Size:               int64(len(data)),
				})
			}
			if includeSums {
				var sums strings.Builder
				for name, data := range files {
					fmt.Fprintf(&sums, "%s  %s\n", sha256Hex(data), name)
				}
				assets = append(assets, githubAsset{
					Name:               "SHA256SUMS",
					BrowserDownloadURL: srv.URL + "/download/SHA256SUMS",
					Size:               int64(sums.Len()),
				})
			}
			rel := githubRelease{
				TagName: tag,
				HTMLURL: "https://github.com/ctrlshiftaltdel/openwrt-mcp/releases/tag/" + tag,
				Assets:  assets,
			}
			_ = json.NewEncoder(w).Encode(rel)
		case r.URL.Path == "/download/SHA256SUMS":
			for name, data := range files {
				fmt.Fprintf(w, "%s  %s\n", sha256Hex(data), name)
			}
		case strings.HasPrefix(r.URL.Path, "/download/"):
			name := strings.TrimPrefix(r.URL.Path, "/download/")
			data, ok := files[name]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(data)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestUpdaterCheckAndApplyBinary(t *testing.T) {
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	exePath := filepath.Join(dir, "openwrt-mcp")
	if err := os.WriteFile(exePath, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}

	newBin := append([]byte{0x7f, 'E', 'L', 'F'}, []byte("new-binary-0.7.0")...)
	srv := newMockReleaseServer(t, "v0.7.0", map[string][]byte{
		"openwrt-mcp.amd64": newBin,
	}, true)

	restarted := false
	audit := NewAuditor(filepath.Join(stateDir, "audit.jsonl"), 4)
	u := NewUpdater(filepath.Join(dir, "config"), stateDir, audit)
	u.apiBaseURL = srv.URL
	u.currentVersion = "0.6.0"
	u.goarch = "amd64"
	u.goos = "linux"
	u.execPath = exePath
	u.lookPath = func(string) (string, error) { return "", os.ErrNotExist }
	u.cmdRunner = func(ctx context.Context, name string, args ...string) (string, error) {
		if len(args) == 1 && args[0] == "version" {
			return "openwrt-mcp 0.7.0\n", nil
		}
		return "", fmt.Errorf("unexpected cmd %s %v", name, args)
	}
	u.restartFunc = func() error {
		restarted = true
		return nil
	}

	cfg := &Config{AutoUpdate: true, UpdateInterval: 7 * 24 * time.Hour, UpdateRepo: defaultUpdateRepo}

	checkRes, err := u.Check(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Check failed: %v", err)
	}
	if !checkRes.UpdateAvailable || checkRes.LatestVersion != "0.7.0" {
		t.Fatalf("unexpected Check result: %+v", checkRes)
	}

	applyRes, err := u.Apply(context.Background(), cfg, false)
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if !applyRes.Updated || !restarted {
		t.Fatalf("expected Updated=true and restarted=true, got %+v restarted=%v", applyRes, restarted)
	}

	gotBin, err := os.ReadFile(exePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotBin) != string(newBin) {
		t.Fatalf("executable was not replaced atomically")
	}

	st := loadUpdateState(stateDir)
	if st.LastStatus != "updated" || st.CurrentVersion != "0.7.0" || st.LastUpdate == "" {
		t.Fatalf("unexpected persisted state: %+v", st)
	}
}

func TestUpdaterRejectsTamperedSHA256(t *testing.T) {
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	exePath := filepath.Join(dir, "openwrt-mcp")
	if err := os.WriteFile(exePath, []byte("original"), 0o755); err != nil {
		t.Fatal(err)
	}

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/ctrlshiftaltdel/openwrt-mcp/releases/latest":
			_ = json.NewEncoder(w).Encode(githubRelease{
				TagName: "v0.7.0",
				Assets: []githubAsset{
					{Name: "openwrt-mcp.amd64", BrowserDownloadURL: srv.URL + "/bin"},
					{Name: "SHA256SUMS", BrowserDownloadURL: srv.URL + "/sums"},
				},
			})
		case "/sums":
			fmt.Fprintf(w, "%s  openwrt-mcp.amd64\n", sha256Hex([]byte("expected-good-content")))
		case "/bin":
			_, _ = w.Write([]byte("tampered-content"))
		}
	}))
	defer srv.Close()

	u := NewUpdater(filepath.Join(dir, "config"), stateDir, nil)
	u.apiBaseURL = srv.URL
	u.currentVersion = "0.6.0"
	u.goarch = "amd64"
	u.goos = "linux"
	u.execPath = exePath
	u.lookPath = func(string) (string, error) { return "", os.ErrNotExist }

	cfg := &Config{AutoUpdate: true, UpdateInterval: 7 * 24 * time.Hour, UpdateRepo: defaultUpdateRepo}
	if _, err := u.Apply(context.Background(), cfg, false); err == nil || !strings.Contains(err.Error(), "SHA256 mismatch") {
		t.Fatalf("expected SHA256 mismatch error, got %v", err)
	}
	got, _ := os.ReadFile(exePath)
	if string(got) != "original" {
		t.Fatalf("binary must remain untouched on checksum mismatch")
	}
}

func TestUpdaterRejectsMissingSHA256SUMS(t *testing.T) {
	dir := t.TempDir()
	srv := newMockReleaseServer(t, "v0.7.0", map[string][]byte{
		"openwrt-mcp.amd64": []byte("payload"),
	}, false)

	u := NewUpdater(filepath.Join(dir, "config"), filepath.Join(dir, "state"), nil)
	u.apiBaseURL = srv.URL
	u.currentVersion = "0.6.0"
	u.goarch = "amd64"
	u.lookPath = func(string) (string, error) { return "", os.ErrNotExist }

	cfg := &Config{AutoUpdate: true, UpdateInterval: 7 * 24 * time.Hour, UpdateRepo: defaultUpdateRepo}
	if _, err := u.Apply(context.Background(), cfg, false); err == nil || !strings.Contains(err.Error(), "missing SHA256SUMS") {
		t.Fatalf("expected missing SHA256SUMS error, got %v", err)
	}
}

func TestUpdaterApplyOpkgWithLuci(t *testing.T) {
	dir := t.TempDir()
	srv := newMockReleaseServer(t, "v0.7.0", map[string][]byte{
		"openwrt-mcp_0.7.0_x86_64.ipk":       []byte("fake-core-ipk"),
		"luci-app-openwrt-mcp_0.7.0_all.ipk": []byte("fake-luci-ipk"),
	}, true)

	var installedArgs []string
	u := NewUpdater(filepath.Join(dir, "config"), filepath.Join(dir, "state"), nil)
	u.apiBaseURL = srv.URL
	u.currentVersion = "0.6.0"
	u.goarch = "amd64"
	u.lookPath = func(name string) (string, error) {
		if name == "opkg" {
			return "/bin/opkg", nil
		}
		return "", os.ErrNotExist
	}
	u.cmdRunner = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "opkg" && len(args) == 2 && args[0] == "status" {
			return "Package: " + args[1] + "\nStatus: install user installed\n", nil
		}
		if name == "opkg" && len(args) >= 2 && args[0] == "install" {
			installedArgs = append([]string(nil), args...)
			return "Upgrading openwrt-mcp", nil
		}
		return "", fmt.Errorf("unexpected cmd %s %v", name, args)
	}
	u.restartFunc = func() error { return nil }

	cfg := &Config{AutoUpdate: true, UpdateInterval: 7 * 24 * time.Hour, UpdateRepo: defaultUpdateRepo}
	res, err := u.Apply(context.Background(), cfg, false)
	if err != nil {
		t.Fatalf("Apply opkg failed: %v", err)
	}
	if !res.Updated || res.InstallMethod != "opkg" {
		t.Fatalf("unexpected result: %+v", res)
	}
	if len(installedArgs) != 3 || !strings.HasSuffix(installedArgs[1], "openwrt-mcp_0.7.0_x86_64.ipk") || !strings.HasSuffix(installedArgs[2], "luci-app-openwrt-mcp_0.7.0_all.ipk") {
		t.Fatalf("unexpected opkg install args: %v", installedArgs)
	}
}

func TestUpdaterApplyApkWithLuci(t *testing.T) {
	dir := t.TempDir()
	srv := newMockReleaseServer(t, "v0.7.0", map[string][]byte{
		"openwrt-mcp-0.7.0-r1.x86_64.apk":          []byte("fake-core-apk"),
		"luci-app-openwrt-mcp-0.7.0-r1.noarch.apk": []byte("fake-luci-apk"),
	}, true)

	var installedArgs []string
	u := NewUpdater(filepath.Join(dir, "config"), filepath.Join(dir, "state"), nil)
	u.apiBaseURL = srv.URL
	u.currentVersion = "0.6.0"
	u.goarch = "amd64"
	u.lookPath = func(name string) (string, error) {
		if name == "apk" {
			return "/usr/bin/apk", nil
		}
		return "", os.ErrNotExist
	}
	u.cmdRunner = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "apk" && len(args) == 3 && args[0] == "info" && args[1] == "-e" {
			return args[2], nil
		}
		if name == "apk" && len(args) >= 4 && args[0] == "add" {
			installedArgs = append([]string(nil), args...)
			return "OK", nil
		}
		return "", fmt.Errorf("unexpected cmd %s %v", name, args)
	}
	u.restartFunc = func() error { return nil }

	cfg := &Config{AutoUpdate: true, UpdateInterval: 7 * 24 * time.Hour, UpdateRepo: defaultUpdateRepo}
	res, err := u.Apply(context.Background(), cfg, false)
	if err != nil {
		t.Fatalf("Apply apk failed: %v", err)
	}
	if !res.Updated || res.InstallMethod != "apk" {
		t.Fatalf("unexpected result: %+v", res)
	}
	if len(installedArgs) != 5 || installedArgs[1] != "--allow-untrusted" || installedArgs[2] != "--upgrade" {
		t.Fatalf("unexpected apk args: %v", installedArgs)
	}
}

func TestUpdaterDefersDuringActiveRollback(t *testing.T) {
	dir := t.TempDir()
	u := NewUpdater(filepath.Join(dir, "config"), filepath.Join(dir, "state"), nil)
	u.isBusyFunc = func() (bool, string) { return true, "UCI rollback countdown is active" }

	cfg := &Config{AutoUpdate: true, UpdateInterval: 7 * 24 * time.Hour, UpdateRepo: defaultUpdateRepo}
	res, err := u.Apply(context.Background(), cfg, false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.Deferred || res.Updated {
		t.Fatalf("expected deferred=true, updated=false, got %+v", res)
	}
}

func TestUpdaterSchedulerInterval(t *testing.T) {
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")

	var mu sync.Mutex
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(githubRelease{TagName: "v0.6.0"})
	}))
	defer srv.Close()

	baseNow := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	curNow := baseNow

	u := NewUpdater(filepath.Join(dir, "config"), stateDir, nil)
	u.apiBaseURL = srv.URL
	u.currentVersion = "0.6.0"
	u.lookPath = func(string) (string, error) { return "", os.ErrNotExist }
	u.nowFunc = func() time.Time { return curNow }

	cfg := &Config{AutoUpdate: true, UpdateInterval: 7 * 24 * time.Hour, UpdateRepo: defaultUpdateRepo}

	// First run: no previous check -> runs immediately.
	u.maybeRunScheduledUpdate(context.Background(), cfg)
	if calls != 1 {
		t.Fatalf("expected 1 check on first run, got %d", calls)
	}

	// 6 days later: within 7d interval -> skipped.
	curNow = baseNow.Add(6 * 24 * time.Hour)
	u.maybeRunScheduledUpdate(context.Background(), cfg)
	if calls != 1 {
		t.Fatalf("expected skip before 7d elapsed, got %d calls", calls)
	}

	// Disabled: even 10 days later -> skipped.
	curNow = baseNow.Add(10 * 24 * time.Hour)
	cfgDisabled := &Config{AutoUpdate: false, UpdateInterval: 7 * 24 * time.Hour, UpdateRepo: defaultUpdateRepo}
	u.maybeRunScheduledUpdate(context.Background(), cfgDisabled)
	if calls != 1 {
		t.Fatalf("expected skip when auto_update disabled, got %d calls", calls)
	}

	// Enabled + 7 days elapsed -> runs again.
	u.maybeRunScheduledUpdate(context.Background(), cfg)
	if calls != 2 {
		t.Fatalf("expected 2nd check after 7d elapsed, got %d", calls)
	}
}
