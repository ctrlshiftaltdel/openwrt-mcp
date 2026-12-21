package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultGitHubAPIBase   = "https://api.github.com"
	maxAPIResponseBytes    = 1 << 20  // 1 MiB
	maxChecksumsBytes      = 64 << 10 // 64 KiB
	maxDownloadAssetBytes  = 32 << 20 // 32 MiB
	updateLockStaleAfter   = 15 * time.Minute
	defaultSchedulerTick   = 15 * time.Minute
	defaultStartupGrace    = 2 * time.Minute
	defaultAPITimeout      = 30 * time.Second
	defaultDownloadTimeout = 5 * time.Minute
)

// UpdateState is persisted at <statePath>/update-state.json (mode 0600) so the
// update schedule survives daemon restarts and router reboots.
type UpdateState struct {
	CurrentVersion  string `json:"current_version,omitempty"`
	LatestVersion   string `json:"latest_version,omitempty"`
	UpdateAvailable bool   `json:"update_available"`
	InstallMethod   string `json:"install_method,omitempty"`
	ReleaseURL      string `json:"release_url,omitempty"`
	LastCheck       string `json:"last_check,omitempty"`
	LastUpdate      string `json:"last_update,omitempty"`
	LastStatus      string `json:"last_status,omitempty"`
	LastError       string `json:"last_error,omitempty"`
}

// UpdateResult is the structured outcome of Check or Apply, suitable for both CLI and LuCI JSON.
type UpdateResult struct {
	OK              bool   `json:"ok"`
	CurrentVersion  string `json:"current_version"`
	LatestVersion   string `json:"latest_version,omitempty"`
	UpdateAvailable bool   `json:"update_available"`
	Updated         bool   `json:"updated"`
	Deferred        bool   `json:"deferred,omitempty"`
	InstallMethod   string `json:"install_method,omitempty"`
	ReleaseURL      string `json:"release_url,omitempty"`
	Message         string `json:"message,omitempty"`
	Error           string `json:"error,omitempty"`
}

type githubRelease struct {
	TagName    string        `json:"tag_name"`
	Draft      bool          `json:"draft"`
	Prerelease bool          `json:"prerelease"`
	HTMLURL    string        `json:"html_url"`
	Assets     []githubAsset `json:"assets"`
}

type githubAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Size               int64  `json:"size"`
}

// Updater checks GitHub Releases and updates openwrt-mcp via apk, opkg, or atomic binary swap.
type Updater struct {
	statePath      string
	configPath     string
	apiBaseURL     string
	currentVersion string
	goarch         string
	goos           string
	execPath       string
	httpClient     *http.Client
	downloadClient *http.Client
	cmdRunner      func(ctx context.Context, name string, args ...string) (string, error)
	lookPath       func(file string) (string, error)
	restartFunc    func() error
	isBusyFunc     func() (bool, string)
	nowFunc        func() time.Time
	audit          *Auditor

	schedulerTick time.Duration
	startupGrace  time.Duration

	mu sync.Mutex
}

func NewUpdater(configPath, statePath string, audit *Auditor) *Updater {
	exe, _ := os.Executable()
	if resolved, err := filepath.EvalSymlinks(exe); err == nil && resolved != "" {
		exe = resolved
	}
	return &Updater{
		statePath:      statePath,
		configPath:     configPath,
		apiBaseURL:     defaultGitHubAPIBase,
		currentVersion: version,
		goarch:         runtime.GOARCH,
		goos:           runtime.GOOS,
		execPath:       exe,
		httpClient:     &http.Client{Timeout: defaultAPITimeout},
		downloadClient: &http.Client{Timeout: defaultDownloadTimeout},
		cmdRunner:      defaultUpdaterRun,
		lookPath:       exec.LookPath,
		restartFunc:    defaultRestartService,
		nowFunc:        time.Now,
		audit:          audit,
		schedulerTick:  defaultSchedulerTick,
		startupGrace:   defaultStartupGrace,
	}
}

func defaultUpdaterRun(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func defaultRestartService() error {
	initScript := "/etc/init.d/openwrt-mcp"
	if _, err := os.Stat(initScript); err != nil {
		return nil
	}
	cmd := exec.Command("sh", "-c", "sleep 1; /etc/init.d/openwrt-mcp restart >/dev/null 2>&1 &")
	return cmd.Start()
}

func (u *Updater) now() time.Time {
	if u.nowFunc != nil {
		return u.nowFunc()
	}
	return time.Now()
}

func (u *Updater) stateFile() string {
	return filepath.Join(u.statePath, "update-state.json")
}

func (u *Updater) lockFile() string {
	return filepath.Join(u.statePath, "update.lock")
}

func loadUpdateState(statePath string) UpdateState {
	b, err := os.ReadFile(filepath.Join(statePath, "update-state.json"))
	if err != nil {
		return UpdateState{}
	}
	var st UpdateState
	if json.Unmarshal(b, &st) != nil {
		return UpdateState{}
	}
	return st
}

func (u *Updater) saveState(st UpdateState) error {
	if err := os.MkdirAll(u.statePath, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := u.stateFile() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, u.stateFile())
}

func (u *Updater) acquireFileLock() (func(), error) {
	if err := os.MkdirAll(u.statePath, 0o700); err != nil {
		return nil, err
	}
	lp := u.lockFile()
	for attempt := 0; attempt < 2; attempt++ {
		f, err := os.OpenFile(lp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			fmt.Fprintf(f, "%d %s\n", os.Getpid(), u.now().UTC().Format(time.RFC3339))
			_ = f.Close()
			return func() { _ = os.Remove(lp) }, nil
		}
		if !os.IsExist(err) {
			return nil, err
		}
		// Reclaim stale lock if the previous updater crashed.
		if info, statErr := os.Stat(lp); statErr == nil && u.now().Sub(info.ModTime()) > updateLockStaleAfter {
			_ = os.Remove(lp)
			continue
		}
		return nil, fmt.Errorf("another update operation is already in progress")
	}
	return nil, fmt.Errorf("another update operation is already in progress")
}

// Check queries GitHub Releases for the latest stable version and persists the result.
func (u *Updater) Check(ctx context.Context, cfg *Config) (UpdateResult, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.checkLocked(ctx, cfg)
}

func (u *Updater) checkLocked(ctx context.Context, cfg *Config) (UpdateResult, error) {
	repo := cfg.UpdateRepo
	if repo == "" {
		repo = defaultUpdateRepo
	}
	if err := validateUpdateRepo(repo); err != nil {
		return UpdateResult{OK: false, CurrentVersion: u.currentVersion, Error: err.Error()}, err
	}

	method, _ := u.detectInstallMethod(ctx)
	st := loadUpdateState(u.statePath)
	st.CurrentVersion = u.currentVersion
	st.InstallMethod = method
	st.LastCheck = u.now().UTC().Format(time.RFC3339)

	rel, err := u.fetchLatestRelease(ctx, repo)
	if err != nil {
		st.LastStatus = "error"
		st.LastError = firstLine(err.Error())
		_ = u.saveState(st)
		return UpdateResult{
			OK:             false,
			CurrentVersion: u.currentVersion,
			InstallMethod:  method,
			Error:          st.LastError,
		}, err
	}

	latest := normalizeVersion(rel.TagName)
	avail := compareSemver(latest, u.currentVersion) > 0
	st.LatestVersion = latest
	st.UpdateAvailable = avail
	st.ReleaseURL = rel.HTMLURL
	st.LastError = ""
	if avail {
		st.LastStatus = "update_available"
	} else {
		st.LastStatus = "up_to_date"
	}
	_ = u.saveState(st)

	msg := fmt.Sprintf("up to date (%s)", u.currentVersion)
	if avail {
		msg = fmt.Sprintf("update available: %s -> %s", u.currentVersion, latest)
	}
	return UpdateResult{
		OK:              true,
		CurrentVersion:  u.currentVersion,
		LatestVersion:   latest,
		UpdateAvailable: avail,
		InstallMethod:   method,
		ReleaseURL:      rel.HTMLURL,
		Message:         msg,
	}, nil
}

// Apply checks GitHub for the latest release and installs it if newer (or if force is true).
func (u *Updater) Apply(ctx context.Context, cfg *Config, force bool) (UpdateResult, error) {
	u.mu.Lock()
	defer u.mu.Unlock()

	releaseLock, err := u.acquireFileLock()
	if err != nil {
		return UpdateResult{OK: false, CurrentVersion: u.currentVersion, Error: err.Error()}, err
	}
	defer releaseLock()

	// Never interrupt an active UCI rollback transaction.
	if busy, reason := u.checkBusy(); busy {
		st := loadUpdateState(u.statePath)
		st.CurrentVersion = u.currentVersion
		st.LastCheck = u.now().UTC().Format(time.RFC3339)
		st.LastStatus = "deferred"
		st.LastError = reason
		_ = u.saveState(st)
		u.recordAudit(OutcomeOK, "deferred: "+reason, "")
		return UpdateResult{
			OK:             true,
			CurrentVersion: u.currentVersion,
			Deferred:       true,
			Message:        "update deferred: " + reason,
		}, nil
	}

	repo := cfg.UpdateRepo
	if repo == "" {
		repo = defaultUpdateRepo
	}
	if err := validateUpdateRepo(repo); err != nil {
		return UpdateResult{OK: false, CurrentVersion: u.currentVersion, Error: err.Error()}, err
	}

	method, hasLuci := u.detectInstallMethod(ctx)
	st := loadUpdateState(u.statePath)
	st.CurrentVersion = u.currentVersion
	st.InstallMethod = method
	st.LastCheck = u.now().UTC().Format(time.RFC3339)

	rel, err := u.fetchLatestRelease(ctx, repo)
	if err != nil {
		st.LastStatus = "error"
		st.LastError = firstLine(err.Error())
		_ = u.saveState(st)
		u.recordAudit(OutcomeError, "check failed", st.LastError)
		return UpdateResult{
			OK:             false,
			CurrentVersion: u.currentVersion,
			InstallMethod:  method,
			Error:          st.LastError,
		}, err
	}

	latest := normalizeVersion(rel.TagName)
	avail := compareSemver(latest, u.currentVersion) > 0
	st.LatestVersion = latest
	st.UpdateAvailable = avail
	st.ReleaseURL = rel.HTMLURL

	if !avail && !force {
		st.LastStatus = "up_to_date"
		st.LastError = ""
		_ = u.saveState(st)
		return UpdateResult{
			OK:              true,
			CurrentVersion:  u.currentVersion,
			LatestVersion:   latest,
			UpdateAvailable: false,
			InstallMethod:   method,
			ReleaseURL:      rel.HTMLURL,
			Message:         fmt.Sprintf("already up to date (%s)", u.currentVersion),
		}, nil
	}

	if err := u.downloadAndInstall(ctx, rel, latest, method, hasLuci); err != nil {
		st.LastStatus = "error"
		st.LastError = firstLine(err.Error())
		_ = u.saveState(st)
		u.recordAudit(OutcomeError, fmt.Sprintf("update %s -> %s failed", u.currentVersion, latest), st.LastError)
		return UpdateResult{
			OK:              false,
			CurrentVersion:  u.currentVersion,
			LatestVersion:   latest,
			UpdateAvailable: avail,
			InstallMethod:   method,
			ReleaseURL:      rel.HTMLURL,
			Error:           st.LastError,
		}, err
	}

	st.CurrentVersion = latest
	st.UpdateAvailable = false
	st.LastUpdate = u.now().UTC().Format(time.RFC3339)
	st.LastStatus = "updated"
	st.LastError = ""
	_ = u.saveState(st)
	u.recordAudit(OutcomeOK, fmt.Sprintf("updated %s -> %s (%s)", u.currentVersion, latest, method), "")

	if u.restartFunc != nil {
		if err := u.restartFunc(); err != nil {
			log.Printf("openwrt-mcp: updated to %s, but restart trigger failed: %v", latest, err)
		}
	}

	return UpdateResult{
		OK:              true,
		CurrentVersion:  latest,
		LatestVersion:   latest,
		UpdateAvailable: false,
		Updated:         true,
		InstallMethod:   method,
		ReleaseURL:      rel.HTMLURL,
		Message:         fmt.Sprintf("updated %s -> %s via %s", u.currentVersion, latest, method),
	}, nil
}

func (u *Updater) checkBusy() (bool, string) {
	if u.isBusyFunc != nil {
		if busy, reason := u.isBusyFunc(); busy {
			return true, reason
		}
	}
	if rb := readRollbackReport(u.statePath, u.now()); rb != nil && rb.Active {
		return true, "UCI rollback countdown is active"
	}
	return false, ""
}

func (u *Updater) recordAudit(outcome Outcome, summary, errMsg string) {
	if u.audit == nil {
		return
	}
	u.audit.Record(AuditEvent{
		Time:    u.now().UTC().Format(time.RFC3339),
		Client:  "<system>",
		Tool:    "auto_update",
		Outcome: outcome,
		Summary: summary,
		Error:   errMsg,
	})
}

func (u *Updater) fetchLatestRelease(ctx context.Context, repo string) (*githubRelease, error) {
	url := strings.TrimRight(u.apiBaseURL, "/") + "/repos/" + repo + "/releases/latest"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "openwrt-mcp/"+u.currentVersion)

	resp, err := u.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch latest release: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("GitHub API returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var rel githubRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxAPIResponseBytes)).Decode(&rel); err != nil {
		return nil, fmt.Errorf("decode GitHub release: %w", err)
	}
	if rel.TagName == "" {
		return nil, fmt.Errorf("GitHub release missing tag_name")
	}
	if rel.Draft || rel.Prerelease {
		return nil, fmt.Errorf("latest release %q is draft or prerelease", rel.TagName)
	}
	return &rel, nil
}

func (u *Updater) detectInstallMethod(ctx context.Context) (string, bool) {
	if _, err := u.lookPath("apk"); err == nil {
		if _, err := u.cmdRunner(ctx, "apk", "info", "-e", "openwrt-mcp"); err == nil {
			_, luciErr := u.cmdRunner(ctx, "apk", "info", "-e", "luci-app-openwrt-mcp")
			return "apk", luciErr == nil
		}
	}
	if _, err := u.lookPath("opkg"); err == nil {
		if out, err := u.cmdRunner(ctx, "opkg", "status", "openwrt-mcp"); err == nil && strings.Contains(out, "Status: install") {
			luciOut, luciErr := u.cmdRunner(ctx, "opkg", "status", "luci-app-openwrt-mcp")
			return "opkg", luciErr == nil && strings.Contains(luciOut, "Status: install")
		}
	}
	return "binary", false
}

func openwrtPkgArch(goarch string) (string, error) {
	switch goarch {
	case "amd64":
		return "x86_64", nil
	case "arm64":
		return "aarch64_cortex-a53", nil
	default:
		return "", fmt.Errorf("unsupported architecture %q", goarch)
	}
}

func findAsset(assets []githubAsset, name string) (githubAsset, bool) {
	for _, a := range assets {
		if a.Name == name {
			return a, true
		}
	}
	return githubAsset{}, false
}

func findAssetMatch(assets []githubAsset, prefix, suffix string) (githubAsset, bool) {
	for _, a := range assets {
		if strings.HasPrefix(a.Name, prefix) && strings.HasSuffix(a.Name, suffix) {
			return a, true
		}
	}
	return githubAsset{}, false
}

func (u *Updater) downloadAndInstall(ctx context.Context, rel *githubRelease, ver, method string, hasLuci bool) error {
	sumsAsset, ok := findAsset(rel.Assets, "SHA256SUMS")
	if !ok {
		return fmt.Errorf("release %s is missing SHA256SUMS asset; refusing unverified update", rel.TagName)
	}

	var targets []githubAsset
	switch method {
	case "apk":
		pkgArch, err := openwrtPkgArch(u.goarch)
		if err != nil {
			return err
		}
		core, ok := findAssetMatch(rel.Assets, "openwrt-mcp-"+ver+"-r", "."+pkgArch+".apk")
		if !ok {
			return fmt.Errorf("release %s missing APK for %s", rel.TagName, pkgArch)
		}
		targets = append(targets, core)
		if hasLuci {
			if luci, ok := findAssetMatch(rel.Assets, "luci-app-openwrt-mcp-"+ver+"-r", ".noarch.apk"); ok {
				targets = append(targets, luci)
			}
		}
	case "opkg":
		pkgArch, err := openwrtPkgArch(u.goarch)
		if err != nil {
			return err
		}
		core, ok := findAsset(rel.Assets, fmt.Sprintf("openwrt-mcp_%s_%s.ipk", ver, pkgArch))
		if !ok {
			return fmt.Errorf("release %s missing IPK for %s", rel.TagName, pkgArch)
		}
		targets = append(targets, core)
		if hasLuci {
			if luci, ok := findAsset(rel.Assets, fmt.Sprintf("luci-app-openwrt-mcp_%s_all.ipk", ver)); ok {
				targets = append(targets, luci)
			}
		}
	case "binary":
		bin, ok := findAsset(rel.Assets, "openwrt-mcp."+u.goarch)
		if !ok {
			return fmt.Errorf("release %s missing binary openwrt-mcp.%s", rel.TagName, u.goarch)
		}
		targets = append(targets, bin)
	default:
		return fmt.Errorf("unknown install method %q", method)
	}

	sumsText, err := u.downloadText(ctx, sumsAsset.BrowserDownloadURL, maxChecksumsBytes)
	if err != nil {
		return fmt.Errorf("download SHA256SUMS: %w", err)
	}
	checksums := parseSHA256SUMS(sumsText)
	if len(checksums) == 0 {
		return fmt.Errorf("SHA256SUMS is empty or invalid")
	}

	tmpDir, err := os.MkdirTemp("", "openwrt-mcp-update-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)

	var downloaded []string
	for _, asset := range targets {
		wantHex, ok := checksums[asset.Name]
		if !ok {
			return fmt.Errorf("SHA256SUMS has no entry for %s", asset.Name)
		}
		dest := filepath.Join(tmpDir, asset.Name)
		if err := u.downloadAndVerify(ctx, asset.BrowserDownloadURL, dest, wantHex); err != nil {
			return fmt.Errorf("download %s: %w", asset.Name, err)
		}
		downloaded = append(downloaded, dest)
	}

	switch method {
	case "apk":
		args := append([]string{"add", "--allow-untrusted", "--upgrade"}, downloaded...)
		if out, err := u.cmdRunner(ctx, "apk", args...); err != nil {
			return fmt.Errorf("apk upgrade failed: %w (%s)", err, firstLine(strings.TrimSpace(out)))
		}
		return nil
	case "opkg":
		args := append([]string{"install"}, downloaded...)
		if out, err := u.cmdRunner(ctx, "opkg", args...); err != nil {
			return fmt.Errorf("opkg install failed: %w (%s)", err, firstLine(strings.TrimSpace(out)))
		}
		return nil
	case "binary":
		return u.installBinary(ctx, downloaded[0])
	default:
		return fmt.Errorf("unknown install method %q", method)
	}
}

func (u *Updater) installBinary(ctx context.Context, srcPath string) error {
	if u.execPath == "" {
		return fmt.Errorf("cannot determine current executable path")
	}
	if u.goos == "linux" {
		hdr := make([]byte, 4)
		f, err := os.Open(srcPath)
		if err != nil {
			return err
		}
		_, readErr := io.ReadFull(f, hdr)
		_ = f.Close()
		if readErr != nil || !bytes.Equal(hdr, []byte{0x7f, 'E', 'L', 'F'}) {
			return fmt.Errorf("downloaded binary is not a valid ELF executable")
		}
	}
	if err := os.Chmod(srcPath, 0o755); err != nil {
		return err
	}
	// Smoke test the downloaded binary before replacing the live executable.
	if out, err := u.cmdRunner(ctx, srcPath, "version"); err != nil {
		return fmt.Errorf("new binary failed smoke test: %w (%s)", err, firstLine(strings.TrimSpace(out)))
	}

	dir := filepath.Dir(u.execPath)
	staged := filepath.Join(dir, ".openwrt-mcp.update."+randToken())
	in, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(staged, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		return fmt.Errorf("stage binary in %s: %w", dir, err)
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		_ = os.Remove(staged)
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		_ = os.Remove(staged)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(staged)
		return err
	}
	if err := os.Rename(staged, u.execPath); err != nil {
		_ = os.Remove(staged)
		return fmt.Errorf("replace binary %s: %w", u.execPath, err)
	}
	return nil
}

func (u *Updater) validateDownloadURL(rawURL string) error {
	if u.apiBaseURL == defaultGitHubAPIBase && !strings.HasPrefix(rawURL, "https://") {
		return fmt.Errorf("refusing non-HTTPS download URL %q", rawURL)
	}
	return nil
}

func (u *Updater) downloadText(ctx context.Context, rawURL string, maxBytes int64) (string, error) {
	if err := u.validateDownloadURL(rawURL); err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "openwrt-mcp/"+u.currentVersion)
	resp, err := u.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return "", err
	}
	if int64(len(b)) > maxBytes {
		return "", fmt.Errorf("response exceeds %d bytes", maxBytes)
	}
	return string(b), nil
}

func (u *Updater) downloadAndVerify(ctx context.Context, rawURL, destPath, expectedSHA256 string) error {
	if err := u.validateDownloadURL(rawURL); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "openwrt-mcp/"+u.currentVersion)
	resp, err := u.downloadClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	f, err := os.OpenFile(destPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxDownloadAssetBytes+1))
	closeErr := f.Close()
	if copyErr != nil {
		_ = os.Remove(destPath)
		return copyErr
	}
	if closeErr != nil {
		_ = os.Remove(destPath)
		return closeErr
	}
	if n > maxDownloadAssetBytes {
		_ = os.Remove(destPath)
		return fmt.Errorf("asset exceeds maximum size of %d bytes", maxDownloadAssetBytes)
	}

	gotHex := strings.ToLower(hex.EncodeToString(h.Sum(nil)))
	wantHex := strings.ToLower(strings.TrimSpace(expectedSHA256))
	if len(wantHex) != 64 || subtle.ConstantTimeCompare([]byte(gotHex), []byte(wantHex)) != 1 {
		_ = os.Remove(destPath)
		return fmt.Errorf("SHA256 mismatch: got %s, want %s", gotHex, wantHex)
	}
	return nil
}

// RunScheduler periodically checks and applies updates according to the live UCI config.
func (u *Updater) RunScheduler(ctx context.Context, getCfg func() *Config) {
	tick := u.schedulerTick
	if tick <= 0 {
		tick = defaultSchedulerTick
	}
	grace := u.startupGrace
	if grace <= 0 {
		grace = defaultStartupGrace
	}

	timer := time.NewTimer(grace)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return
	case <-timer.C:
		u.maybeRunScheduledUpdate(ctx, getCfg())
	}

	ticker := time.NewTicker(tick)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			u.maybeRunScheduledUpdate(ctx, getCfg())
		}
	}
}

func (u *Updater) maybeRunScheduledUpdate(ctx context.Context, cfg *Config) {
	if cfg == nil || !cfg.AutoUpdate {
		return
	}
	interval := cfg.UpdateInterval
	if interval <= 0 {
		interval = defaultUpdateInterval
	}
	st := loadUpdateState(u.statePath)
	if st.LastCheck != "" {
		if last, err := time.Parse(time.RFC3339, st.LastCheck); err == nil {
			if u.now().Sub(last) < interval {
				return
			}
		}
	}

	runCtx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	res, err := u.Apply(runCtx, cfg, false)
	if err != nil {
		log.Printf("openwrt-mcp: scheduled auto-update failed: %v", err)
		return
	}
	if res.Updated {
		log.Printf("openwrt-mcp: scheduled auto-update succeeded: %s", res.Message)
	} else if res.Deferred {
		log.Printf("openwrt-mcp: scheduled auto-update deferred: %s", res.Message)
	}
}

// parseSHA256SUMS parses standard sha256sum / shasum -a 256 output lines.
func parseSHA256SUMS(content string) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(content))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		sum := strings.ToLower(fields[0])
		if len(sum) != 64 {
			continue
		}
		if _, err := hex.DecodeString(sum); err != nil {
			continue
		}
		name := strings.TrimPrefix(fields[1], "*")
		name = filepath.Base(name)
		out[name] = sum
	}
	return out
}

func normalizeVersion(v string) string {
	return strings.TrimPrefix(strings.TrimSpace(v), "v")
}

// compareSemver returns +1 if a > b, -1 if a < b, 0 if equal.
func compareSemver(a, b string) int {
	aCore, aPre := splitSemver(normalizeVersion(a))
	bCore, bPre := splitSemver(normalizeVersion(b))
	for i := 0; i < 3; i++ {
		if aCore[i] > bCore[i] {
			return 1
		}
		if aCore[i] < bCore[i] {
			return -1
		}
	}
	// Stable release > prerelease of the same core version (e.g. 0.7.0 > 0.7.0-rc1).
	switch {
	case aPre == "" && bPre != "":
		return 1
	case aPre != "" && bPre == "":
		return -1
	case aPre > bPre:
		return 1
	case aPre < bPre:
		return -1
	default:
		return 0
	}
}

func splitSemver(v string) ([3]int, string) {
	var core [3]int
	var pre string
	if idx := strings.IndexByte(v, '+'); idx >= 0 {
		v = v[:idx]
	}
	if idx := strings.IndexByte(v, '-'); idx >= 0 {
		pre = v[idx+1:]
		v = v[:idx]
	}
	parts := strings.Split(v, ".")
	for i := 0; i < 3 && i < len(parts); i++ {
		n, err := strconv.Atoi(parts[i])
		if err == nil && n >= 0 {
			core[i] = n
		}
	}
	return core, pre
}

// setUpdateConfig updates auto_update, update_interval, and/or update_repo inside the
// `config server` section of the UCI config file while preserving comments and policies.
func setUpdateConfig(configPath string, enabled *bool, interval, repo string) error {
	updates := map[string]string{}
	if enabled != nil {
		if *enabled {
			updates["auto_update"] = "1"
		} else {
			updates["auto_update"] = "0"
		}
	}
	if interval != "" {
		d, err := parseUpdateInterval(interval)
		if err != nil {
			return err
		}
		updates["update_interval"] = formatUpdateInterval(d)
	}
	if repo != "" {
		if err := validateUpdateRepo(repo); err != nil {
			return err
		}
		updates["update_repo"] = strings.TrimSpace(repo)
	}
	if len(updates) == 0 {
		return fmt.Errorf("nothing to update: specify --enable, --disable, --interval, or --repo")
	}

	raw, err := os.ReadFile(configPath)
	if err != nil && !os.IsNotExist(err) {
		return err
	}

	var lines []string
	if len(raw) > 0 {
		lines = strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	}

	order := []string{"auto_update", "update_interval", "update_repo"}
	applied := map[string]bool{}
	var out []string
	inServer := false
	sawServer := false

	flushMissing := func() {
		for _, k := range order {
			if val, ok := updates[k]; ok && !applied[k] {
				out = append(out, fmt.Sprintf("\toption %s '%s'", k, val))
				applied[k] = true
			}
		}
	}

	for _, line := range lines {
		fields, ok := splitUCI(line)
		if ok && len(fields) > 0 && fields[0] == "config" {
			if inServer {
				flushMissing()
				inServer = false
			}
			if len(fields) > 1 && fields[1] == "server" && !sawServer {
				inServer = true
				sawServer = true
			}
			out = append(out, line)
			continue
		}
		if inServer && ok && len(fields) >= 2 && fields[0] == "option" {
			if val, want := updates[fields[1]]; want {
				out = append(out, fmt.Sprintf("\toption %s '%s'", fields[1], val))
				applied[fields[1]] = true
				continue
			}
		}
		out = append(out, line)
	}

	if inServer {
		flushMissing()
	} else if !sawServer {
		if len(out) > 0 {
			out = append(out, "")
		}
		out = append(out, "config server")
		flushMissing()
	}

	if err := os.MkdirAll(filepath.Dir(configPath), 0o755); err != nil {
		return err
	}
	tmp := configPath + ".tmp"
	content := strings.Join(out, "\n") + "\n"
	if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, configPath)
}
