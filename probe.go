package main

import (
	"bufio"
	"context"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	probeStatusDisabled       = "disabled"
	probeStatusSkippedOffline = "skipped_offline"
	probeStatusChecking       = "checking"
	probeStatusPassed         = "passed"
	probeStatusFailed         = "failed"

	defaultRollbackProbeEnabled  = true
	minRollbackProbeGrace        = 5 * time.Second // > OpenWrt rpcd (2s) + procd trigger delay (1s) + reload
	defaultRollbackProbeGrace    = 15 * time.Second
	maxRollbackProbeGrace        = 120 * time.Second
	defaultRollbackProbeInterval = 5 * time.Second
	minRollbackProbeInterval     = 2 * time.Second
	maxRollbackProbeInterval     = 30 * time.Second
	defaultRollbackProbeTimeout  = 3 * time.Second
	minRollbackProbeTimeout      = 1 * time.Second
	maxRollbackProbeTimeout      = 10 * time.Second
	defaultRollbackProbeRetries  = 3
	minRollbackProbeRetries      = 1
	maxRollbackProbeRetries      = 10
	defaultProbeTCPPort          = "443"
	defaultConfigMD5Path         = "/var/run/config.md5"
)

// Overridable in unit tests so fast tests do not sleep for real seconds while
// production always enforces >= 5s grace (> rpcd 2s + procd 1s trigger delay),
// a 2s settle period after /var/run/config.md5 updates, and a 5s confirm reserve.
var (
	minEffectiveProbeGrace = minRollbackProbeGrace
	probeConfirmReserve    = 5 * time.Second
	reloadSettleDelay      = 2 * time.Second
	reloadPollInterval     = 200 * time.Millisecond
)

var (
	defaultRollbackProbeTargets = []string{
		"baidu.com",
		"qq.com",
		"douyin.com",
	}
	defaultRollbackProbeConfigs = []string{
		"network",
		"firewall",
		"dhcp",
		"wireless",
	}
)

// ProbeConfig controls WAN connectivity verification during a pending uci_apply.
type ProbeConfig struct {
	Enabled  bool
	Targets  []string
	Configs  []string
	Grace    time.Duration
	Interval time.Duration
	Timeout  time.Duration
	Retries  int
}

func defaultProbeConfig() ProbeConfig {
	return ProbeConfig{
		Enabled:  defaultRollbackProbeEnabled,
		Targets:  append([]string(nil), defaultRollbackProbeTargets...),
		Configs:  append([]string(nil), defaultRollbackProbeConfigs...),
		Grace:    defaultRollbackProbeGrace,
		Interval: defaultRollbackProbeInterval,
		Timeout:  defaultRollbackProbeTimeout,
		Retries:  defaultRollbackProbeRetries,
	}
}

// MatchesConfigs reports whether the probe guard should activate for the given UCI config names.
func (c ProbeConfig) MatchesConfigs(names []string) bool {
	if !c.Enabled || len(c.Targets) == 0 || len(names) == 0 {
		return false
	}
	for _, want := range c.Configs {
		if want == "*" {
			return true
		}
		for _, n := range names {
			if want == n {
				return true
			}
		}
	}
	return false
}

func parseProbeTarget(raw string) (scheme, addr string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", fmt.Errorf("empty probe target")
	}
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil {
			return "", "", fmt.Errorf("invalid probe target")
		}
		if u.User != nil {
			return "", "", fmt.Errorf("probe target must not contain credentials")
		}
		s := strings.ToLower(u.Scheme)
		switch s {
		case "http", "https":
			if u.Hostname() == "" {
				return "", "", fmt.Errorf("invalid HTTP probe target")
			}
			if p := u.Port(); p != "" {
				if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
					return "", "", fmt.Errorf("invalid port in HTTP probe target")
				}
			}
			return s, raw, nil
		case "tcp":
			if u.Host == "" {
				return "", "", fmt.Errorf("invalid TCP probe target")
			}
			addr = u.Host
		default:
			return "", "", fmt.Errorf("unsupported probe scheme %q", s)
		}
	} else {
		if strings.Contains(raw, "@") {
			return "", "", fmt.Errorf("probe target must not contain credentials")
		}
		addr = raw
	}

	if _, _, splitErr := net.SplitHostPort(addr); splitErr != nil {
		// Allow bare hostnames or IP addresses by defaulting to TCP port 443.
		if strings.ContainsAny(addr, " /\t\r\n?#") {
			return "", "", fmt.Errorf("invalid TCP probe target")
		}
		addr = net.JoinHostPort(strings.Trim(addr, "[]"), defaultProbeTCPPort)
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil || strings.TrimSpace(host) == "" {
		return "", "", fmt.Errorf("invalid TCP probe target")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", "", fmt.Errorf("invalid port in TCP probe target")
	}
	return "tcp", addr, nil
}

// validateProbeTarget checks that raw is a valid credential-free TCP or HTTP/HTTPS target.
func validateProbeTarget(raw string) error {
	_, _, err := parseProbeTarget(raw)
	return err
}

// safeProbeTargetLabel returns a credential-free host[:port] label suitable for
// MCP responses, status JSON, and service logs. It never includes userinfo, paths,
// query strings, or fragments.
func safeProbeTargetLabel(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "target"
	}
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			if u.Port() != "" {
				return net.JoinHostPort(u.Hostname(), u.Port())
			}
			return u.Hostname()
		}
		return "redacted-target"
	}
	if strings.ContainsAny(raw, "@?#/") {
		return "redacted-target"
	}
	return raw
}

func safeProbeTargetLabels(targets []string) []string {
	out := make([]string, 0, len(targets))
	for _, t := range targets {
		out = append(out, safeProbeTargetLabel(t))
	}
	return out
}

type httpStatusError struct {
	code int
}

func (e httpStatusError) Error() string {
	return fmt.Sprintf("HTTP %d", e.code)
}

// sanitizeProbeError converts low-level net/http or net errors into a short,
// credential-free category string so raw URLs and query tokens never leak.
func sanitizeProbeError(err error) string {
	if err == nil {
		return ""
	}
	var statusErr httpStatusError
	if errors.As(err, &statusErr) {
		return statusErr.Error()
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	if errors.Is(err, context.Canceled) {
		return "canceled"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "timeout"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "dns lookup failed"
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return "connect failed"
	}
	return "unreachable"
}

// ProbeResult summarizes one concurrent connectivity check across configured targets.
type ProbeResult struct {
	OK      bool
	Target  string
	Latency time.Duration
	Err     string
}

// Prober checks whether at least one configured target is reachable.
type Prober interface {
	Check(ctx context.Context, targets []string, timeout time.Duration) ProbeResult
}

type defaultProber struct{}

func (defaultProber) Check(ctx context.Context, targets []string, timeout time.Duration) ProbeResult {
	if len(targets) == 0 {
		return ProbeResult{OK: false, Err: "no probe targets configured"}
	}
	if timeout <= 0 {
		timeout = defaultRollbackProbeTimeout
	}
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	type singleResult struct {
		target  string
		latency time.Duration
		err     error
	}

	resCh := make(chan singleResult, len(targets))
	var wg sync.WaitGroup
	for _, target := range targets {
		t := strings.TrimSpace(target)
		wg.Add(1)
		go func() {
			defer wg.Done()
			started := time.Now()
			err := probeSingleTarget(pctx, t, timeout)
			resCh <- singleResult{
				target:  t,
				latency: time.Since(started),
				err:     err,
			}
		}()
	}
	go func() {
		wg.Wait()
		close(resCh)
	}()

	var errs []string
	for r := range resCh {
		if r.err == nil {
			cancel()
			return ProbeResult{
				OK:      true,
				Target:  safeProbeTargetLabel(r.target),
				Latency: r.latency,
			}
		}
		errs = append(errs, fmt.Sprintf("%s: %s", safeProbeTargetLabel(r.target), sanitizeProbeError(r.err)))
	}
	if len(errs) == 0 {
		return ProbeResult{OK: false, Err: "all probes failed"}
	}
	summary := strings.Join(errs, "; ")
	if len(summary) > 200 {
		summary = summary[:200] + "..."
	}
	return ProbeResult{OK: false, Err: summary}
}

func probeSingleTarget(ctx context.Context, target string, timeout time.Duration) error {
	scheme, addr, err := parseProbeTarget(target)
	if err != nil {
		return err
	}
	if scheme == "http" || scheme == "https" {
		tr := &http.Transport{
			DisableKeepAlives: true,
			DialContext: (&net.Dialer{
				Timeout: timeout,
			}).DialContext,
		}
		defer tr.CloseIdleConnections()
		client := &http.Client{
			Transport: tr,
			Timeout:   timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodHead, addr, nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode >= 500 {
			return httpStatusError{code: resp.StatusCode}
		}
		return nil
	}

	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	_ = conn.Close()
	return nil
}

// planProbeSchedule computes the watchdog schedule from cfg and rollbackTimeout,
// accounting for grace (run in parallel with reload settle), per-attempt probe
// timeout, inter-attempt interval, and a confirmation reserve:
//
//	worstCase(r) = effectiveGrace + r*probeTimeout + (r-1)*interval
//	required     = worstCase(r) + probeConfirmReserve <= rollbackTimeout
//
// It never compresses grace below minEffectiveProbeGrace (5s in production, above
// OpenWrt rpcd's 2s + procd's 1s trigger delay) or reloadSettleDelay. If
// rollbackTimeout cannot fit even a single probe plus confirmation reserve, it
// returns an error so uci_apply rejects the request before mutating any UCI state.
func planProbeSchedule(cfg ProbeConfig, rollbackTimeout time.Duration) (grace, interval, probeTimeout time.Duration, retries int, err error) {
	grace = cfg.Grace
	if grace < minEffectiveProbeGrace {
		grace = minEffectiveProbeGrace
	}
	interval = cfg.Interval
	if interval <= 0 {
		interval = defaultRollbackProbeInterval
	}
	probeTimeout = cfg.Timeout
	if probeTimeout <= 0 {
		probeTimeout = defaultRollbackProbeTimeout
	}
	retries = cfg.Retries
	if retries < minRollbackProbeRetries {
		retries = minRollbackProbeRetries
	}

	effectiveGrace := grace
	if effectiveGrace < reloadSettleDelay {
		effectiveGrace = reloadSettleDelay
	}
	minRequired := effectiveGrace + probeTimeout + probeConfirmReserve
	if rollbackTimeout < minRequired {
		return 0, 0, 0, 0, fmt.Errorf(
			"timeout %s is too short for WAN connectivity guard (need at least %s: grace %s + probe %s + confirm buffer %s)",
			rollbackTimeout, minRequired, effectiveGrace, probeTimeout, probeConfirmReserve,
		)
	}

	// Pick the largest retry count <= cfg.Retries whose worst-case duration fits
	// inside rollbackTimeout - probeConfirmReserve.
	budget := rollbackTimeout - probeConfirmReserve
	for retries > 1 {
		worstCase := effectiveGrace + time.Duration(retries)*probeTimeout + time.Duration(retries-1)*interval
		if worstCase <= budget {
			break
		}
		retries--
	}
	return grace, interval, probeTimeout, retries, nil
}

// remainingProbeRetries computes how many probe attempts fit within remaining
// time before the rollback deadline while preserving probeConfirmReserve.
// Returns 0 when remaining time cannot safely fit even one probe plus the
// confirmation buffer.
func remainingProbeRetries(remaining, interval, probeTimeout time.Duration, maxRetries int) int {
	if maxRetries < 1 || probeTimeout <= 0 {
		return 0
	}
	if interval <= 0 {
		interval = defaultRollbackProbeInterval
	}
	budget := remaining - probeConfirmReserve
	if budget < probeTimeout {
		return 0
	}
	for r := maxRetries; r >= 1; r-- {
		worstCase := time.Duration(r)*probeTimeout + time.Duration(r-1)*interval
		if worstCase <= budget {
			return r
		}
	}
	return 0
}

// ReloadState captures the post-commit `uci show` checksums of modified UCI
// configs (matching OpenWrt's /sbin/reload_config) so the watchdog can verify
// that OpenWrt's asynchronous reload_config has actually processed the new
// configs and waited out procd's trigger settle period before accepting any
// connectivity probe as proof that the new network config works.
type ReloadState struct {
	MD5FilePath        string
	ExpectedMD5s       map[string]string
	UnverifiableReason string
	md5MatchedAt       time.Time
}

// verifyReloadBaseline checks that OpenWrt's /var/run/config.md5 exists, is
// readable, and contains at least one entry. OpenWrt's /sbin/reload_config only
// emits procd config.change events when a prior config.md5 file already exists.
func verifyReloadBaseline(md5FilePath string) error {
	if md5FilePath == "" {
		md5FilePath = defaultConfigMD5Path
	}
	entries, err := readConfigMD5File(md5FilePath)
	if err != nil {
		return fmt.Errorf("reload_config baseline state is missing or unreadable")
	}
	if len(entries) == 0 {
		return fmt.Errorf("reload_config baseline state is empty")
	}
	return nil
}

func captureReloadState(ctx context.Context, md5FilePath string, configs []string) *ReloadState {
	if md5FilePath == "" {
		md5FilePath = defaultConfigMD5Path
	}
	rs := &ReloadState{
		MD5FilePath:  md5FilePath,
		ExpectedMD5s: make(map[string]string, len(configs)),
	}
	if err := verifyReloadBaseline(md5FilePath); err != nil {
		rs.UnverifiableReason = err.Error()
		return rs
	}
	if len(configs) == 0 {
		rs.UnverifiableReason = "no UCI configs specified for reload verification"
		return rs
	}
	for _, name := range configs {
		sum, err := uciShowMD5Hex(ctx, name)
		if err != nil {
			rs.UnverifiableReason = fmt.Sprintf("unable to verify reload checksum for %s", name)
			return rs
		}
		rs.ExpectedMD5s[name] = sum
	}
	return rs
}

// Applied reports whether the committed configs have been picked up by reload_config
// and the post-trigger settle period has elapsed. Missing, unreadable, or partially
// verifiable state fails closed (returns false) so uci_confirm stays blocked and
// rollback protection remains active.
func (rs *ReloadState) Applied(now time.Time) (bool, string) {
	if rs == nil {
		return false, "reload_config state unavailable"
	}
	if rs.UnverifiableReason != "" {
		return false, rs.UnverifiableReason
	}
	if len(rs.ExpectedMD5s) == 0 {
		return false, "reload_config checksums unavailable"
	}
	if rs.md5MatchedAt.IsZero() {
		current, err := readConfigMD5File(rs.MD5FilePath)
		if err != nil {
			return false, "waiting for reload_config state"
		}
		for name, want := range rs.ExpectedMD5s {
			if got, ok := current[name]; !ok || got != want {
				return false, fmt.Sprintf("waiting for reload_config to apply %s", name)
			}
		}
		rs.md5MatchedAt = now
	}
	if reloadSettleDelay > 0 && now.Sub(rs.md5MatchedAt) < reloadSettleDelay {
		return false, "waiting for reloaded services to settle"
	}
	return true, ""
}

// uciShowMD5Hex computes the MD5 digest of `uci show <configName>` stdout,
// matching OpenWrt's /sbin/reload_config (/var/run/config.check/<name>).
// Stdout is streamed directly into the hash with stderr discarded so output is
// never truncated, stderr never contaminates the digest, and plaintext config
// values are never buffered or logged.
func uciShowMD5Hex(ctx context.Context, configName string) (string, error) {
	if configName == "" || strings.ContainsAny(configName, "/.\x00 \t\r\n") {
		return "", fmt.Errorf("invalid UCI config name")
	}
	cmdCtx, cancel := context.WithTimeout(ctx, defaultCmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(cmdCtx, "uci", "show", configName)
	h := md5.New()
	cmd.Stdout = h
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		if cmdCtx.Err() == context.DeadlineExceeded {
			return "", fmt.Errorf("uci show %s timed out", configName)
		}
		return "", fmt.Errorf("uci show %s failed", configName)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// readConfigMD5File parses OpenWrt's /var/run/config.md5 (`<md5>  /var/run/config.check/<name>`)
// and maps each config basename to its hex digest.
func readConfigMD5File(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		out[filepath.Base(fields[1])] = strings.ToLower(fields[0])
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}
