package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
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
	minRollbackProbeGrace        = 3 * time.Second // > OpenWrt rpcd's 2s async reload_config delay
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
)

// Overridable in unit tests so fast tests do not sleep for real seconds while
// production always enforces >= 3s grace (> rpcd's 2s async reload delay) and
// a 5s confirmation reserve after the worst-case probe sequence.
var (
	minEffectiveProbeGrace = minRollbackProbeGrace
	probeConfirmReserve    = 5 * time.Second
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
// accounting for grace, per-attempt probe timeout, inter-attempt interval, and a
// confirmation reserve:
//
//	worstCase(r) = grace + r*probeTimeout + (r-1)*interval
//	required     = worstCase(r) + probeConfirmReserve <= rollbackTimeout
//
// It never compresses grace below minEffectiveProbeGrace (3s in production, above
// OpenWrt rpcd's 2s async reload delay). If rollbackTimeout cannot fit even a single
// probe plus confirmation reserve, it returns an error so uci_apply rejects the
// request before mutating any UCI state.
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

	minRequired := grace + probeTimeout + probeConfirmReserve
	if rollbackTimeout < minRequired {
		return 0, 0, 0, 0, fmt.Errorf(
			"timeout %s is too short for WAN connectivity guard (need at least %s: grace %s + probe %s + confirm buffer %s)",
			rollbackTimeout, minRequired, grace, probeTimeout, probeConfirmReserve,
		)
	}

	// Pick the largest retry count <= cfg.Retries whose worst-case duration fits
	// inside rollbackTimeout - probeConfirmReserve.
	budget := rollbackTimeout - probeConfirmReserve
	for retries > 1 {
		worstCase := grace + time.Duration(retries)*probeTimeout + time.Duration(retries-1)*interval
		if worstCase <= budget {
			break
		}
		retries--
	}
	return grace, interval, probeTimeout, retries, nil
}
