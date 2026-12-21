package main

import (
	"context"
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
			return "", "", fmt.Errorf("invalid probe target %q: %w", raw, err)
		}
		s := strings.ToLower(u.Scheme)
		switch s {
		case "http", "https":
			if u.Hostname() == "" {
				return "", "", fmt.Errorf("invalid HTTP probe target %q", raw)
			}
			if p := u.Port(); p != "" {
				if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
					return "", "", fmt.Errorf("invalid port in HTTP probe target %q", raw)
				}
			}
			return s, raw, nil
		case "tcp":
			if u.Host == "" {
				return "", "", fmt.Errorf("invalid TCP probe target %q", raw)
			}
			addr = u.Host
		default:
			return "", "", fmt.Errorf("unsupported probe scheme %q in %q", s, raw)
		}
	} else {
		addr = raw
	}

	if _, _, splitErr := net.SplitHostPort(addr); splitErr != nil {
		// Allow bare hostnames or IP addresses by defaulting to TCP port 443.
		if strings.ContainsAny(addr, " /\t\r\n") {
			return "", "", fmt.Errorf("invalid TCP probe target %q", raw)
		}
		addr = net.JoinHostPort(strings.Trim(addr, "[]"), defaultProbeTCPPort)
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil || strings.TrimSpace(host) == "" {
		return "", "", fmt.Errorf("invalid TCP probe target %q", raw)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", "", fmt.Errorf("invalid port in TCP probe target %q", raw)
	}
	return "tcp", addr, nil
}

// validateProbeTarget checks that raw is a valid TCP or HTTP/HTTPS target.
func validateProbeTarget(raw string) error {
	_, _, err := parseProbeTarget(raw)
	return err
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
				Target:  r.target,
				Latency: r.latency,
			}
		}
		errs = append(errs, fmt.Sprintf("%s: %v", r.target, r.err))
	}
	if len(errs) == 0 {
		return ProbeResult{OK: false, Err: "all probes failed"}
	}
	summary := strings.Join(errs, "; ")
	if len(summary) > 240 {
		summary = summary[:240] + "..."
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
			return fmt.Errorf("HTTP %d", resp.StatusCode)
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

// effectiveProbeSchedule clamps grace, interval, and retries so the probe watchdog
// finishes before the rollback dead-man's timer fires.
func effectiveProbeSchedule(cfg ProbeConfig, rollbackTimeout time.Duration) (grace, interval time.Duration, retries int) {
	grace = cfg.Grace
	interval = cfg.Interval
	retries = cfg.Retries
	if retries < minRollbackProbeRetries {
		retries = minRollbackProbeRetries
	}
	if interval <= 0 {
		interval = defaultRollbackProbeInterval
	}
	if rollbackTimeout <= 0 {
		return grace, interval, retries
	}
	// Leave at least 2s (or half for very short timeouts) before the dead-man's timer.
	budget := rollbackTimeout - 2*time.Second
	if budget <= 0 {
		budget = rollbackTimeout / 2
	}
	if grace >= budget {
		grace = budget / 3
	}
	rem := budget - grace
	if rem < 0 {
		rem = 0
	}
	if retries > 1 && time.Duration(retries-1)*interval > rem {
		maxRetries := int(rem/interval) + 1
		if maxRetries < 1 {
			maxRetries = 1
		}
		if maxRetries < retries {
			retries = maxRetries
		}
	}
	return grace, interval, retries
}
