package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type Server struct {
	approvals     approvalQueue
	configPath    string
	statePath     string
	uciConfigDir  string // defaults to "/etc/config"; overridable in tests
	configMD5Path string // defaults to "/var/run/config.md5"; overridable in tests
	audit         *Auditor
	mfa           *MFAStore
	tokens        *TokenStore
	prober        Prober
	sem           chan struct{}

	uciMu       sync.Mutex // serialises uciApply, uciConfirm, and rollback
	rollingBack bool

	mu      sync.RWMutex
	config  *Config
	cfgTime time.Time
	servers map[string]*mcp.Server // per authenticated client name
	pending map[string]*pendingApply
}

// cfg returns the current policy set, re-reading the config file when it has changed on
// disk so that `openwrt-mcp allow` and hand edits take effect without a restart. A file
// that fails to parse is ignored and the previous good config is kept -- a syntax error
// must not silently drop every policy (which would fail closed and look like a bug) nor
// leave a half-parsed one in place.
func (s *Server) cfg() *Config {
	if st, err := os.Stat(s.configPath); err == nil {
		s.mu.RLock()
		stale := !st.ModTime().Equal(s.cfgTime)
		s.mu.RUnlock()
		if stale {
			if fresh, err := LoadConfig(s.configPath); err == nil {
				s.mu.Lock()
				s.config, s.cfgTime = fresh, st.ModTime()
				s.mu.Unlock()
				s.approvals.setTTL(fresh.ApprovalTTL)
				log.Printf("openwrt-mcp: reloaded config (%d policies)", len(fresh.Policies))
			} else {
				s.mu.Lock()
				s.cfgTime = st.ModTime() // don't retry the same broken file every call
				s.mu.Unlock()
				log.Printf("openwrt-mcp: config reload failed, keeping previous policies: %v", err)
			}
		}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.config
}

func NewServer(configPath, statePath string) (*Server, error) {
	cfg, err := LoadConfig(configPath)
	if err != nil {
		return nil, err
	}
	mfa, err := LoadMFA(path.Join(statePath, "mfa"))
	if err != nil {
		return nil, err
	}
	tokens, err := LoadTokens(path.Join(statePath, "tokens"))
	if err != nil {
		return nil, err
	}
	maxConc := cfg.MaxConcurrent
	if maxConc <= 0 {
		maxConc = defaultMaxConcurrent
	}
	var cfgTime time.Time
	if st, err := os.Stat(configPath); err == nil {
		cfgTime = st.ModTime()
	}
	s := &Server{
		configPath:    configPath,
		statePath:     statePath,
		uciConfigDir:  "/etc/config",
		configMD5Path: defaultConfigMD5Path,
		mfa:           mfa,
		config:        cfg,
		cfgTime:       cfgTime,
		tokens:        tokens,
		prober:        defaultProber{},
		sem:           make(chan struct{}, maxConc),
		audit:         NewAuditorWithGenerations(cfg.AuditPath, cfg.AuditMaxMB, cfg.AuditGenerations),
		servers:       map[string]*mcp.Server{},
		pending:       map[string]*pendingApply{},
	}
	s.approvals.setTTL(cfg.ApprovalTTL)
	s.recoverPending()
	return s, nil
}

func (s *Server) acquireSlot(ctx context.Context) (func(), error) {
	if s.sem == nil {
		return func() {}, nil
	}
	select {
	case s.sem <- struct{}{}:
		return func() { <-s.sem }, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("server busy (concurrency limit reached): %w", ctx.Err())
	default:
		// Wait briefly before rejecting so short bursts succeed cleanly.
		t := time.NewTimer(5 * time.Second)
		defer t.Stop()
		select {
		case s.sem <- struct{}{}:
			return func() { <-s.sem }, nil
		case <-t.C:
			return nil, fmt.Errorf("server busy: too many concurrent requests")
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// ---------------------------------------------------------------- http

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/mcp", s.authenticate(s.limitBody(mcp.NewStreamableHTTPHandler(s.getServer, nil))))
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		// Points at its own source. Under the AGPL this was a §13 obligation; under MIT
		// it is only good manners, but a service that will tell you what it is and where
		// it came from is worth keeping either way.
		fmt.Fprintf(w, "openwrt-mcp %s ok\nsource: %s\n", version, sourceURL)
	})
	return mux
}

func (s *Server) limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		maxBytes := s.cfg().MaxBodyBytes
		if maxBytes <= 0 {
			maxBytes = defaultMaxBodyBytes
		}
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
		}
		next.ServeHTTP(w, r)
	})
}

// authenticate enforces the bearer token on every request. There is deliberately no
// loopback auto-trust: any process on the router can reach 127.0.0.1, and an `ssh -R`
// can make remote traffic arrive there too, so reachability is never treated as proof
// of identity. Origin is recorded for audit attribution only.
func (s *Server) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Browser defence: a page in a local browser must not be able to drive the router.
		if o := r.Header.Get("Origin"); o != "" && !isAllowedOrigin(o, s.cfg().AllowLAN) {
			http.Error(w, "forbidden origin", http.StatusForbidden)
			return
		}
		raw := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		client, ok := s.tokens.Resolve(strings.TrimSpace(raw))
		if !ok {
			s.audit.Record(AuditEvent{
				Time: nowISO(), Client: "<unauthenticated>", Outcome: OutcomeDenied,
				Error: "bad or missing bearer token from " + r.RemoteAddr,
			})
			w.Header().Set("WWW-Authenticate", `Bearer realm="openwrt-mcp"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = client
		next.ServeHTTP(w, r)
	})
}

func (s *Server) getServer(r *http.Request) *mcp.Server {
	raw := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	client, ok := s.tokens.Resolve(raw)
	if !ok {
		return nil // unreachable: authenticate() already rejected it
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if srv, ok := s.servers[client]; ok {
		return srv
	}
	srv := s.newServerForClient(client)
	s.servers[client] = srv
	return srv
}

func isAllowedOrigin(o string, allowLAN bool) bool {
	o = strings.TrimPrefix(strings.TrimPrefix(o, "https://"), "http://")
	if h, _, err := net.SplitHostPort(o); err == nil {
		o = h
	}
	if o == "localhost" {
		return true
	}
	ip := net.ParseIP(o)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	return allowLAN && isAllowedLANIP(ip)
}

func isAllowedLANIP(ip net.IP) bool {
	return ip != nil && (ip.IsPrivate() || ip.IsLinkLocalUnicast())
}

func validateListenAddr(listen string, allowLAN bool) error {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return fmt.Errorf("bad listen address %q: %w", listen, err)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("bad listen host %q in %q", host, listen)
	}
	if ip.IsLoopback() {
		return nil
	}
	if !allowLAN {
		return fmt.Errorf("listen address %q is not loopback; set option allow_lan '1' to bind a private LAN IP (or reach it with: ssh -L %s:%s root@router)", listen, listen, listen)
	}
	if !isAllowedLANIP(ip) {
		return fmt.Errorf("listen address %q is not loopback or a private LAN IP; refusing to bind public/wildcard address", listen)
	}
	return nil
}

func (s *Server) Serve() error {
	cfg := s.cfg()
	// Default to loopback-only. Non-loopback binding requires an explicit allow_lan opt-in
	// and is restricted to private/link-local LAN IPs so WAN exposure remains blocked.
	if err := validateListenAddr(cfg.Listen, cfg.AllowLAN); err != nil {
		return err
	}
	if host, _, err := net.SplitHostPort(cfg.Listen); err == nil {
		if ip := net.ParseIP(host); ip != nil && !ip.IsLoopback() {
			log.Printf("openwrt-mcp: WARNING: allow_lan enabled; listening on %s (restrict access to trusted LAN)", cfg.Listen)
		}
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	defer ln.Close()
	control, err := s.listenControl()
	if err != nil {
		return fmt.Errorf("approval socket: %w", err)
	}
	defer control.Close()

	updateCtx, cancelUpdate := context.WithCancel(context.Background())
	defer cancelUpdate()
	updater := NewUpdater(s.configPath, s.statePath, s.audit)
	updater.isBusyFunc = s.hasPendingRollback
	go updater.RunScheduler(updateCtx, s.cfg)

	log.Printf("openwrt-mcp %s listening on %s (%d policies, %d paired clients, auto_update=%v every %s)",
		version, cfg.Listen, len(cfg.Policies), len(s.tokens.Clients()), cfg.AutoUpdate, formatUpdateInterval(cfg.UpdateInterval))
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	return srv.Serve(ln)
}

func (s *Server) hasPendingRollback() (bool, string) {
	s.mu.RLock()
	n := len(s.pending)
	s.mu.RUnlock()
	if n > 0 {
		return true, "UCI rollback countdown is active"
	}
	return false, ""
}

// ---------------------------------------------------------------- uci apply/rollback
//
// Snapshots and pending.json are both stored under statePath (persistent flash,
// e.g. /etc/openwrt-mcp), NEVER in /tmp (volatile tmpfs on OpenWrt), so an
// unconfirmed change still rolls back cleanly after a daemon crash or router reboot.
// All apply, confirm, and rollback operations are serialised under uciMu.

type pendingApply struct {
	Token          string    `json:"token"`
	Client         string    `json:"client,omitempty"`
	ApprovalID     string    `json:"approval_id,omitempty"`
	Snapshot       string    `json:"snapshot"`
	CreatedAt      time.Time `json:"created_at,omitempty"`
	Deadline       time.Time `json:"deadline"`
	Configs        []string  `json:"configs"`
	ProbeStatus    string    `json:"probe_status,omitempty"`
	ProbeDetail    string    `json:"probe_detail,omitempty"`
	LastError      string    `json:"last_error,omitempty"`
	RollbackFailed bool      `json:"rollback_failed,omitempty"`

	timer       *time.Timer
	probeCancel context.CancelFunc
	reloadState *ReloadState
}

func shortToken(tok string) string {
	if len(tok) <= 8 {
		return "<redacted>"
	}
	return tok[:8] + "..."
}

// redactRollbackText strips any confirm token or raw snapshot path (including legacy
// openwrt-mcp-rollback-<token>.tar.gz filenames) from errors, status, logs, and audits.
func redactRollbackText(s, token, snapshot string) string {
	if snapshot != "" {
		s = strings.ReplaceAll(s, snapshot, "<snapshot>")
		if base := filepath.Base(snapshot); base != "" && base != "." && base != "/" {
			s = strings.ReplaceAll(s, base, "<snapshot>")
		}
	}
	if token != "" {
		s = strings.ReplaceAll(s, token, "<redacted>")
	}
	return s
}

// uciChangeConfigs extracts only the unique config names from `uci changes` output
// so secret option values (e.g. wireless PSKs) are never echoed in error messages or audit logs.
func uciChangeConfigs(out string) []string {
	seen := map[string]bool{}
	var names []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		line = strings.TrimLeft(line, "-+ ")
		if dot := strings.IndexByte(line, '.'); dot > 0 {
			cfg := line[:dot]
			if !seen[cfg] {
				seen[cfg] = true
				names = append(names, cfg)
			}
		}
	}
	sort.Strings(names)
	return names
}

func (s *Server) pendingPath() string { return filepath.Join(s.statePath, "pending.json") }
func (s *Server) snapshotDir() string { return filepath.Join(s.statePath, "snapshots") }
func (s *Server) configDir() string {
	if s.uciConfigDir != "" {
		return s.uciConfigDir
	}
	return "/etc/config"
}

func validateChange(c UCIChange) error {
	if c.Config == "" || c.Section == "" {
		return fmt.Errorf("each change needs at least a config and a section")
	}
	if strings.ContainsAny(c.Config, "/.") {
		return fmt.Errorf("bad config name %q", c.Config)
	}
	if c.Type != "" {
		if c.Option != "" {
			return fmt.Errorf("%s.%s: type creates a section, so it cannot be combined with option",
				c.Config, c.Section)
		}
		if c.Delete {
			return fmt.Errorf("%s.%s: type creates a section, so it cannot be combined with delete",
				c.Config, c.Section)
		}
		if strings.ContainsAny(c.Type, "/.=") {
			return fmt.Errorf("bad section type %q", c.Type)
		}
		return nil
	}
	if c.Option == "" && !c.Delete {
		return fmt.Errorf("%s.%s: needs an option to set, a type to create the section, "+
			"or delete to remove the whole section", c.Config, c.Section)
	}
	return nil
}

// uciKey is the change's identity for error messages and policy scope: "config.section" for
// anything section-level, "config.section.option" otherwise. Creating a section is a
// different permission from setting an option in one, and the scope string says so.
func uciKey(c UCIChange) string {
	if c.Option == "" {
		return c.Config + "." + c.Section
	}
	return c.Config + "." + c.Section + "." + c.Option
}

func uciArgv(c UCIChange) []string {
	switch {
	case c.Type != "":
		return []string{"uci", "set", uciKey(c) + "=" + c.Type}
	case c.Delete:
		// Covers both the option and the whole-section case; uciKey already picked which.
		return []string{"uci", "delete", uciKey(c)}
	default:
		return []string{"uci", "set", uciKey(c) + "=" + c.Value}
	}
}

func checkNoUncommittedUCI(ctx context.Context) error {
	out, err := run(ctx, defaultCmdTimeout, "uci", "changes")
	if err != nil {
		return fmt.Errorf("refusing to apply: failed to check uncommitted UCI changes: %w", err)
	}
	if strings.TrimSpace(out) != "" {
		cfgs := uciChangeConfigs(out)
		if len(cfgs) > 0 {
			return fmt.Errorf("refusing to apply: uncommitted UCI changes already exist in: %s", strings.Join(cfgs, ", "))
		}
		return fmt.Errorf("refusing to apply: uncommitted UCI changes already exist")
	}
	return nil
}

func (s *Server) uciApply(ctx context.Context, client, approvalID string, in uciApplyIn) (string, string, error) {
	if len(in.Changes) == 0 {
		return "", "", fmt.Errorf("changes must not be empty")
	}
	timeout := clampSec(in.Timeout, 90, 600)

	// Serialise all UCI mutations so concurrent applies or an in-progress rollback
	// can never interleave writes to /etc/config.
	s.uciMu.Lock()
	defer s.uciMu.Unlock()

	if s.rollingBack {
		return "", "", fmt.Errorf("a rollback is currently in progress; retry after it completes")
	}
	s.mu.RLock()
	busy := len(s.pending) > 0
	s.mu.RUnlock()
	if busy {
		return "", "", fmt.Errorf("an apply is already pending confirmation; call uci_confirm or wait for it to roll back")
	}

	// Refuse to start on top of somebody else's uncommitted edits -- committing those
	// as a side effect would apply changes nobody asked us for. Never echo raw values
	// (which may contain wireless PSKs or passwords); report only affected config names.
	if err := checkNoUncommittedUCI(ctx); err != nil {
		return "", "", err
	}

	// Work out which configs are affected before snapshotting: the snapshot covers only
	// those files, never the whole of /etc/config.
	configs := map[string]bool{}
	for _, c := range in.Changes {
		if err := validateChange(c); err != nil {
			return "", "", err
		}
		configs[c.Config] = true
	}
	cfgDir := s.configDir()
	var names []string
	for c := range configs {
		if _, err := os.Stat(filepath.Join(cfgDir, c)); err != nil {
			return "", "", fmt.Errorf("no such UCI config %q", c)
		}
		names = append(names, c)
	}
	sort.Strings(names)

	// Validate the WAN probe schedule BEFORE running any probes or mutating UCI state,
	// so an overly short rollback timeout is rejected upfront rather than compressing
	// grace below OpenWrt's 2s async reload_config delay.
	probeCfg := s.cfg().RollbackProbe
	probeStatus := probeStatusDisabled
	probeDetail := ""
	armProbeWatchdog := false
	var probeGrace, probeInterval, probeTimeout time.Duration
	var probeRetries int
	if probeCfg.MatchesConfigs(names) {
		var err error
		probeGrace, probeInterval, probeTimeout, probeRetries, err = planProbeSchedule(probeCfg, timeout)
		if err != nil {
			return "", "", err
		}
		// Baseline WAN connectivity probe BEFORE committing: only arm outage auto-rollback
		// when the router was actually online before this change, so offline troubleshooting
		// via MCP is never deadlocked.
		base := s.activeProber().Check(ctx, probeCfg.Targets, probeTimeout)
		if base.OK {
			if err := verifyReloadBaseline(ctx, s.configMD5Path, names); err != nil {
				return "", "", fmt.Errorf("refusing WAN-guarded apply: %w (run reload_config first to sync /var/run/config.md5, or disable rollback_probe)", err)
			}
			probeStatus = probeStatusChecking
			probeDetail = fmt.Sprintf("baseline ok via %s (%dms); verifying after reload", safeProbeTargetLabel(base.Target), base.Latency.Milliseconds())
			armProbeWatchdog = true
		} else {
			probeStatus = probeStatusSkippedOffline
			probeDetail = "WAN was already offline before apply; skipped outage rollback"
		}
		// Re-check `uci changes` AFTER the baseline probe finishes so external edits
		// staged while probing are never committed or reverted as a side effect.
		if err := checkNoUncommittedUCI(ctx); err != nil {
			return "", "", err
		}
	}

	if err := os.MkdirAll(s.snapshotDir(), 0o700); err != nil {
		return "", "", fmt.Errorf("create snapshot dir: %w", err)
	}
	token := randToken()
	snapshotID := randToken()
	snapshot := filepath.Join(s.snapshotDir(), "openwrt-mcp-snapshot-"+snapshotID+".tar.gz")
	if out, err := run(ctx, defaultCmdTimeout,
		append([]string{"tar", "-czf", snapshot, "-C", cfgDir}, names...)...); err != nil {
		return "", "", fmt.Errorf("snapshot failed: %w\n%s", err, redactRollbackText(out, token, snapshot))
	}
	_ = os.Chmod(snapshot, 0o600)

	// Stage all changes. If ANY change fails, revert EVERY affected config using a
	// detached cleanup context so a canceled request never leaves partial staging.
	for _, c := range in.Changes {
		key := uciKey(c)
		argv := uciArgv(c)
		if _, err := run(ctx, defaultCmdTimeout, argv...); err != nil {
			cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
			for _, name := range names {
				_, _ = run(cleanupCtx, defaultCmdTimeout, "uci", "revert", name)
			}
			cleanupCancel()
			_ = os.Remove(snapshot)
			return "", "", fmt.Errorf("staging %s failed: %w", key, err)
		}
	}

	// Write-ahead pending record BEFORE committing so a crash or power loss mid-commit
	// still rolls back all affected configs on restart/reboot.
	now := time.Now()
	p := &pendingApply{
		Token:       token,
		Client:      client,
		ApprovalID:  approvalID,
		Snapshot:    snapshot,
		CreatedAt:   now.UTC(),
		Deadline:    now.Add(timeout),
		Configs:     names,
		ProbeStatus: probeStatus,
		ProbeDetail: probeDetail,
	}
	s.mu.Lock()
	s.pending[token] = p
	s.mu.Unlock()
	if err := s.savePending(); err != nil {
		s.mu.Lock()
		delete(s.pending, token)
		s.mu.Unlock()
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
		for _, name := range names {
			_, _ = run(cleanupCtx, defaultCmdTimeout, "uci", "revert", name)
		}
		cleanupCancel()
		_ = os.Remove(snapshot)
		return "", "", fmt.Errorf("persist pending rollback record failed: %w", err)
	}

	// Commit all affected configs. If ANY commit fails, immediately restore ALL configs
	// from the snapshot using an independent bounded context (never the caller's ctx).
	for _, c := range names {
		if out, err := run(ctx, defaultCmdTimeout, "uci", "commit", c); err != nil {
			restoreCtx, restoreCancel := context.WithTimeout(context.Background(), 60*time.Second)
			restoreErr := s.restoreSnapshot(restoreCtx, snapshot, names)
			restoreCancel()
			if restoreErr != nil {
				safeLastErr := redactRollbackText(fmt.Sprintf("commit %s failed (%v) and restore failed (%v)", c, err, restoreErr), token, snapshot)
				s.mu.Lock()
				p.RollbackFailed = true
				p.LastError = safeLastErr
				s.mu.Unlock()
				_ = s.savePending()
				log.Printf("openwrt-mcp: CRITICAL: %s (for %s; snapshot preserved in state dir)", safeLastErr, shortToken(token))
				return "", "", fmt.Errorf("commit %s failed: %w\n%s\nCRITICAL: automatic restore also failed (%s); manual recovery required from snapshots directory",
					c, err, out, redactRollbackText(restoreErr.Error(), token, snapshot))
			}
			s.mu.Lock()
			delete(s.pending, token)
			s.mu.Unlock()
			_ = s.savePending()
			return "", "", fmt.Errorf("commit %s failed (all configs restored): %w\n%s", c, err, out)
		}
	}

	// Capture post-commit `uci show` checksums BEFORE calling reload_config so the
	// watchdog can confirm OpenWrt's async /sbin/reload_config actually processed
	// our new configs.
	var reloadState *ReloadState
	if armProbeWatchdog {
		reloadState = captureReloadState(ctx, s.configMD5Path, names)
	}

	reloadOut, reloadErr := run(ctx, defaultCmdTimeout, "ubus", "call", "uci", "reload_config", "{}")
	if reloadErr != nil {
		// Use an independent bounded context so request cancellation during reload_config
		// never aborts snapshot restoration.
		restoreCtx, restoreCancel := context.WithTimeout(context.Background(), 60*time.Second)
		restoreErr := s.restoreSnapshot(restoreCtx, snapshot, names)
		restoreCancel()
		if restoreErr != nil {
			safeLastErr := redactRollbackText(fmt.Sprintf("reload_config failed (%v) and restore failed (%v)", reloadErr, restoreErr), token, snapshot)
			s.mu.Lock()
			p.RollbackFailed = true
			p.ProbeStatus = probeStatusFailed
			p.LastError = safeLastErr
			s.mu.Unlock()
			_ = s.savePending()
			log.Printf("openwrt-mcp: CRITICAL: %s (for %s; snapshot preserved in state dir)", safeLastErr, shortToken(token))
			return "", "", fmt.Errorf("reload_config failed: %w\n%s\nCRITICAL: automatic restore also failed (%s); manual recovery required from snapshots directory",
				reloadErr, reloadOut, redactRollbackText(restoreErr.Error(), token, snapshot))
		}
		s.mu.Lock()
		delete(s.pending, token)
		s.mu.Unlock()
		_ = s.savePending()
		return "", "", fmt.Errorf("reload_config failed (all configs restored): %w\n%s", reloadErr, reloadOut)
	}

	// Arm the rollback timer AFTER commit and reload_config succeed, so approval wait
	// time and commit time never eat into the confirmation window.
	var watchCtx context.Context
	var watchCancel context.CancelFunc
	if armProbeWatchdog {
		watchCtx, watchCancel = context.WithCancel(context.Background())
	}
	armedAt := time.Now()
	deadline := armedAt.Add(timeout)
	s.mu.Lock()
	p.Deadline = deadline
	p.timer = time.AfterFunc(timeout, func() { s.rollback(token, "timeout") })
	p.probeCancel = watchCancel
	p.reloadState = reloadState
	s.mu.Unlock()
	_ = s.savePending()

	probeNotice := ""
	if armProbeWatchdog {
		go s.runProbeWatchdog(watchCtx, token, probeCfg.Targets, reloadState, armedAt, deadline, probeGrace, probeInterval, probeTimeout, probeRetries)
		probeNotice = fmt.Sprintf(
			"WAN GUARD ACTIVE: checking %s after %s grace (%d attempt(s), %s timeout, %s interval).\n"+
				"uci_confirm will be accepted once connectivity passes, or rollback triggers automatically on outage.\n\n",
			strings.Join(safeProbeTargetLabels(probeCfg.Targets), ", "), probeGrace, probeRetries, probeTimeout, probeInterval,
		)
	} else if probeStatus == probeStatusSkippedOffline {
		probeNotice = "WAN GUARD SKIPPED: router was already offline before apply (dead-man's timer still active).\n\n"
	}

	return fmt.Sprintf(
		"Applied %d change(s) to %s and reloaded.\n\n"+
			"%s"+
			"ROLLBACK ARMED: this reverts automatically at %s (in %s) unless you call\n"+
			"  uci_confirm {\"token\": \"%s\"}\n\n"+
			"Verify the router is still reachable and behaving BEFORE confirming.\n%s",
		len(in.Changes), strings.Join(names, ", "),
		probeNotice,
		p.Deadline.Format(time.RFC3339), timeout, token, reloadOut,
	), fmt.Sprintf("applied %d change(s), rollback armed %s", len(in.Changes), timeout), nil
}

func (s *Server) activeProber() Prober {
	if s.prober != nil {
		return s.prober
	}
	return defaultProber{}
}

func (s *Server) runProbeWatchdog(ctx context.Context, token string, targets []string, reloadState *ReloadState, armedAt, deadline time.Time, grace, interval, probeTimeout time.Duration, retries int) {
	// Observe reload_config state immediately from armedAt so grace and the
	// post-reload settle period run in parallel rather than sequentially.
	graceDeadline := armedAt.Add(grace)
	if reloadState == nil || reloadState.UnverifiableReason != "" {
		reason := "reload_config state unavailable"
		if reloadState != nil {
			reason = reloadState.UnverifiableReason
		}
		s.mu.Lock()
		if p, ok := s.pending[token]; ok {
			p.ProbeDetail = reason
		}
		s.mu.Unlock()
		<-ctx.Done()
		return
	}

	pollStep := reloadPollInterval
	if pollStep <= 0 {
		pollStep = 200 * time.Millisecond
	}
	for {
		for {
			if ctx.Err() != nil {
				return
			}
			now := time.Now()
			applied, detail := reloadState.Applied(now)
			if applied && !now.Before(graceDeadline) {
				break
			}
			if detail == "" && now.Before(graceDeadline) {
				detail = "waiting for post-reload grace period"
			}
			if detail != "" {
				s.mu.Lock()
				if p, ok := s.pending[token]; ok {
					p.ProbeDetail = detail
				}
				s.mu.Unlock()
			}
			waitDur := pollStep
			if applied && now.Before(graceDeadline) {
				if rem := graceDeadline.Sub(now); rem < waitDur {
					waitDur = rem
				}
			}
			t := time.NewTimer(waitDur)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
		}

		// Recompute how many probe attempts fit within the remaining rollback window
		// while preserving probeConfirmReserve. If reload took too long, keep
		// uci_confirm blocked and let the rollback timer restore the snapshot.
		allowedRetries := remainingProbeRetries(time.Until(deadline), interval, probeTimeout, retries)
		if allowedRetries == 0 {
			s.mu.Lock()
			if p, ok := s.pending[token]; ok {
				p.ProbeDetail = "reload finished too late for WAN probe budget; waiting for automatic rollback"
			}
			s.mu.Unlock()
			log.Printf("openwrt-mcp: reload finished too late for WAN probe budget on %s; preserving rollback protection", shortToken(token))
			<-ctx.Done()
			return
		}

		drifted := false
		for attempt := 1; attempt <= allowedRetries; attempt++ {
			if ctx.Err() != nil {
				return
			}
			res := s.activeProber().Check(ctx, targets, probeTimeout)
			if ctx.Err() != nil {
				return
			}
			if res.OK {
				label := safeProbeTargetLabel(res.Target)
				s.uciMu.Lock()
				if ctx.Err() != nil {
					s.uciMu.Unlock()
					return
				}
				// Re-verify both reload_config state and live committed UCI digests under uciMu
				// right before marking passed, so an external commit or revert during grace/probe
				// can never allow confirming a stale or unverified config.
				if stillApplied, detail := reloadState.VerifyLiveMatches(ctx, time.Now(), deadline); !stillApplied {
					s.mu.Lock()
					if p, ok := s.pending[token]; ok && detail != "" {
						p.ProbeDetail = detail
					}
					s.mu.Unlock()
					s.uciMu.Unlock()
					drifted = true
					break
				}
				s.mu.Lock()
				p, ok := s.pending[token]
				if ok {
					p.ProbeStatus = probeStatusPassed
					p.ProbeDetail = fmt.Sprintf("reachable via %s (%dms)", label, res.Latency.Milliseconds())
				}
				s.mu.Unlock()
				if ok {
					_ = s.savePending()
					log.Printf("openwrt-mcp: WAN probe passed for %s via %s (%dms)", shortToken(token), label, res.Latency.Milliseconds())
				}
				s.uciMu.Unlock()
				return
			}
			s.mu.Lock()
			if p, ok := s.pending[token]; ok {
				p.ProbeDetail = fmt.Sprintf("attempt %d/%d failed (all targets unreachable)", attempt, allowedRetries)
			}
			s.mu.Unlock()

			if attempt < allowedRetries {
				t := time.NewTimer(interval)
				select {
				case <-ctx.Done():
					t.Stop()
					return
				case <-t.C:
				}
			}
		}
		if drifted {
			t := time.NewTimer(pollStep)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
			continue
		}

		s.mu.Lock()
		if p, ok := s.pending[token]; ok {
			p.ProbeStatus = probeStatusFailed
			p.ProbeDetail = fmt.Sprintf("%d/%d probes failed (all targets unreachable)", allowedRetries, allowedRetries)
		}
		s.mu.Unlock()
		log.Printf("openwrt-mcp: WAN connectivity lost for %s after %d attempt(s); triggering early rollback", shortToken(token), allowedRetries)
		s.rollback(token, "connectivity_lost")
		return
	}
}

func (s *Server) uciConfirm(ctx context.Context, client, token string) (string, string, error) {
	s.uciMu.Lock()
	defer s.uciMu.Unlock()

	s.mu.Lock()
	p, ok := s.pending[token]
	if !ok {
		s.mu.Unlock()
		return "", "", fmt.Errorf("no pending apply with token %q (it may have already rolled back)", token)
	}
	if p.RollbackFailed {
		s.mu.Unlock()
		return "", "", fmt.Errorf("cannot confirm: automatic rollback failed for %s; manual recovery required from snapshots directory", strings.Join(p.Configs, ", "))
	}
	if p.Client != "" && client != "" && p.Client != client {
		s.mu.Unlock()
		return "", "", fmt.Errorf("denied: token %q belongs to client %q, not %q", shortToken(token), p.Client, client)
	}
	if p.ProbeStatus == probeStatusChecking {
		detail := p.ProbeDetail
		s.mu.Unlock()
		if detail != "" {
			return "", "", fmt.Errorf("WAN connectivity verification is still in progress (%s); wait a few seconds and retry uci_confirm", detail)
		}
		return "", "", fmt.Errorf("WAN connectivity verification is still in progress; wait a few seconds and retry uci_confirm")
	}
	if p.ProbeStatus == probeStatusFailed {
		s.mu.Unlock()
		return "", "", fmt.Errorf("cannot confirm: WAN connectivity check failed and rollback is in progress")
	}
	probeStatus := p.ProbeStatus
	rs := p.reloadState
	deadline := p.Deadline
	s.mu.Unlock()

	// For WAN-verified applies, re-check both /var/run/config.md5 and the live
	// committed `uci show` digests under uciMu BEFORE stopping the rollback timer
	// or deleting the snapshot. If another process committed or reloaded a target
	// config (or config.md5 vanished) after the probe passed, refuse to confirm
	// with stale probe results and keep rollback armed.
	if probeStatus == probeStatusPassed {
		if rs == nil {
			return "", "", fmt.Errorf("cannot confirm: reload_config verification state unavailable; rollback remains armed")
		}
		if stillApplied, detail := rs.VerifyLiveMatches(ctx, time.Now(), deadline); !stillApplied {
			s.mu.Lock()
			if cur, ok := s.pending[token]; ok && detail != "" {
				cur.ProbeDetail = detail
			}
			s.mu.Unlock()
			return "", "", fmt.Errorf("cannot confirm: active config reload state no longer matches the WAN-verified change (%s); rollback remains armed", detail)
		}
	}

	s.mu.Lock()
	p, ok = s.pending[token]
	if !ok {
		s.mu.Unlock()
		return "", "", fmt.Errorf("no pending apply with token %q (it may have already rolled back)", token)
	}
	if probeStatus == probeStatusPassed && !time.Now().Before(p.Deadline) {
		s.mu.Unlock()
		return "", "", fmt.Errorf("cannot confirm: rollback confirmation window expired; rollback remains armed")
	}
	if p.timer != nil {
		p.timer.Stop()
	}
	if p.probeCancel != nil {
		p.probeCancel()
	}
	delete(s.pending, token)
	s.mu.Unlock()

	_ = os.Remove(p.Snapshot)
	_ = s.savePending()
	return fmt.Sprintf("Confirmed. Rollback cancelled; changes to %s are permanent.", strings.Join(p.Configs, ", ")),
		"confirmed", nil
}

func (s *Server) rollback(token, reason string) {
	s.uciMu.Lock()
	s.rollingBack = true
	defer func() {
		s.rollingBack = false
		s.uciMu.Unlock()
	}()

	s.mu.Lock()
	p, ok := s.pending[token]
	if ok {
		if p.timer != nil {
			p.timer.Stop()
		}
		if p.probeCancel != nil {
			p.probeCancel()
		}
	}
	s.mu.Unlock()
	if !ok {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	err := s.restoreSnapshot(ctx, p.Snapshot, p.Configs)
	if err != nil {
		// Preserve pending record and snapshot for manual recovery and block uci_confirm.
		safeErr := redactRollbackText(err.Error(), p.Token, p.Snapshot)
		s.mu.Lock()
		p.RollbackFailed = true
		p.LastError = safeErr
		s.mu.Unlock()
		_ = s.savePending()
		msg := fmt.Sprintf("ROLLBACK FAILED (%s) for %s: %s (snapshot preserved in state dir)", reason, shortToken(p.Token), safeErr)
		log.Printf("openwrt-mcp: %s", msg)
		s.audit.Record(AuditEvent{
			Approval: p.ApprovalID,
			Time:     nowISO(),
			Client:   "<system>",
			Tool:     "uci_rollback",
			Scope:    strings.Join(p.Configs, " "),
			Outcome:  OutcomeError,
			Summary:  msg,
			Error:    safeErr,
		})
		return
	}

	s.mu.Lock()
	delete(s.pending, token)
	s.mu.Unlock()
	_ = s.savePending()

	msg := fmt.Sprintf("rolled back %s (%s)", strings.Join(p.Configs, ", "), reason)
	log.Printf("openwrt-mcp: %s", msg)
	s.audit.Record(AuditEvent{
		Approval: p.ApprovalID,
		Time:     nowISO(),
		Client:   "<system>",
		Tool:     "uci_rollback",
		Scope:    strings.Join(p.Configs, " "),
		Outcome:  OutcomeOK,
		Summary:  msg,
	})
}

func (s *Server) restoreSnapshot(ctx context.Context, snapshot string, configs []string) error {
	if _, err := os.Stat(snapshot); err != nil {
		return fmt.Errorf("snapshot file missing")
	}
	if out, err := run(ctx, defaultCmdTimeout, "tar", "-xzf", snapshot, "-C", s.configDir()); err != nil {
		return fmt.Errorf("restore failed: %w\n%s", err, redactRollbackText(out, "", snapshot))
	}
	for _, c := range configs {
		_, _ = run(ctx, defaultCmdTimeout, "uci", "revert", c)
	}
	// Once files are restored on disk, treat reload_config failure as a non-fatal warning
	// so subsequent restarts do not re-extract an old snapshot over newer operator edits.
	if out, err := run(ctx, defaultCmdTimeout, "ubus", "call", "uci", "reload_config", "{}"); err != nil {
		log.Printf("openwrt-mcp: warning: uci reload_config after restore failed: %v (%s)", err, strings.TrimSpace(out))
	}
	_ = os.Remove(snapshot)
	return nil
}

func (s *Server) savePending() error {
	s.mu.RLock()
	list := make([]*pendingApply, 0, len(s.pending))
	for _, p := range s.pending {
		list = append(list, p)
	}
	s.mu.RUnlock()

	if len(list) == 0 {
		if err := os.Remove(s.pendingPath()); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	b, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.statePath, 0o700); err != nil {
		return err
	}
	tmp := s.pendingPath() + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, s.pendingPath())
}

// recoverPending rolls back any apply that was still unconfirmed when we stopped or rebooted.
// If recovery fails for an entry, both the pending record and snapshot are preserved on disk
// for manual recovery rather than silently deleted.
func (s *Server) recoverPending() {
	b, err := os.ReadFile(s.pendingPath())
	if err != nil {
		return
	}
	var list []*pendingApply
	if err := json.Unmarshal(b, &list); err != nil {
		log.Printf("openwrt-mcp: failed to parse %s (preserving file for manual recovery): %v", s.pendingPath(), err)
		return
	}
	if len(list) == 0 {
		_ = os.Remove(s.pendingPath())
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var failed []*pendingApply
	for _, p := range list {
		// If the snapshot was already removed (e.g. crash between remove and savePending),
		// treat it as already restored rather than failing forever on every boot.
		if _, statErr := os.Stat(p.Snapshot); os.IsNotExist(statErr) && !p.RollbackFailed {
			log.Printf("openwrt-mcp: pending apply %s snapshot already absent; clearing stale record", shortToken(p.Token))
			continue
		}
		log.Printf("openwrt-mcp: unconfirmed apply %s found at startup, rolling back %s", shortToken(p.Token), strings.Join(p.Configs, ", "))
		if err := s.restoreSnapshot(ctx, p.Snapshot, p.Configs); err != nil {
			safeErr := redactRollbackText(err.Error(), p.Token, p.Snapshot)
			p.RollbackFailed = true
			p.LastError = safeErr
			failed = append(failed, p)
			log.Printf("openwrt-mcp: recovery rollback failed for %s (data preserved): %s", shortToken(p.Token), safeErr)
			s.audit.Record(AuditEvent{
				Approval: p.ApprovalID,
				Time:     nowISO(),
				Client:   "<system>",
				Tool:     "uci_rollback",
				Scope:    strings.Join(p.Configs, " "),
				Outcome:  OutcomeError,
				Summary:  fmt.Sprintf("startup recovery failed for %s (snapshot preserved in state dir)", shortToken(p.Token)),
				Error:    safeErr,
			})
			continue
		}
		s.audit.Record(AuditEvent{
			Approval: p.ApprovalID,
			Time:     nowISO(),
			Client:   "<system>",
			Tool:     "uci_rollback",
			Scope:    strings.Join(p.Configs, " "),
			Outcome:  OutcomeOK,
			Summary:  fmt.Sprintf("rolled back %s (startup_recovery)", strings.Join(p.Configs, ", ")),
		})
	}
	if len(failed) == 0 {
		_ = os.Remove(s.pendingPath())
		return
	}
	// Carry failed entries into s.pending so subsequent savePending() calls never wipe them.
	s.mu.Lock()
	for _, p := range failed {
		s.pending[p.Token] = p
	}
	s.mu.Unlock()
	_ = s.savePending()
}
