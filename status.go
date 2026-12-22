package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// `openwrt-mcp status --json` backs the router's own web UI.
//
// Deliberately a CLI subcommand rather than an HTTP endpoint. The daemon's only listener is
// loopback and unauthenticated reachability is explicitly not treated as identity, so adding
// a second HTTP surface would mean either leaving policy and audit data readable to every
// process on the router, or storing a bearer token on the router for the UI to present --
// the same hole the README rejects for rpcd's credentialed uci apply.

var rcInitDir = "/etc/rc.d"

type statusReport struct {
	Version          string          `json:"version"`
	Source           string          `json:"source"`
	Listen           string          `json:"listen"`
	Running          bool            `json:"running"`
	Autostart        bool            `json:"autostart"`
	AllowExec        bool            `json:"allow_exec"`
	ApprovalTTLSec   int             `json:"approval_ttl_sec"`
	PendingApprovals int             `json:"pending_approvals"`
	ApprovedWaiting  int             `json:"approved_waiting"`
	Rollback         *rollbackReport `json:"rollback,omitempty"`
	Resources        *resourceReport `json:"resources,omitempty"`
	Update           *updateReport   `json:"update,omitempty"`
	Clients          []clientReport  `json:"clients"`
	Policies         []policyReport  `json:"policies"`
	Audit            []auditRow      `json:"audit"`
	Denied           []auditRow      `json:"denied,omitempty"`
	Counts           map[string]int  `json:"counts"`
}

type updateReport struct {
	AutoUpdate      bool   `json:"auto_update"`
	Interval        string `json:"interval"`
	Repo            string `json:"repo"`
	InstallMethod   string `json:"install_method,omitempty"`
	LatestVersion   string `json:"latest_version,omitempty"`
	UpdateAvailable bool   `json:"update_available"`
	ReleaseURL      string `json:"release_url,omitempty"`
	LastCheck       string `json:"last_check,omitempty"`
	LastUpdate      string `json:"last_update,omitempty"`
	LastStatus      string `json:"last_status,omitempty"`
	LastError       string `json:"last_error,omitempty"`
}

func buildUpdateReport(cfg *Config, statePath string) *updateReport {
	st := loadUpdateState(statePath)
	rep := &updateReport{
		AutoUpdate:    cfg.AutoUpdate,
		Interval:      formatUpdateInterval(cfg.UpdateInterval),
		Repo:          cfg.UpdateRepo,
		InstallMethod: st.InstallMethod,
		LatestVersion: st.LatestVersion,
		ReleaseURL:    st.ReleaseURL,
		LastCheck:     st.LastCheck,
		LastUpdate:    st.LastUpdate,
		LastStatus:    st.LastStatus,
		LastError:     st.LastError,
	}
	if rep.LatestVersion != "" {
		rep.UpdateAvailable = compareSemver(rep.LatestVersion, version) > 0
	}
	return rep
}

// rollbackReport exposes countdown metadata to LuCI without ever exposing the confirm token.
type rollbackReport struct {
	Active       bool     `json:"active"`
	Client       string   `json:"client,omitempty"`
	Configs      []string `json:"configs"`
	Deadline     string   `json:"deadline"`
	RemainingSec int      `json:"remaining_sec"`
	ProbeStatus  string   `json:"probe_status,omitempty"`
	ProbeDetail  string   `json:"probe_detail,omitempty"`
	LastError    string   `json:"last_error,omitempty"`
}

type resourceReport struct {
	DaemonPID     int      `json:"daemon_pid,omitempty"`
	DaemonRSSKB   int64    `json:"daemon_rss_kb,omitempty"`
	DaemonCPUSec  float64  `json:"daemon_cpu_sec,omitempty"`
	SystemMemTot  int64    `json:"system_mem_total_kb,omitempty"`
	SystemMemFree int64    `json:"system_mem_available_kb,omitempty"`
	LoadAvg       []string `json:"loadavg,omitempty"`
}

type clientReport struct {
	Name string `json:"name"`
	// No token and no digest. Tokens are unrecoverable by construction and digests are
	// credential material; neither belongs in a browser.
	Policies    int    `json:"policies"`
	Profile     string `json:"profile,omitempty"`
	MFAEnrolled bool   `json:"mfa_enrolled"`
	MaxPerMin   int    `json:"max_per_min,omitempty"`
	Expires     string `json:"expires,omitempty"`
}

type policyReport struct {
	Shadowed  bool     `json:"shadowed,omitempty"`
	ReadOnly  bool     `json:"readonly"`
	Profile   string   `json:"profile,omitempty"`
	Client    string   `json:"client"`
	Tools     []string `json:"tools"`
	Scopes    []string `json:"scopes"`
	MFATools  []string `json:"mfa_tools,omitempty"`
	MaxPerMin int      `json:"max_per_min"`
	Expires   string   `json:"expires,omitempty"`
	Expired   bool     `json:"expired"`
	Enabled   bool     `json:"enabled"`
}

type auditRow struct {
	Time     string `json:"time"`
	Client   string `json:"client"`
	Tool     string `json:"tool,omitempty"`
	Scope    string `json:"scope,omitempty"`
	Outcome  string `json:"outcome"`
	Approval string `json:"approval,omitempty"`
	Summary  string `json:"summary,omitempty"`
	Error    string `json:"error,omitempty"`
}

func runStatus(configPath, statePath string, auditLines int, asJSON bool) error {
	return reportStatus(configPath, statePath, auditLines, asJSON, false)
}

func reportStatus(configPath, statePath string, auditLines int, asJSON, compact bool) error {
	cfg, err := LoadConfig(configPath)
	if err != nil {
		return err
	}

	rep := statusReport{
		Version:        version,
		Source:         sourceURL,
		Listen:         cfg.Listen,
		Running:        daemonRunning(cfg.Listen),
		Autostart:      serviceEnabled(),
		AllowExec:      cfg.AllowExec,
		ApprovalTTLSec: int(cfg.ApprovalTTL.Seconds()),
		Counts:         map[string]int{},
	}

	// Pending approvals count (redacted summary only, never arguments).
	if raw, err := adminQuery(statePath, "count"); err == nil {
		var sum approvalSummary
		if json.Unmarshal([]byte(raw), &sum) == nil {
			rep.PendingApprovals = sum.Pending
			rep.ApprovedWaiting = sum.Approved
		}
	}

	// Pending auto-rollback status (without ever exposing the confirm token).
	rep.Rollback = readRollbackReport(statePath, time.Now())

	// Resource usage (daemon RSS/CPU + system memory/load).
	rep.Resources = collectResourceReport()

	// Auto-update settings and last check state.
	rep.Update = buildUpdateReport(cfg, statePath)

	mfaEnrolled := map[string]bool{}
	if ms, err := LoadMFA(filepath.Join(statePath, "mfa")); err == nil {
		for _, c := range ms.Clients() {
			mfaEnrolled[c] = true
		}
	}

	perClient := map[string]int{}
	clientProfile := map[string]string{}
	clientRate := map[string]int{}
	clientExp := map[string]string{}
	now := time.Now()
	for _, p := range cfg.Policies {
		pr := policyReport{
			Shadowed:  !p.ReadOnly && cfg.inspectionOnly(p.Client),
			ReadOnly:  p.ReadOnly,
			Profile:   p.Profile,
			Client:    p.Client,
			Tools:     p.Tools,
			Scopes:    p.Scopes,
			MFATools:  p.MFATools,
			MaxPerMin: p.MaxPerMin,
			Enabled:   p.Enabled,
		}
		if !p.Expires.IsZero() {
			pr.Expires = p.Expires.Format(time.RFC3339)
			pr.Expired = now.After(p.Expires)
		}
		rep.Policies = append(rep.Policies, pr)
		perClient[p.Client]++
		if p.Enabled && !pr.Expired {
			if p.ReadOnly {
				clientProfile[p.Client] = "observer"
			} else if clientProfile[p.Client] == "" {
				if p.Profile != "" {
					clientProfile[p.Client] = p.Profile
				} else {
					clientProfile[p.Client] = "custom"
				}
			}
			if p.MaxPerMin > clientRate[p.Client] {
				clientRate[p.Client] = p.MaxPerMin
			}
			if pr.Expires != "" && clientExp[p.Client] == "" {
				clientExp[p.Client] = pr.Expires
			}
		}
	}

	// Pairings come from the token store, not from the policy list: a client can be paired
	// with nothing granted, and that is worth seeing rather than hiding.
	if ts, err := LoadTokens(filepath.Join(statePath, "tokens")); err == nil {
		names := ts.Clients()
		sort.Strings(names)
		for _, n := range names {
			rep.Clients = append(rep.Clients, clientReport{
				Name:        n,
				Policies:    perClient[n],
				Profile:     clientProfile[n],
				MFAEnrolled: mfaEnrolled[n],
				MaxPerMin:   clientRate[n],
				Expires:     clientExp[n],
			})
		}
	}

	rep.Audit = tailAudit(cfg.AuditPath, auditLines)
	deniedCount := 0
	for _, row := range rep.Audit {
		if row.Outcome == string(OutcomeDenied) {
			deniedCount++
			rep.Denied = append(rep.Denied, row)
		}
	}

	rep.Counts["clients"] = len(rep.Clients)
	rep.Counts["policies"] = len(rep.Policies)
	rep.Counts["audit_shown"] = len(rep.Audit)
	rep.Counts["denied_shown"] = deniedCount
	rep.Counts["mfa_enrolled"] = len(mfaEnrolled)
	rep.Counts["pending_approvals"] = rep.PendingApprovals

	if !asJSON {
		return writeStatusText(os.Stdout, rep)
	}
	enc := json.NewEncoder(os.Stdout)
	if compact {
		for i := range rep.Audit {
			row := &rep.Audit[i]
			row.Summary, row.Error, row.Scope = "", "", ""
		}
		for i := range rep.Denied {
			row := &rep.Denied[i]
			row.Summary, row.Error, row.Scope = "", "", ""
		}
		if rep.Rollback != nil {
			rep.Rollback.LastError = ""
			rep.Rollback.ProbeDetail = ""
		}
		if rep.Update != nil {
			rep.Update.LastError = ""
		}
	} else {
		enc.SetIndent("", "  ")
	}
	return enc.Encode(rep)
}

func serviceEnabled() bool {
	matches, err := filepath.Glob(filepath.Join(rcInitDir, "S*openwrt-mcp"))
	return err == nil && len(matches) > 0
}

func readRollbackReport(statePath string, now time.Time) *rollbackReport {
	b, err := os.ReadFile(filepath.Join(statePath, "pending.json"))
	if err != nil {
		return nil
	}
	var list []*pendingApply
	if json.Unmarshal(b, &list) != nil || len(list) == 0 {
		return nil
	}
	p := list[0]
	rem := int(p.Deadline.Sub(now).Seconds())
	if rem < 0 {
		rem = 0
	}
	return &rollbackReport{
		Active:       true,
		Client:       p.Client,
		Configs:      p.Configs,
		Deadline:     p.Deadline.UTC().Format(time.RFC3339),
		RemainingSec: rem,
		ProbeStatus:  p.ProbeStatus,
		ProbeDetail:  p.ProbeDetail,
		LastError:    p.LastError,
	}
}

func collectResourceReport() *resourceReport {
	rep := &resourceReport{}
	if load, err := readProcLoadavg(); err == nil {
		rep.LoadAvg = load
	}
	if mem, err := readProcMeminfo(); err == nil {
		rep.SystemMemTot = mem["MemTotal"]
		if avail, ok := mem["MemAvailable"]; ok {
			rep.SystemMemFree = avail
		} else {
			rep.SystemMemFree = mem["MemFree"]
		}
	}
	if pid, ok := findDaemonPID(); ok {
		rep.DaemonPID = pid
		if rss, ok := readProcessRSSKB(pid); ok {
			rep.DaemonRSSKB = rss
		}
		if cpuSec, ok := readProcessCPUSec(pid); ok {
			rep.DaemonCPUSec = cpuSec
		}
	}
	if rep.DaemonPID == 0 && rep.SystemMemTot == 0 && len(rep.LoadAvg) == 0 {
		return nil
	}
	return rep
}

func findDaemonPID() (int, bool) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0, false
	}
	self := os.Getpid()
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 1 || pid == self {
			continue
		}
		b, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		if err != nil || len(b) == 0 {
			continue
		}
		parts := strings.Split(strings.TrimRight(string(b), "\x00"), "\x00")
		if len(parts) >= 2 && strings.HasSuffix(parts[0], "openwrt-mcp") && contains(parts[1:], "serve") {
			return pid, true
		}
	}
	return 0, false
}

func readProcessCPUSec(pid int) (float64, bool) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, false
	}
	// Fields after closing ')' of comm name: index 11 = utime, 12 = stime (1-based: 14, 15).
	closeIdx := strings.LastIndexByte(string(b), ')')
	if closeIdx < 0 || closeIdx+2 >= len(b) {
		return 0, false
	}
	fields := strings.Fields(string(b[closeIdx+2:]))
	if len(fields) < 13 {
		return 0, false
	}
	utime, err1 := strconv.ParseFloat(fields[11], 64)
	stime, err2 := strconv.ParseFloat(fields[12], 64)
	if err1 != nil || err2 != nil {
		return 0, false
	}
	// Linux USER_HZ is 100 on x86_64 and arm64.
	return (utime + stime) / 100.0, true
}

// daemonRunning checks that *this daemon* is serving on the configured address, not merely
// that the port is occupied.
func daemonRunning(listen string) bool {
	if listen == "" {
		listen = defaultListen
	}
	c, err := net.DialTimeout("tcp", listen, 2*time.Second)
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := fmt.Fprintf(c, "GET /health HTTP/1.0\r\nHost: %s\r\n\r\n", listen); err != nil {
		return false
	}
	body, _ := io.ReadAll(io.LimitReader(c, 4096))
	return strings.Contains(string(body), "openwrt-mcp")
}

// tailAudit returns the last n entries of the JSONL audit log, oldest first.
func tailAudit(path string, n int) []auditRow {
	if n <= 0 {
		return nil
	}
	if n > 500 {
		n = 500
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	ring := make([]string, n)
	count := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		ring[count%n] = line
		count++
	}

	start, total := 0, count
	if total > n {
		start, total = count%n, n
	}
	out := make([]auditRow, 0, total)
	for i := 0; i < total; i++ {
		var e AuditEvent
		if json.Unmarshal([]byte(ring[(start+i)%n]), &e) != nil {
			continue
		}
		out = append(out, auditRow{
			Time: e.Time, Client: e.Client, Tool: e.Tool, Scope: e.Scope,
			Outcome: string(e.Outcome), Approval: e.Approval,
			Summary: e.Summary, Error: firstLine(e.Error),
		})
	}
	return out
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func writeStatusText(w io.Writer, r statusReport) error {
	state := "stopped"
	if r.Running {
		state = "running"
	}
	boot := "disabled"
	if r.Autostart {
		boot = "enabled"
	}
	fmt.Fprintf(w, "openwrt-mcp %s -- %s on %s (autostart: %s)\n", r.Version, state, r.Listen, boot)
	fmt.Fprintf(w, "%d paired client(s), %d policy/policies, %d pending approval(s)\n",
		len(r.Clients), len(r.Policies), r.PendingApprovals)
	if r.Update != nil {
		upd := "disabled"
		if r.Update.AutoUpdate {
			upd = fmt.Sprintf("enabled (every %s)", r.Update.Interval)
		}
		extra := ""
		if r.Update.UpdateAvailable && r.Update.LatestVersion != "" {
			extra = fmt.Sprintf(", update available: %s", r.Update.LatestVersion)
		}
		fmt.Fprintf(w, "auto-update: %s%s\n", upd, extra)
	}
	if r.Rollback != nil && r.Rollback.Active {
		probe := ""
		if r.Rollback.ProbeStatus != "" && r.Rollback.ProbeStatus != probeStatusDisabled {
			probe = fmt.Sprintf(", wan_probe=%s", r.Rollback.ProbeStatus)
		}
		fmt.Fprintf(w, "ROLLBACK ARMED: %s (%ds remaining, deadline %s%s)\n",
			strings.Join(r.Rollback.Configs, ", "), r.Rollback.RemainingSec, r.Rollback.Deadline, probe)
	}
	for _, c := range r.Clients {
		mfa := ""
		if c.MFAEnrolled {
			mfa = ", MFA"
		}
		fmt.Fprintf(w, "  %s (%d policy/policies%s)\n", c.Name, c.Policies, mfa)
	}
	for _, p := range r.Policies {
		exp := "never"
		if p.Expires != "" {
			exp = p.Expires
			if p.Expired {
				exp += " (EXPIRED)"
			}
		}
		fmt.Fprintf(w, "  %s: %s on %s, %d/min, expires %s\n",
			p.Client, strings.Join(p.Tools, ","), strings.Join(p.Scopes, " "), p.MaxPerMin, exp)
	}
	for _, a := range r.Audit {
		fmt.Fprintf(w, "  %s %-7s %-12s %s\n", a.Time, a.Outcome, a.Tool, a.Scope)
	}
	return nil
}
