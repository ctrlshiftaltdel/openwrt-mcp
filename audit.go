package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"strings"
	"sync"
	"time"
)

// Redaction is owned by the recorder, never by callers, so a new tool cannot
// accidentally leak a plaintext secret into the log by forgetting to scrub it.
//
// Note the deliberate omission of a bare "key": keyId / publicKey / pubkey are safe
// identifiers and redacting them would make the log useless for debugging. The
// router-specific additions over Haven's list are psk, wgkey, private_key, preshared_key,
// auth_secret, and privkey.
var secretKeySubstrings = []string{
	"password", "passwd", "secret", "token", "credential",
	"apikey", "api_key", "privatekey", "private_key", "privkey",
	"passphrase", "psk", "wgkey", "encryption_key", "preshared_key",
	"auth_secret", "client_secret", "bearer",
}

const redacted = "<redacted>"

func redact(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			if isSecretKey(k) {
				out[k] = redacted
			} else {
				out[k] = redact(val)
			}
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = redact(val)
		}
		return out
	default:
		return v
	}
}

func isSecretKey(k string) bool {
	lk := strings.ToLower(k)
	for _, s := range secretKeySubstrings {
		if strings.Contains(lk, s) {
			return true
		}
	}
	return false
}

// isSecretUCIOption checks whether a UCI option name holds credential material.
// Unlike JSON keys, UCI wireless/wireguard/ppp/uhttpd configs frequently name the
// pre-shared WiFi password or VPN key simply "key" or "key1".."key4".
func isSecretUCIOption(opt string) bool {
	lk := strings.ToLower(strings.TrimSpace(opt))
	if isSecretKey(lk) {
		return true
	}
	switch lk {
	case "key", "key1", "key2", "key3", "key4", "wpa_psk", "acct_secret", "auth_key", "priv_key":
		return true
	}
	return false
}

// redactUCIShow scrubs credential values from `uci show` output while keeping
// section types, option names, and non-sensitive settings intact.
func redactUCIShow(out string) string {
	if out == "" {
		return ""
	}
	lines := strings.Split(out, "\n")
	for i, line := range lines {
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		lhs := line[:eq]
		parts := strings.Split(lhs, ".")
		// Only option lines have at least 3 segments: config.section.option=value.
		if len(parts) < 3 {
			continue
		}
		opt := parts[len(parts)-1]
		if isSecretUCIOption(opt) {
			lines[i] = lhs + "='" + redacted + "'"
		}
	}
	return strings.Join(lines, "\n")
}

// redactLogLine scrubs all occurrences of bearer tokens and inline password/secret
// assignments (including quoted values) from log lines.
func redactLogLine(line string) string {
	lower := strings.ToLower(line)
	for _, marker := range []string{"bearer ", "password=", "passwd=", "secret=", "token=", "psk=", "private_key="} {
		searchFrom := 0
		for searchFrom < len(lower) {
			rel := strings.Index(lower[searchFrom:], marker)
			if rel < 0 {
				break
			}
			idx := searchFrom + rel
			start := idx + len(marker)
			if start >= len(line) {
				break
			}
			var end int
			if line[start] == '"' || line[start] == '\'' {
				quote := line[start]
				valStart := start + 1
				end = valStart
				for end < len(line) && line[end] != quote {
					end++
				}
				if end > valStart {
					line = line[:valStart] + redacted + line[end:]
					lower = strings.ToLower(line)
					searchFrom = valStart + len(redacted)
					continue
				}
				searchFrom = start + 1
				continue
			}
			end = start
			for end < len(line) && line[end] != ' ' && line[end] != '\t' && line[end] != ',' && line[end] != ';' && line[end] != '"' && line[end] != '\'' {
				end++
			}
			if end > start {
				line = line[:start] + redacted + line[end:]
				lower = strings.ToLower(line)
				searchFrom = start + len(redacted)
			} else {
				searchFrom = start + 1
			}
		}
	}
	return line
}

type Outcome string

const (
	OutcomeOK     Outcome = "OK"
	OutcomeDenied Outcome = "DENIED" // first-class: "we said no" is not the same as "it broke"
	OutcomeError  Outcome = "ERROR"
)

type AuditEvent struct {
	Approval string  `json:"approval,omitempty"`
	Time     string  `json:"time"`
	Client   string  `json:"client"`
	Tool     string  `json:"tool,omitempty"`
	Scope    string  `json:"scope,omitempty"`
	Args     any     `json:"args,omitempty"`
	Outcome  Outcome `json:"outcome"`
	Summary  string  `json:"summary,omitempty"`
	Error    string  `json:"error,omitempty"`
	Duration int64   `json:"duration_ms"`
}

type Auditor struct {
	mu          sync.Mutex
	path        string
	maxMB       int
	generations int
}

func NewAuditor(p string, maxMB int) *Auditor {
	return NewAuditorWithGenerations(p, maxMB, defaultAuditGenerations)
}

func NewAuditorWithGenerations(p string, maxMB, generations int) *Auditor {
	if maxMB <= 0 {
		maxMB = defaultAuditMaxMB
	}
	if generations <= 0 {
		generations = defaultAuditGenerations
	}
	return &Auditor{path: p, maxMB: maxMB, generations: generations}
}

// Record never returns an error and never blocks the request path on failure:
// auditing must not be able to break the thing it is auditing.
func (a *Auditor) Record(e AuditEvent) {
	if e.Args != nil {
		e.Args = redact(e.Args)
	}
	e.Summary = truncate(e.Summary, 240)
	e.Error = truncate(e.Error, 240)
	line, err := json.Marshal(e)
	if err != nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := os.MkdirAll(path.Dir(a.path), 0o700); err != nil {
		return
	}
	a.rotateLocked()
	f, err := os.OpenFile(a.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(line, '\n'))
}

func (a *Auditor) rotateLocked() {
	st, err := os.Stat(a.path)
	if err != nil || st.Size() < int64(a.maxMB)*1024*1024 {
		return
	}
	for i := a.generations; i >= 2; i-- {
		oldPath := fmt.Sprintf("%s.%d", a.path, i-1)
		newPath := fmt.Sprintf("%s.%d", a.path, i)
		_ = os.Rename(oldPath, newPath)
	}
	_ = os.Rename(a.path, a.path+".1")
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func nowISO() string { return time.Now().UTC().Format(time.RFC3339) }
