package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Explicit read-only ubus method whitelist.
// Only queries with a fixed object, method and no arguments are exempt.
// Never infer safety from wildcards like network.* or system.*.
var readMethods = []string{
	"system.board",
	"system.info",
	"network.interface.dump",
	"network.interface.lan.status",
	"network.interface.wan.status",
	"network.interface.wan6.status",
	"network.device.status",
	"service.list",
	"dhcp.ipv4leases",
	"dhcp.ipv6leases",
	"iwinfo.devices",
}

// High-level read-only MCP tools (Level 1 Observer).
var observerTools = []string{
	"system_status",
	"network_status",
	"interface_status",
	"dhcp_leases",
	"routing_table",
	"dns_status",
	"firewall_status",
	"ipv6_status",
	"service_status",
	"system_logs",
	"resource_usage",
}

func isObserverTool(tool string) bool {
	return contains(observerTools, tool)
}

func safeQuery(tool string, input any) bool {
	if isObserverTool(tool) {
		return true
	}
	switch tool {
	case "ubus_list", "mfa_unlock", "logread", "uci_get", "uci_confirm":
		return true
	case "ubus_call":
		v, ok := input.(ubusCallIn)
		return ok && len(v.Args) == 0 && !strings.Contains(v.Method, ".") &&
			contains(readMethods, v.Object+"."+v.Method)
	}
	return false
}

const (
	defaultApprovalTTL  = 2 * time.Minute
	minApprovalTTL      = 10 * time.Second
	maxApprovalTTL      = 1 * time.Hour
	maxPendingTotal     = 32
	maxPendingPerClient = 8
)

// Keep approvalTTL as an alias for defaultApprovalTTL so existing tests compile unchanged.
const approvalTTL = defaultApprovalTTL

type request struct {
	Client string          `json:"client"`
	Tool   string          `json:"tool"`
	Args   json.RawMessage `json:"args"`
}

type ticket struct {
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"created_at"`
	Expires   time.Time `json:"expires"`
	Approved  bool      `json:"approved"`
	request
}

// approvalSummary is the redacted count returned to LuCI status (no args, no secrets).
type approvalSummary struct {
	Pending  int `json:"pending"`
	Approved int `json:"approved"`
}

// Volatile and bounded. A ticket is keyed by the full canonicalized invocation, never
// just a tool name. Checking and consuming it share one critical section.
// All unconsumed tickets vanish automatically on daemon restart.
type approvalQueue struct {
	mu    sync.Mutex
	ttl   time.Duration
	items map[string]*ticket
}

func (q *approvalQueue) effectiveTTL() time.Duration {
	if q.ttl >= minApprovalTTL && q.ttl <= maxApprovalTTL {
		return q.ttl
	}
	return defaultApprovalTTL
}

func (q *approvalQueue) setTTL(d time.Duration) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if d >= minApprovalTTL && d <= maxApprovalTTL {
		q.ttl = d
	} else {
		q.ttl = defaultApprovalTTL
	}
}

func (q *approvalQueue) prune(now time.Time) {
	for k, t := range q.items {
		if !now.Before(t.Expires) {
			delete(q.items, k)
		}
	}
}

// canonicalArgs produces a deterministic JSON representation of input so semantically
// identical parameters hash identically while any parameter change produces a new key.
func canonicalArgs(input any) ([]byte, error) {
	raw, err := json.Marshal(input)
	if err != nil {
		return nil, err
	}
	if len(raw) > 16<<10 {
		return nil, fmt.Errorf("invalid approval payload or larger than 16 KiB")
	}
	var generic any
	if err := json.Unmarshal(raw, &generic); err != nil {
		return nil, err
	}
	// Go's encoding/json marshals map keys in sorted lexicographical order.
	return json.Marshal(generic)
}

func (q *approvalQueue) check(client, tool string, input any, now time.Time) (string, error) {
	args, err := canonicalArgs(input)
	if err != nil {
		return "", fmt.Errorf("invalid approval payload or larger than 16 KiB")
	}
	r := request{Client: client, Tool: tool, Args: args}
	data, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	key := string(data)
	q.mu.Lock()
	defer q.mu.Unlock()
	q.prune(now)
	if q.items == nil {
		q.items = make(map[string]*ticket)
	}
	t := q.items[key]
	if t == nil {
		if len(q.items) >= maxPendingTotal {
			return "", fmt.Errorf("approval queue full")
		}
		perClient := 0
		for _, item := range q.items {
			if item.Client == client {
				perClient++
			}
		}
		if perClient >= maxPendingPerClient {
			return "", fmt.Errorf("approval queue full for client %q (max %d pending)", client, maxPendingPerClient)
		}
		var id [12]byte
		if _, err := rand.Read(id[:]); err != nil {
			return "", err
		}
		t = &ticket{
			ID:        hex.EncodeToString(id[:]),
			CreatedAt: now.UTC(),
			Expires:   now.Add(q.effectiveTTL()),
			request:   r,
		}
		q.items[key] = t
	}
	if !t.Approved {
		return t.ID, fmt.Errorf("operator approval required: %s, expires %s. Ask the operator to review via SSH. Retry identical arguments only after approval", t.ID, t.Expires.Format(time.RFC3339))
	}
	delete(q.items, key)
	return t.ID, nil
}

// This protocol is local to the router. There is no MCP or LuCI approval method.
func (q *approvalQueue) control(command string, now time.Time, audit *Auditor) string {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.prune(now)
	switch command {
	case "pending":
		items := make([]ticket, 0, len(q.items))
		for _, t := range q.items {
			items = append(items, *t)
		}
		sort.Slice(items, func(i, j int) bool { return items[i].CreatedAt.Before(items[j].CreatedAt) })
		b, _ := json.MarshalIndent(items, "", "  ")
		return string(b)
	case "count":
		var sum approvalSummary
		for _, t := range q.items {
			if t.Approved {
				sum.Approved++
			} else {
				sum.Pending++
			}
		}
		b, _ := json.Marshal(sum)
		return string(b)
	}
	action, id, _ := strings.Cut(command, " ")
	if id == "" || (action != "approve" && action != "reject" && action != "revoke") {
		return "error: unknown command (want pending, count, approve <id>, reject <id>, or revoke <id>)"
	}
	for k, t := range q.items {
		if id != t.ID {
			continue
		}
		switch action {
		case "reject", "revoke":
			delete(q.items, k)
		case "approve":
			t.Approved = true
		}
		if audit != nil {
			audit.Record(AuditEvent{
				Approval: t.ID,
				Time:     nowISO(),
				Client:   t.Client,
				Tool:     action,
				Scope:    t.Tool,
				Summary:  action + " " + t.ID,
				Outcome:  OutcomeOK,
			})
		}
		return action + " " + id
	}
	return "error: unknown or expired request"
}

func (s *Server) listenControl() (net.Listener, error) {
	dir := filepath.Join(s.statePath, "control")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, err
	}
	socket := filepath.Join(dir, "admin.sock")
	// Serve has already acquired the exclusive TCP listener.
	if err := os.Remove(socket); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	ln, err := net.Listen("unix", socket)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(socket, 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	sem := make(chan struct{}, 8)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			sem <- struct{}{}
			go func(c net.Conn) {
				defer func() {
					c.Close()
					<-sem
				}()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				line, err := bufio.NewReader(io.LimitReader(c, 128)).ReadString('\n')
				if err == nil {
					fmt.Fprintln(c, s.approvals.control(strings.TrimSpace(line), time.Now(), s.audit))
				}
			}(conn)
		}
	}()
	return ln, nil
}

func adminQuery(dir, command string) (string, error) {
	c, err := net.DialTimeout("unix", filepath.Join(dir, "control", "admin.sock"), 2*time.Second)
	if err != nil {
		return "", err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintln(c, command); err != nil {
		return "", err
	}
	out, err := io.ReadAll(io.LimitReader(c, 256<<10))
	if err != nil {
		return "", err
	}
	s := string(out)
	if len(out) == 0 || strings.HasPrefix(s, "error:") {
		return "", fmt.Errorf("control request failed: %s", strings.TrimSpace(s))
	}
	return s, nil
}

func adminCommand(dir, command string) error {
	out, err := adminQuery(dir, command)
	if err != nil {
		return err
	}
	fmt.Print(out)
	return nil
}
