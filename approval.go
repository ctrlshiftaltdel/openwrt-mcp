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
	"strings"
	"sync"
	"time"
)

// Only queries with a fixed object, method and no arguments are exempt.
// Never infer safety from the name of an arbitrary vendor method.
var readMethods = []string{
	"system.board", "system.info", "network.interface.dump",
	"network.interface.lan.status", "network.interface.wan.status", "network.interface.wan6.status",
}

func safeQuery(tool string, input any) bool {
	switch tool {
	case "ubus_list", "mfa_unlock", "logread", "uci_get":
		return true
	case "ubus_call":
		v, ok := input.(ubusCallIn)
		return ok && len(v.Args) == 0 && !strings.Contains(v.Method, ".") &&
			contains(readMethods, v.Object+"."+v.Method)
	}
	return false
}

const approvalTTL = 2 * time.Minute

type request struct {
	Client string          `json:"client"`
	Tool   string          `json:"tool"`
	Args   json.RawMessage `json:"args"`
}

type ticket struct {
	ID       string    `json:"id"`
	Expires  time.Time `json:"expires"`
	Approved bool      `json:"approved"`
	request
}

// Volatile and bounded. A ticket is keyed by the full typed invocation, never
// just a tool name. Checking and consuming it share one critical section.
type approvalQueue struct {
	mu    sync.Mutex
	items map[string]*ticket
}

func (q *approvalQueue) prune(now time.Time) {
	for k, t := range q.items {
		if !now.Before(t.Expires) {
			delete(q.items, k)
		}
	}
}

func (q *approvalQueue) check(client, tool string, input any, now time.Time) (string, error) {
	args, err := json.Marshal(input)
	if err != nil || len(args) > 16<<10 {
		return "", fmt.Errorf("invalid approval payload or larger than 16 KiB")
	}
	r := request{client, tool, args}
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
		if len(q.items) >= 32 {
			return "", fmt.Errorf("approval queue full")
		}
		var id [12]byte
		if _, err := rand.Read(id[:]); err != nil {
			return "", err
		}
		t = &ticket{ID: hex.EncodeToString(id[:]), Expires: now.Add(approvalTTL), request: r}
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
	if command == "pending" {
		items := make([]ticket, 0, len(q.items))
		for _, t := range q.items {
			items = append(items, *t)
		}
		b, _ := json.MarshalIndent(items, "", "  ")
		return string(b)
	}
	for k, t := range q.items {
		action, id, _ := strings.Cut(command, " ")
		if id != t.ID || (action != "approve" && action != "reject") {
			continue
		}
		if action == "reject" {
			delete(q.items, k)
		} else {
			t.Approved = true
		}
		audit.Record(AuditEvent{Time: nowISO(), Client: t.Client, Tool: action, Scope: t.Tool, Summary: t.ID, Outcome: OutcomeOK})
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
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			line, err := bufio.NewReader(io.LimitReader(conn, 128)).ReadString('\n')
			if err == nil {
				fmt.Fprintln(conn, s.approvals.control(strings.TrimSpace(line), time.Now(), s.audit))
			}
			conn.Close()
		}
	}()
	return ln, nil
}

func adminCommand(dir, command string) error {
	c, err := net.DialTimeout("unix", filepath.Join(dir, "control", "admin.sock"), 3*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintln(c, command); err != nil {
		return err
	}
	out, err := io.ReadAll(c)
	if err != nil {
		return err
	}
	if len(out) == 0 || strings.HasPrefix(string(out), "error:") {
		return fmt.Errorf("control request failed: %s", out)
	}
	fmt.Print(string(out))
	return nil
}
