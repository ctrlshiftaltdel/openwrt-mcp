package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
	"time"
)

// openwrt-mcp -- an MCP server hosted on an OpenWrt router.
// Copyright (c) 2026 Ian Williams
//
// Released under the MIT Licence. See the LICENSE file.

var version = "0.7.0"

const sourceURL = "https://github.com/ctrlshiftaltdel/openwrt-mcp"

const (
	defaultConfigPath = "/etc/config/openwrt-mcp"
	defaultStatePath  = "/etc/openwrt-mcp"
)

func randToken() string {
	b := make([]byte, 9)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprint(time.Now().UnixNano())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func main() {
	log.SetFlags(0)
	configPath := flag.String("config", defaultConfigPath, "path to the UCI config file")
	statePath := flag.String("state", defaultStatePath, "directory for tokens, audit log and pending state")
	flag.Usage = usage
	flag.Parse()

	args := flag.Args()
	if len(args) == 0 {
		usage()
		os.Exit(2)
	}

	switch args[0] {
	case "serve":
		s, err := NewServer(*configPath, *statePath)
		must(err)
		must(s.Serve())

	case "pair":
		if len(args) != 2 {
			die("usage: openwrt-mcp pair <client-name>")
		}
		ts, err := LoadTokens(*statePath + "/tokens")
		must(err)
		raw, err := ts.Mint(args[1])
		must(err)
		// Printed once and never recoverable: only the SHA-256 digest is stored.
		fmt.Println(raw)

	case "unpair":
		if len(args) != 2 {
			die("usage: openwrt-mcp unpair <client-name>")
		}
		ts, err := LoadTokens(*statePath + "/tokens")
		must(err)
		fmt.Printf("revoked %d token(s) for %q\n", ts.Revoke(args[1]), args[1])

	case "clients":
		ts, err := LoadTokens(*statePath + "/tokens")
		must(err)
		for _, c := range ts.Clients() {
			fmt.Println(c)
		}

	case "pending", "approve", "reject", "revoke":
		if (args[0] == "pending" && len(args) != 1) || (args[0] != "pending" && len(args) != 2) {
			die("usage: openwrt-mcp pending | approve <id> | reject <id> | revoke <id>")
		}
		must(adminCommand(*statePath, strings.Join(args, " ")))

	case "readonly", "observer":
		if len(args) != 3 {
			die("usage: openwrt-mcp observer <client> <duration|never>")
		}
		must(appendProfilePolicy(*configPath, args[1], "observer", "", args[2]))
		fmt.Println("observer (read-only) profile saved; daemon reloads automatically")

	case "operator":
		if len(args) < 3 || len(args) > 4 {
			die("usage: openwrt-mcp operator <client> <duration|never> [scopes]")
		}
		scopes := ""
		if len(args) == 4 {
			scopes = args[3]
		}
		must(appendProfilePolicy(*configPath, args[1], "operator", scopes, args[2]))
		fmt.Println("operator profile saved; daemon reloads automatically")

	case "allow":
		if len(args) != 5 {
			die("usage: openwrt-mcp allow <client> <tool[,tool...]> <scope-glob[ scope-glob...]> <duration|never>\n" +
				"  e.g. openwrt-mcp allow claude-code ubus_call 'system.info network.interface.wan.status' 30d")
		}
		must(appendPolicy(*configPath, args[1], args[2], args[3], args[4]))
		fmt.Printf("granted %s -> %s on '%s' for %s\n",
			args[1], args[2], args[3], args[4])

	case "policies":
		cfg, err := LoadConfig(*configPath)
		must(err)
		if len(cfg.Policies) == 0 {
			fmt.Println("(none -- every gated tool is denied)")
		}
		for _, p := range cfg.Policies {
			exp := "never"
			if !p.Expires.IsZero() {
				exp = p.Expires.Format(time.RFC3339)
				if time.Now().After(p.Expires) {
					exp += " (EXPIRED)"
				}
			}
			state := ""
			if !p.Enabled {
				state = " [disabled]"
			}
			fmt.Printf("%s%s\n  tools:  %s\n  scopes: %s\n  rate:   %d/min\n  expires:%s\n",
				p.Client, state, strings.Join(p.Tools, ", "), strings.Join(p.Scopes, " "), p.MaxPerMin, exp)
		}

	case "mfa":
		// Enrolment is CLI-only for the same reason pair/allow are: the secret is credential
		// material, and nothing reachable over the network should be able to mint or read it.
		ms, err := LoadMFA(*statePath + "/mfa")
		must(err)
		sub := ""
		if len(args) > 1 {
			sub = args[1]
		}
		switch sub {
		case "enrol", "enroll":
			if len(args) < 3 || len(args) > 4 {
				die("usage: openwrt-mcp mfa enrol <client> [device-label]\n" +
					"  the label names this router in your authenticator; defaults to the hostname")
			}
			device := ""
			if len(args) == 4 {
				device = args[3]
			}
			secret, uri, err := ms.Enrol(args[2], "openwrt-mcp", device)
			must(err)
			// Printed once, like a pairing token -- but unlike one this IS recoverable from
			// the state file, so say plainly that the file is credential material.
			fmt.Printf("Enrolled %q. Scan this in your authenticator app:\n\n  %s\n\n"+
				"  secret: %s\n\n"+
				"Then require it for the tools that matter, e.g. in %s:\n"+
				"  list mfa_tools 'exec'\n"+
				"  list mfa_tools 'uci_apply'\n"+
				"  option mfa_window '15m'\n\n"+
				"Restart to apply: /etc/init.d/openwrt-mcp restart\n"+
				"The secret is stored at %s/mfa (mode 0600); anyone who reads it can generate codes.\n",
				args[2], uri, secret, defaultConfigPath, *statePath)

		case "status", "":
			clients := ms.Clients()
			if len(clients) == 0 {
				fmt.Println("(no clients enrolled -- no tool requires a second factor)")
			}
			for _, c := range clients {
				fmt.Printf("%s: enrolled\n", c)
			}
			cfg, err := LoadConfig(*configPath)
			must(err)
			for _, p := range cfg.Policies {
				if len(p.MFATools) > 0 {
					fmt.Printf("  policy %s requires a code for: %s (window %s)\n",
						p.Client, strings.Join(p.MFATools, ", "), p.MFAWindow)
					if !ms.Enrolled(p.Client) {
						fmt.Printf("  WARNING: %q has no enrolled secret, so those tools cannot be unlocked.\n"+
							"           Run: openwrt-mcp mfa enrol %s\n", p.Client, p.Client)
					}
				}
			}

		default:
			die("usage: openwrt-mcp mfa enrol <client> | openwrt-mcp mfa status")
		}

	case "status":
		// Backs the router's own web UI via the oui-httpd RPC module; --json is the
		// machine-readable form of exactly what the text output shows.
		fs := flag.NewFlagSet("status", flag.ExitOnError)
		luci := fs.Bool("luci", false, "compact status without audit details")
		asJSON := fs.Bool("json", false, "emit JSON")
		lines := fs.Int("audit", 20, "how many recent audit entries to include (0 for none)")
		must(fs.Parse(args[1:]))
		must(reportStatus(*configPath, *statePath, *lines, *asJSON || *luci, *luci))

	case "update":
		must(runUpdateCLI(*configPath, *statePath, args[1:]))

	case "version":
		fmt.Printf("openwrt-mcp %s\n", version)

	default:
		die("unknown command %q", args[0])
	}
}

func runUpdateCLI(configPath, statePath string, args []string) error {
	sub := "apply"
	subArgs := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		subArgs = args[1:]
	}
	cfg, err := LoadConfig(configPath)
	if err != nil {
		return err
	}
	audit := NewAuditorWithGenerations(cfg.AuditPath, cfg.AuditMaxMB, cfg.AuditGenerations)
	updater := NewUpdater(configPath, statePath, audit)

	switch sub {
	case "check":
		fs := flag.NewFlagSet("update check", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "emit JSON")
		_ = fs.Parse(subArgs)
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		res, err := updater.Check(ctx, cfg)
		if *asJSON {
			_ = json.NewEncoder(os.Stdout).Encode(res)
			return nil
		}
		if err != nil {
			return err
		}
		fmt.Println(res.Message)
		return nil

	case "apply":
		fs := flag.NewFlagSet("update apply", flag.ExitOnError)
		force := fs.Bool("force", false, "reinstall even if already on latest version")
		asJSON := fs.Bool("json", false, "emit JSON")
		_ = fs.Parse(subArgs)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		res, err := updater.Apply(ctx, cfg, *force)
		if *asJSON {
			_ = json.NewEncoder(os.Stdout).Encode(res)
			return nil
		}
		if err != nil {
			return err
		}
		fmt.Println(res.Message)
		return nil

	case "status":
		fs := flag.NewFlagSet("update status", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "emit JSON")
		_ = fs.Parse(subArgs)
		rep := buildUpdateReport(cfg, statePath)
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(rep)
		}
		state := "disabled"
		if rep.AutoUpdate {
			state = fmt.Sprintf("enabled (every %s)", rep.Interval)
		}
		fmt.Printf("auto-update: %s\n", state)
		fmt.Printf("repository:  %s\n", rep.Repo)
		fmt.Printf("current:     %s\n", version)
		if rep.LatestVersion != "" {
			fmt.Printf("latest:      %s", rep.LatestVersion)
			if rep.UpdateAvailable {
				fmt.Print(" (update available)")
			}
			fmt.Println()
		}
		if rep.InstallMethod != "" {
			fmt.Printf("method:      %s\n", rep.InstallMethod)
		}
		if rep.LastCheck != "" {
			fmt.Printf("last check:  %s (%s)\n", rep.LastCheck, rep.LastStatus)
		}
		if rep.LastUpdate != "" {
			fmt.Printf("last update: %s\n", rep.LastUpdate)
		}
		if rep.LastError != "" {
			fmt.Printf("last error:  %s\n", rep.LastError)
		}
		return nil

	case "config":
		fs := flag.NewFlagSet("update config", flag.ExitOnError)
		enable := fs.Bool("enable", false, "enable automatic updates")
		disable := fs.Bool("disable", false, "disable automatic updates")
		interval := fs.String("interval", "", "check interval, e.g. 7d, 24h, or integer days")
		repo := fs.String("repo", "", "GitHub owner/repo for releases")
		_ = fs.Parse(subArgs)
		if *enable && *disable {
			return fmt.Errorf("cannot combine --enable and --disable")
		}
		var enabledPtr *bool
		if *enable {
			v := true
			enabledPtr = &v
		} else if *disable {
			v := false
			enabledPtr = &v
		}
		if err := setUpdateConfig(configPath, enabledPtr, *interval, *repo); err != nil {
			return err
		}
		fmt.Println("auto-update settings saved; daemon reloads automatically")
		return nil

	default:
		return fmt.Errorf("usage: openwrt-mcp update [check|apply|status|config]")
	}
}

// appendPolicy adds a policy block to the UCI config. Grant management is CLI-only and is
// deliberately not exposed as an MCP tool, so there is no tool for a policy to cover and
// therefore no self-escalation path through the policy system itself.
func appendPolicy(configPath, client, tools, scopes, duration string) error {
	if tools == "" {
		return appendProfilePolicy(configPath, client, "observer", scopes, duration)
	}
	if client == "" || strings.ContainsAny(client+tools+scopes, "'\r\n\\") {
		return fmt.Errorf("invalid client, tools or scopes")
	}
	cfg, err := LoadConfig(configPath)
	if err != nil {
		return err
	}
	if cfg.inspectionOnly(client) {
		return fmt.Errorf("use a separate client for additional grants")
	}
	var expires string
	if duration != "never" {
		d, err := parseDuration(duration)
		if err != nil {
			return err
		}
		expires = time.Now().Add(d).Format(time.RFC3339)
	}
	var b strings.Builder
	b.WriteString("\nconfig policy\n")
	fmt.Fprintf(&b, "\toption client\t'%s'\n", client)
	for _, t := range strings.Split(tools, ",") {
		if t = strings.TrimSpace(t); t != "" {
			fmt.Fprintf(&b, "\tlist tools\t'%s'\n", t)
		}
	}
	for _, sc := range strings.Fields(scopes) {
		fmt.Fprintf(&b, "\tlist scopes\t'%s'\n", sc)
	}
	if expires != "" {
		fmt.Fprintf(&b, "\toption expires\t'%s'\n", expires)
	}
	b.WriteString("\toption enabled\t'1'\n")

	f, err := os.OpenFile(configPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(b.String())
	return err
}

func appendProfilePolicy(configPath, client, profile, scopes, duration string) error {
	if client == "" || strings.ContainsAny(client+profile+scopes, "'\r\n\\") {
		return fmt.Errorf("invalid client, profile or scopes")
	}
	if profile != "observer" && profile != "readonly" {
		cfg, err := LoadConfig(configPath)
		if err != nil {
			return err
		}
		if cfg.inspectionOnly(client) {
			return fmt.Errorf("use a separate client for additional grants")
		}
	}
	var expires string
	if duration != "never" {
		d, err := parseDuration(duration)
		if err != nil {
			return err
		}
		expires = time.Now().Add(d).Format(time.RFC3339)
	}
	var b strings.Builder
	b.WriteString("\nconfig policy\n")
	fmt.Fprintf(&b, "\toption client\t'%s'\n", client)
	fmt.Fprintf(&b, "\toption profile\t'%s'\n", profile)
	for _, sc := range strings.Fields(scopes) {
		fmt.Fprintf(&b, "\tlist scopes\t'%s'\n", sc)
	}
	if expires != "" {
		fmt.Fprintf(&b, "\toption expires\t'%s'\n", expires)
	}
	b.WriteString("\toption enabled\t'1'\n")

	f, err := os.OpenFile(configPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(b.String())
	return err
}

// parseDuration extends time.ParseDuration with 'd' for days, since grants are
// naturally expressed in days and Go's parser stops at hours.
func parseDuration(s string) (time.Duration, error) {
	if strings.HasSuffix(s, "d") {
		var days float64
		if _, err := fmt.Sscanf(strings.TrimSuffix(s, "d"), "%f", &days); err != nil {
			return 0, fmt.Errorf("bad duration %q", s)
		}
		return time.Duration(days * 24 * float64(time.Hour)), nil
	}
	return time.ParseDuration(s)
}

func usage() {
	fmt.Fprintf(os.Stderr, `openwrt-mcp %s -- an MCP server hosted on the router

  serve                                       run the daemon (loopback only)
  pair     <client>                           mint a bearer token, printed once
  unpair   <client>                           revoke every token for a client
  clients                                     list paired clients
  observer <client> <dur>                     Level 1: read-only inspection profile (alias: readonly)
  operator <client> <dur> [scopes]            Level 2: scoped config management with approval & rollback
  pending                                     inspect proposed high-risk actions locally
  approve  <id> | reject <id> | revoke <id>   decide or revoke one request before its deadline
  allow    <client> <tools> <scopes> <dur>    grant a custom standing policy
  (revoke standing policy: edit %s)
  policies                                    show current grants
  status   [--json] [--audit N]                daemon state, pairings, grants, recent audit
  mfa      enrol <client> [device] | status   optional TOTP second factor for gated tools
  update   [check|apply|status|config]        check, install, or configure GitHub auto-updates
  version

Reach it from a workstation with:
  ssh -N -L 8730:127.0.0.1:8730 root@router
`, version, defaultConfigPath)
	flag.PrintDefaults()
}

func must(err error) {
	if err != nil {
		log.Fatalf("openwrt-mcp: %v", err)
	}
}

func die(format string, a ...any) {
	log.Fatalf("openwrt-mcp: "+format, a...)
}
