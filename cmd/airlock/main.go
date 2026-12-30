// Command airlock is a small operator CLI for the Airlock control plane.
//
// Usage:
//
//	airlock [--url URL] [--api-key KEY] approvals ls [--status pending]
//	airlock approvals approve <id> [--note "..."]
//	airlock approvals deny <id> [--note "..."]
//
// URL defaults to AIRLOCK_URL (http://127.0.0.1:8080) and API key defaults to
// AIRLOCK_API_KEY. Approval commands require a key with approval:write scope.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

type approval struct {
	ID          string     `json:"id"`
	SandboxID   string     `json:"sandbox_id"`
	RequestedBy string     `json:"requested_by"`
	CmdHash     string     `json:"cmd_hash"`
	Request     rawMessage `json:"request"`
	Status      string     `json:"status"`
	ExpiresAt   *time.Time `json:"expires_at"`
	DecidedBy   string     `json:"decided_by"`
	Note        string     `json:"note"`
	CreatedAt   time.Time  `json:"created_at"`
}

type rawMessage struct {
	Argv []string          `json:"argv"`
	Cwd  string            `json:"cwd"`
	Tags []string          `json:"tags"`
	Refs map[string]string `json:"referenced_files"`
}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "airlock:", err)
		os.Exit(1)
	}
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "usage: airlock [--url URL] [--api-key KEY] approvals ls [--status pending]")
	fmt.Fprintln(w, "       airlock approvals approve <id> [--note TEXT]")
	fmt.Fprintln(w, "       airlock approvals deny <id> [--note TEXT]")
}

func run(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("airlock", flag.ContinueOnError)
	fs.SetOutput(stderr)
	baseURL := fs.String("url", envOr("AIRLOCK_URL", "http://127.0.0.1:8080"), "control plane base URL")
	apiKey := fs.String("api-key", os.Getenv("AIRLOCK_API_KEY"), "API key (env AIRLOCK_API_KEY)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	rest := fs.Args()
	if len(rest) < 2 || rest[0] != "approvals" {
		usage(stderr)
		return fmt.Errorf("unknown command")
	}
	sub := rest[1]
	subArgs := rest[2:]
	switch sub {
	case "ls", "list":
		return cmdList(*baseURL, *apiKey, subArgs, stdout, stderr)
	case "approve":
		return cmdDecide(*baseURL, *apiKey, true, subArgs, stdout, stderr)
	case "deny":
		return cmdDecide(*baseURL, *apiKey, false, subArgs, stdout, stderr)
	default:
		usage(stderr)
		return fmt.Errorf("unknown approvals subcommand %q", sub)
	}
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func doJSON(method, endpoint, apiKey string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, endpoint, rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	cli := &http.Client{Timeout: 10 * time.Second}
	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var eb struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		}
		if json.Unmarshal(raw, &eb) == nil && eb.Code != "" {
			return fmt.Errorf("HTTP %d %s: %s", resp.StatusCode, eb.Code, eb.Message)
		}
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return err
		}
	}
	return nil
}

func cmdList(baseURL, apiKey string, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("approvals ls", flag.ContinueOnError)
	fs.SetOutput(stderr)
	status := fs.String("status", "pending", "filter by status (pending|approved|denied|consumed|expired|all)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	u := strings.TrimRight(baseURL, "/") + "/v1/approvals"
	if *status != "" && *status != "all" {
		u += "?status=" + url.QueryEscape(*status)
	}
	var resp struct {
		Approvals []approval `json:"approvals"`
	}
	if err := doJSON(http.MethodGet, u, apiKey, nil, &resp); err != nil {
		return err
	}
	if len(resp.Approvals) == 0 {
		fmt.Fprintln(stdout, "no approvals")
		return nil
	}
	fmt.Fprintf(stdout, "%-22s %-10s %-22s %-20s %-24s %s\n", "ID", "STATUS", "SANDBOX", "REQUESTED_BY", "EXPIRES", "COMMAND")
	for _, a := range resp.Approvals {
		exp := "-"
		if a.ExpiresAt != nil {
			exp = a.ExpiresAt.Format(time.RFC3339)
		}
		cmd := strings.Join(a.Request.Argv, " ")
		if len(cmd) > 72 {
			cmd = cmd[:69] + "..."
		}
		sb := a.SandboxID
		if sb == "" {
			sb = "-"
		}
		fmt.Fprintf(stdout, "%-22s %-10s %-22s %-20s %-24s %s\n", a.ID, a.Status, sb, a.RequestedBy, exp, cmd)
	}
	return nil
}

func cmdDecide(baseURL, apiKey string, approve bool, args []string, stdout, stderr io.Writer) error {
	// Accept --note both before and after the positional id:
	//   airlock approvals approve <id> --note "..."  (documented form)
	//   airlock approvals approve --note "..." <id>
	note := ""
	var pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--note" || a == "-note":
			if i+1 >= len(args) {
				return fmt.Errorf("--note requires a value")
			}
			note = args[i+1]
			i++
		case strings.HasPrefix(a, "--note="):
			note = strings.TrimPrefix(a, "--note=")
		case strings.HasPrefix(a, "-note="):
			note = strings.TrimPrefix(a, "-note=")
		case a == "-h" || a == "--help":
			fmt.Fprintf(stderr, "usage: airlock approvals %s <id> [--note TEXT]\n", map[bool]string{true: "approve", false: "deny"}[approve])
			return nil
		default:
			if strings.HasPrefix(a, "-") {
				return fmt.Errorf("unknown flag %q", a)
			}
			pos = append(pos, a)
		}
	}
	if len(pos) != 1 {
		return fmt.Errorf("usage: airlock approvals %s <id> [--note TEXT]", map[bool]string{true: "approve", false: "deny"}[approve])
	}
	id := pos[0]
	u := strings.TrimRight(baseURL, "/") + "/v1/approvals/" + url.PathEscape(id) + "/decide"
	var out approval
	if err := doJSON(http.MethodPost, u, apiKey, map[string]any{"approve": approve, "note": note}, &out); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%s %s by %s\n", out.ID, out.Status, out.DecidedBy)
	return nil
}
