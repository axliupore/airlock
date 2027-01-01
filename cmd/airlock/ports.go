package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

type portMapping struct {
	ID          string `json:"id"`
	SandboxID   string `json:"sandbox_id"`
	SandboxPort int    `json:"sandbox_port"`
	HostPort    int    `json:"host_port"`
	State       string `json:"state"`
	Address     string `json:"address,omitempty"`
	CreatedAt   string `json:"created_at"`
}

// portsCmd implements:
//
//	airlock ports open <sandbox> <sandbox_port>   # returns 127.0.0.1:<host_port>
//	airlock ports ls <sandbox>
//	airlock ports close <sandbox> <host_port>
func portsCmd(baseURL, apiKey string, args []string, stdout, stderr io.Writer) (int, error) {
	if len(args) < 1 {
		fmt.Fprintln(stderr, "usage: airlock ports open <sandbox> <sandbox_port>")
		fmt.Fprintln(stderr, "       airlock ports ls <sandbox>")
		fmt.Fprintln(stderr, "       airlock ports close <sandbox> <host_port>")
		return 2, fmt.Errorf("missing ports subcommand")
	}
	switch args[0] {
	case "open":
		fs := flag.NewFlagSet("ports open", flag.ContinueOnError)
		fs.SetOutput(stderr)
		if err := fs.Parse(args[1:]); err != nil {
			return 2, err
		}
		pos := fs.Args()
		if len(pos) != 2 {
			return 2, fmt.Errorf("usage: airlock ports open <sandbox> <sandbox_port>")
		}
		var port int
		if _, err := fmt.Sscan(pos[1], &port); err != nil || port < 1 || port > 65535 {
			return 2, fmt.Errorf("invalid sandbox port %q", pos[1])
		}
		var resp portMapping
		body := map[string]any{"port": port}
		if err := doJSON(http.MethodPost, portsURL(baseURL, pos[0]), apiKey, body, &resp); err != nil {
			return 1, err
		}
		addr := resp.Address
		if addr == "" {
			addr = fmt.Sprintf("127.0.0.1:%d", resp.HostPort)
		}
		fmt.Fprintf(stdout, "%s -> %s:%d (host port %d, id %s)\n", addr, "sandbox", resp.SandboxPort, resp.HostPort, resp.ID)
		return 0, nil
	case "ls", "list":
		fs := flag.NewFlagSet("ports ls", flag.ContinueOnError)
		fs.SetOutput(stderr)
		if err := fs.Parse(args[1:]); err != nil {
			return 2, err
		}
		pos := fs.Args()
		if len(pos) != 1 {
			return 2, fmt.Errorf("usage: airlock ports ls <sandbox>")
		}
		var resp struct {
			Ports []portMapping `json:"ports"`
		}
		if err := doJSON(http.MethodGet, portsURL(baseURL, pos[0]), apiKey, nil, &resp); err != nil {
			return 1, err
		}
		if len(resp.Ports) == 0 {
			fmt.Fprintln(stdout, "no open ports")
			return 0, nil
		}
		fmt.Fprintf(stdout, "%-14s %8s %14s %8s %s\n", "ID", "SBX_PORT", "ADDRESS", "STATE", "CREATED")
		for _, p := range resp.Ports {
			addr := p.Address
			if addr == "" {
				addr = fmt.Sprintf("127.0.0.1:%d", p.HostPort)
			}
			fmt.Fprintf(stdout, "%-14s %8d %14s %8s %s\n", p.ID, p.SandboxPort, addr, p.State, p.CreatedAt)
		}
		return 0, nil
	case "close":
		fs := flag.NewFlagSet("ports close", flag.ContinueOnError)
		fs.SetOutput(stderr)
		if err := fs.Parse(args[1:]); err != nil {
			return 2, err
		}
		pos := fs.Args()
		if len(pos) != 2 {
			return 2, fmt.Errorf("usage: airlock ports close <sandbox> <host_port>")
		}
		var hostPort int
		if _, err := fmt.Sscan(pos[1], &hostPort); err != nil {
			return 2, fmt.Errorf("invalid host port %q", pos[1])
		}
		var resp portMapping
		if err := doJSON(http.MethodDelete, portsURL(baseURL, pos[0])+"/"+itoa(hostPort), apiKey, nil, &resp); err != nil {
			return 1, err
		}
		fmt.Fprintf(stdout, "closed host port %d\n", resp.HostPort)
		return 0, nil
	default:
		return 2, fmt.Errorf("unknown ports subcommand %q", args[0])
	}
}

func portsURL(baseURL, sandbox string) string {
	return strings.TrimRight(baseURL, "/") + "/v1/sandboxes/" + url.PathEscape(sandbox) + "/ports"
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
