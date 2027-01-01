package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
)

// recordingsCmd implements:
//
//	airlock recordings ls <sandbox>
//	airlock recordings get <sandbox> <exec_id> [-o FILE]
func recordingsCmd(baseURL, apiKey string, args []string, stdout, stderr io.Writer) error {
	if len(args) < 1 {
		fmt.Fprintln(stderr, "usage: airlock recordings ls <sandbox>")
		fmt.Fprintln(stderr, "       airlock recordings get <sandbox> <exec_id> [-o FILE]")
		return fmt.Errorf("missing recordings subcommand")
	}
	sub := args[0]
	switch sub {
	case "ls", "list":
		fs := flag.NewFlagSet("recordings ls", flag.ContinueOnError)
		fs.SetOutput(stderr)
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		pos := fs.Args()
		if len(pos) != 1 {
			return fmt.Errorf("usage: airlock recordings ls <sandbox>")
		}
		u := fmt.Sprintf("%s/v1/sandboxes/%s/recordings", strings.TrimRight(baseURL, "/"), url.PathEscape(pos[0]))
		var resp struct {
			Recordings []struct {
				ExecID  string `json:"exec_id"`
				Bytes   int64  `json:"bytes"`
				ModTime string `json:"modified_at"`
			} `json:"recordings"`
		}
		if err := doJSON(http.MethodGet, u, apiKey, nil, &resp); err != nil {
			return err
		}
		if len(resp.Recordings) == 0 {
			fmt.Fprintln(stdout, "no recordings")
			return nil
		}
		fmt.Fprintf(stdout, "%-28s %10s %s\n", "EXEC_ID", "BYTES", "MODIFIED")
		for _, r := range resp.Recordings {
			fmt.Fprintf(stdout, "%-28s %10d %s\n", r.ExecID, r.Bytes, r.ModTime)
		}
		return nil
	case "get":
		fs := flag.NewFlagSet("recordings get", flag.ContinueOnError)
		fs.SetOutput(stderr)
		out := fs.String("o", "", "output file (default: stdout)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		pos := fs.Args()
		if len(pos) != 2 {
			return fmt.Errorf("usage: airlock recordings get <sandbox> <exec_id> [-o FILE]")
		}
		sandbox, execID := pos[0], pos[1]
		data, err := fetchRecording(baseURL, apiKey, sandbox, execID)
		if err != nil {
			return err
		}
		if *out != "" && *out != "-" {
			return os.WriteFile(*out, data, 0o600)
		}
		_, _ = stdout.Write(data)
		return nil
	default:
		return fmt.Errorf("unknown recordings subcommand %q", sub)
	}
}

func fetchRecording(baseURL, apiKey, sandbox, execID string) ([]byte, error) {
	u := fmt.Sprintf("%s/v1/sandboxes/%s/recordings/%s", strings.TrimRight(baseURL, "/"), url.PathEscape(sandbox), url.PathEscape(execID))
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	resp, err := doRaw(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}

// logsCmd implements: airlock logs <sandbox> [--exec ID]
// It replays the newest (or given) recording's output events.
func logsCmd(baseURL, apiKey string, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("logs", flag.ContinueOnError)
	fs.SetOutput(stderr)
	execID := fs.String("exec", "", "replay this exec id instead of the newest")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pos := fs.Args()
	if len(pos) != 1 {
		return fmt.Errorf("usage: airlock logs <sandbox> [--exec ID]")
	}
	sandbox := pos[0]
	if *execID == "" {
		list, err := listRecordingIDs(baseURL, apiKey, sandbox)
		if err != nil {
			return err
		}
		if len(list) == 0 {
			return fmt.Errorf("no recordings for sandbox %s", sandbox)
		}
		*execID = list[0]
	}
	data, err := fetchRecording(baseURL, apiKey, sandbox, *execID)
	if err != nil {
		return err
	}
	return renderCast(data, stdout)
}

func listRecordingIDs(baseURL, apiKey, sandbox string) ([]string, error) {
	u := fmt.Sprintf("%s/v1/sandboxes/%s/recordings", strings.TrimRight(baseURL, "/"), url.PathEscape(sandbox))
	var resp struct {
		Recordings []struct {
			ExecID string `json:"exec_id"`
		} `json:"recordings"`
	}
	if err := doJSON(http.MethodGet, u, apiKey, nil, &resp); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(resp.Recordings))
	for _, r := range resp.Recordings {
		out = append(out, r.ExecID)
	}
	return out, nil
}

// renderCast decodes an asciinema v2 cast and writes output ("o") events.
// Malformed trailing lines (e.g. a truncated recording) are ignored.
func renderCast(data []byte, w io.Writer) error {
	// First line is the header object; bracketed event lines follow. Malformed
	// trailing lines (e.g. a truncated recording) are ignored.
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !strings.HasPrefix(line, "[") {
			continue // header object or trailing garbage
		}
		var ev []json.RawMessage
		if err := json.Unmarshal([]byte(line), &ev); err != nil || len(ev) < 3 {
			continue
		}
		var kind string
		if err := json.Unmarshal(ev[1], &kind); err != nil || kind != "o" {
			continue
		}
		var payload string
		if err := json.Unmarshal(ev[2], &payload); err != nil {
			continue
		}
		if _, err := io.WriteString(w, payload); err != nil {
			return err
		}
	}
	return nil
}
