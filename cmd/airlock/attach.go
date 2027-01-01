package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gorilla/websocket"
)

// attachCmd implements: airlock attach <sandbox> [--cmd SHELL]
//
// It issues a sandbox token, opens a TTY exec WebSocket and bridges the local
// terminal into the sandbox PTY (raw mode, resize forwarding). Ctrl-]
// detaches without killing the remote session.
func attachCmd(baseURL, apiKey string, args []string, stderr io.Writer) (int, error) {
	fs := flag.NewFlagSet("attach", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cmdline := fs.String("cmd", "", "command to run (default: $SHELL or /bin/bash)")
	cwd := fs.String("cwd", "", "working directory (default: sandbox workdir)")
	if err := fs.Parse(args); err != nil {
		return 1, err
	}
	pos := fs.Args()
	if len(pos) != 1 {
		return 1, fmt.Errorf("usage: airlock attach <sandbox> [--cmd SHELL]")
	}
	sandbox := pos[0]

	if !isTerminal(os.Stdin) {
		return 1, fmt.Errorf("stdin is not a terminal; attach requires a TTY")
	}

	// 1. Sandbox token + exec URL from the control plane.
	tok, execURL, err := issueSandboxToken(baseURL, apiKey, sandbox)
	if err != nil {
		return 1, err
	}
	shell := *cmdline
	if shell == "" {
		shell = os.Getenv("SHELL")
	}
	if shell == "" {
		shell = "/bin/bash"
	}
	argv := []string{shell}

	// 2. Terminal raw mode + initial size.
	old, err := makeRaw(os.Stdin)
	if err != nil {
		return 1, fmt.Errorf("raw mode: %w", err)
	}
	restore := func() { restoreRaw(os.Stdin, old) }
	rows, cols := terminalSize(os.Stdout)

	// 3. Dial the worker exec WS.
	wsURL, err := websocketURL(execURL)
	if err != nil {
		restore()
		return 1, err
	}
	hdr := http.Header{}
	hdr.Set("Authorization", "Bearer "+tok)
	dialer := websocket.Dialer{HandshakeTimeout: 15 * time.Second}
	conn, resp, err := dialer.Dial(wsURL, hdr)
	if err != nil {
		restore()
		if resp != nil && resp.StatusCode != 0 {
			return 1, fmt.Errorf("worker exec dial: HTTP %d", resp.StatusCode)
		}
		return 1, fmt.Errorf("worker exec dial: %w", err)
	}
	defer conn.Close()

	first, _ := json.Marshal(map[string]any{
		"cmd": argv, "tty": true, "rows": rows, "cols": cols,
		"cwd": *cwd,
	})
	_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if err := conn.WriteMessage(websocket.TextMessage, first); err != nil {
		restore()
		return 1, fmt.Errorf("exec handshake: %w", err)
	}
	_ = conn.SetWriteDeadline(time.Time{})

	var (
		wg         sync.WaitGroup
		exitCode   = 0
		detached   bool
		serverGone = make(chan struct{})
		once       sync.Once
	)
	closeAll := func() { once.Do(func() { close(serverGone) }) }

	// 4. Worker -> local stdout.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			_, data, err := conn.ReadMessage()
			if err != nil {
				closeAll()
				return
			}
			var f struct {
				Type     string `json:"type"`
				Data     string `json:"data"`
				ExitCode int    `json:"exit_code"`
				Signal   int    `json:"signal"`
				Code     string `json:"code"`
				Message  string `json:"message"`
			}
			if json.Unmarshal(data, &f) != nil {
				continue
			}
			switch f.Type {
			case "stdout", "stderr":
				_, _ = os.Stdout.WriteString(f.Data)
			case "error":
				if f.Code != "" {
					fmt.Fprintf(stderr, "\r\nairlock: %s: %s\r\n", f.Code, f.Message)
				}
			case "exit":
				if f.Signal != 0 {
					exitCode = 128 + f.Signal
				} else {
					exitCode = f.ExitCode
				}
				closeAll()
				return
			}
		}
	}()

	// 5. SIGWINCH -> resize frame.
	winch := make(chan os.Signal, 1)
	signal.Notify(winch, syscall.SIGWINCH)
	defer signal.Stop(winch)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-serverGone:
				return
			case <-winch:
				r, c := terminalSize(os.Stdout)
				sendJSON(conn, map[string]any{"type": "resize", "rows": r, "cols": c})
			}
		}
	}()

	// 6. Local stdin -> worker. Ctrl-] (0x1d) detaches.
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := os.Stdin.Read(buf)
			if n > 0 {
				if len(buf[:n]) == 1 && buf[0] == 0x1d {
					detached = true
					closeAll()
					_ = conn.WriteControl(websocket.CloseMessage,
						websocket.FormatCloseMessage(websocket.CloseNormalClosure, "detach"),
						time.Now().Add(time.Second))
					return
				}
				sendJSON(conn, map[string]any{"type": "stdin", "data": string(buf[:n])})
			}
			if err != nil {
				closeAll()
				return
			}
		}
	}()

	<-serverGone
	restore()
	wg.Wait()
	if detached {
		fmt.Fprintf(stderr, "\r\nairlock: detached from %s\r\n", sandbox)
		return 0, nil
	}
	return exitCode, nil
}

func sendJSON(conn *websocket.Conn, v any) {
	_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	b, _ := json.Marshal(v)
	_ = conn.WriteMessage(websocket.TextMessage, b)
	_ = conn.SetWriteDeadline(time.Time{})
}

// issueSandboxToken obtains a fresh sandbox token and exec URL.
func issueSandboxToken(baseURL, apiKey, sandbox string) (token, execURL string, err error) {
	u := strings.TrimRight(baseURL, "/") + "/v1/sandboxes/" + url.PathEscape(sandbox) + "/token"
	var resp struct {
		SandboxToken string `json:"sandbox_token"`
		ExecURL      string `json:"exec_url"`
	}
	if err := doJSON(http.MethodPost, u, apiKey, nil, &resp); err != nil {
		return "", "", err
	}
	if resp.SandboxToken == "" || resp.ExecURL == "" {
		return "", "", errors.New("control plane returned an empty token or exec url")
	}
	return resp.SandboxToken, resp.ExecURL, nil
}

// websocketURL converts an http(s) exec URL into a ws(s) URL.
func websocketURL(execURL string) (string, error) {
	u := strings.TrimRight(execURL, "/")
	if strings.HasPrefix(u, "https://") {
		return "wss://" + strings.TrimPrefix(u, "https://"), nil
	}
	if strings.HasPrefix(u, "http://") {
		return "ws://" + strings.TrimPrefix(u, "http://"), nil
	}
	return "", fmt.Errorf("unsupported exec url scheme: %s", execURL)
}
