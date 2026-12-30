//go:build linux

package worker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"net/http"
	"path"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/axliupore/airlock/internal/control/execsvc"
	"github.com/axliupore/airlock/internal/control/token"
	"github.com/axliupore/airlock/internal/guard/static"
	"github.com/axliupore/airlock/pkg/runtime"
	"github.com/gorilla/websocket"
)

var wsUpgrader = websocket.Upgrader{
	ReadBufferSize:  32 * 1024,
	WriteBufferSize: 32 * 1024,
	CheckOrigin:     func(r *http.Request) bool { return true },
}

func wsToken(r *http.Request) string {
	if tok := bearerToken(r); tok != "" {
		return tok
	}
	return r.URL.Query().Get("token")
}

func (s *Server) authorizeWS(r *http.Request, sandboxID string) (token.Claims, int, string, string) {
	v := s.getVerifier()
	if v == nil {
		return token.Claims{}, http.StatusServiceUnavailable, "verifier_unavailable", "worker has not received the CP public key yet"
	}
	raw := wsToken(r)
	if raw == "" {
		return token.Claims{}, http.StatusUnauthorized, "unauthorized", "missing sandbox token"
	}
	claims, err := v.Verify(raw)
	if err != nil {
		return token.Claims{}, http.StatusUnauthorized, "unauthorized", "invalid or expired sandbox token"
	}
	if claims.Type != token.TypeSandbox {
		return token.Claims{}, http.StatusForbidden, "forbidden", "token is not a sandbox token"
	}
	if !(claims.HasScope(token.ScopeExec) || claims.HasScope(token.ScopeSandboxRW)) {
		return token.Claims{}, http.StatusForbidden, "forbidden", "token lacks exec scope"
	}
	if claims.SandboxID != sandboxID {
		return token.Claims{}, http.StatusForbidden, "forbidden", "token is bound to another sandbox"
	}
	sb := s.lookupSandbox(sandboxID)
	if sb == nil {
		return token.Claims{}, http.StatusNotFound, "sandbox_not_found", "sandbox not found on this worker"
	}
	if claims.Tenant != sb.spec.Tenant {
		return token.Claims{}, http.StatusForbidden, "forbidden", "token tenant does not match sandbox"
	}
	return claims, 0, "", ""
}

func parseSignal(name string) syscall.Signal {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "SIGINT", "INT", "2":
		return syscall.SIGINT
	case "SIGTERM", "TERM", "15":
		return syscall.SIGTERM
	case "SIGKILL", "KILL", "9":
		return syscall.SIGKILL
	case "SIGHUP", "HUP", "1":
		return syscall.SIGHUP
	case "SIGQUIT", "QUIT", "3":
		return syscall.SIGQUIT
	case "SIGTSTP", "TSTP", "20":
		return syscall.SIGTSTP
	case "SIGCONT", "CONT", "18":
		return syscall.SIGCONT
	case "SIGUSR1", "USR1", "10":
		return syscall.SIGUSR1
	case "SIGUSR2", "USR2", "12":
		return syscall.SIGUSR2
	}
	return 0
}

func cmdPreviewHash(cmd []string) (string, string) {
	joined := strings.Join(cmd, " ")
	preview := joined
	if len(preview) > 256 {
		preview = preview[:256]
	}
	sum := sha256.Sum256([]byte(strings.Join(cmd, "\x00")))
	return preview, hex.EncodeToString(sum[:])
}

// handleWSExec implements WS /v1/sandboxes/{id}/exec with the DESIGN 5.1
// frame contract.
func (s *Server) handleWSExec(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	claims, status, code, msg := s.authorizeWS(r, id)
	if status != 0 {
		s.writeError(w, r, status, code, msg)
		return
	}
	sb := s.lookupSandbox(id)
	if sb == nil {
		s.writeError(w, r, http.StatusNotFound, "sandbox_not_found", "sandbox not found on this worker")
		return
	}
	conn, err := wsUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()

	var writeMu sync.Mutex
	send := func(v any) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		return conn.WriteJSON(v)
	}
	sendError := func(code, msg string) {
		_ = send(execsvc.WSServerFrame{Type: "error", Code: code, Message: msg})
	}
	sendErrorFrame := func(f execsvc.WSServerFrame) {
		f.Type = "error"
		_ = send(f)
	}

	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	var first execsvc.WSClientFrame
	if err := conn.ReadJSON(&first); err != nil {
		sendError("invalid_request", "expected first JSON frame: "+err.Error())
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	if len(first.Cmd) == 0 {
		sendError("invalid_request", "first frame must include non-empty cmd")
		return
	}

	execID, err := newExecID()
	if err != nil {
		sendError("internal_error", err.Error())
		return
	}

	// Guardrail review via CP internal API. The request carries the
	// requester identity (from the token subject), env digest, referenced
	// file digests (for TOCTOU-safe approval hashing) and recent commands.
	decisionID := ""
	if ctrl := s.getControl(); ctrl != nil {
		effCwd := first.Cwd
		if effCwd == "" {
			effCwd = sb.spec.Workdir
		}
		if effCwd == "" && sb.tmpl != nil {
			effCwd = sb.tmpl.Workdir
		}
		if effCwd == "" {
			effCwd = "/workspace"
		}
		refs := computeReferencedDigests(r.Context(), sb, effCwd, first.Cmd)
		requester := claims.Subject
		if requester == "" {
			requester = "sandbox:" + id
		}
		rctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		rev, rerr := ctrl.Review(rctx, execsvc.ReviewRequest{
			TenantID: claims.Tenant, SandboxID: id, ExecID: execID,
			Cmd: first.Cmd, Cwd: first.Cwd, TTY: first.TTY,
			Requester: requester, EnvDigest: static.NormalizeEnvDigest(first.Env),
			ReferencedFileDigests: refs, RecentCommands: sb.recentCommandList(),
		})
		cancel()
		if rerr != nil {
			sendError("review_failed", rerr.Error())
			return
		}
		switch rev.Decision {
		case "allow":
			decisionID = rev.DecisionID
		case "require_approval":
			code := rev.Code
			if code == "" {
				code = "approval_required"
			}
			sendErrorFrame(execsvc.WSServerFrame{
				Code: code, Message: rev.Reason, ApprovalID: rev.ApprovalID,
			})
			return
		default:
			sendErrorFrame(execsvc.WSServerFrame{
				Code: rev.Code, Message: rev.Reason,
			})
			_ = send(execsvc.WSExitFrame{Type: "exit", Reason: string(runtime.ExitDenied), ExitCode: 0, Signal: 0,
				Usage: execsvc.WSExecUsage{}})
			return
		}
	}

	spec := runtime.ExecSpec{
		Argv: first.Cmd, Cwd: first.Cwd, Env: first.Env, TTY: first.TTY,
		Rows: first.Rows, Cols: first.Cols,
	}
	if first.TimeoutMS > 0 {
		spec.Timeout = time.Duration(first.TimeoutMS) * time.Millisecond
	}
	started := time.Now()
	ex, err := sb.execWithID(r.Context(), spec, execID)
	if err != nil {
		sendError("exec_failed", err.Error())
		return
	}
	execCtx, cancelExec := context.WithCancel(context.Background())
	defer cancelExec()

	var firstByteOnce sync.Once
	var firstByteMu sync.Mutex
	var firstByte time.Duration
	markFirstByte := func() {
		firstByteOnce.Do(func() {
			firstByteMu.Lock()
			firstByte = time.Since(started)
			firstByteMu.Unlock()
		})
	}

	var wg sync.WaitGroup
	relay := func(typ string, rd io.Reader) {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		for {
			n, rerr := rd.Read(buf)
			if n > 0 {
				markFirstByte()
				if err := send(execsvc.WSServerFrame{Type: typ, Data: string(buf[:n])}); err != nil {
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}
	wg.Add(2)
	go relay("stdout", ex.Stdout())
	go relay("stderr", ex.Stderr())

	go func() {
		for {
			var f execsvc.WSClientFrame
			if err := conn.ReadJSON(&f); err != nil {
				cancelExec()
				return
			}
			switch f.Type {
			case "stdin":
				if f.Data != "" {
					_, _ = io.WriteString(ex.Stdin(), f.Data)
				}
			case "resize":
				_ = ex.Resize(f.Rows, f.Cols)
			case "signal":
				if sig := parseSignal(f.Signal); sig != 0 {
					_ = ex.Signal(sig)
				}
			}
		}
	}()

	exit, werr := ex.Wait(execCtx)
	wg.Wait()
	cancelExec()
	ended := time.Now()
	firstByteMu.Lock()
	fb := firstByte
	firstByteMu.Unlock()
	tmpl := ""
	if sb.tmpl != nil {
		tmpl = sb.tmpl.Name
	}
	s.observeExec(tmpl, exit, ended.Sub(started), fb)
	if werr != nil && exit.Error == "" {
		exit.Error = werr.Error()
	}

	// Record exec in CP (execs + usage_daily + audit) before sending exit.
	if ctrl := s.getControl(); ctrl != nil {
		preview, hash := cmdPreviewHash(first.Cmd)
		rec := execsvc.ExecRecord{
			ID: execID, SandboxID: id, TenantID: claims.Tenant,
			CmdPreview: preview, CmdHash: hash, TTY: first.TTY, DecisionID: decisionID,
			StartedAt: started, EndedAt: ended, Exit: exit,
		}
		rctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		if rerr := ctrl.ReportExec(rctx, rec); rerr != nil {
			s.logger.Error("worker: report exec failed", "exec_id", execID, "error", rerr)
		}
		cancel()
	}

	_ = send(execsvc.WSExitFrame{
		Type: "exit", Reason: string(exit.Reason), ExitCode: exit.Code, Signal: exit.Signal,
		Usage: execsvc.WSExecUsage{
			CPUUsec: exit.CPUUsec, MaxrssBytes: exit.PeakMemoryBytes,
			OOMKilled: exit.OOMKilled, Truncated: exit.Truncated,
		},
	})
	_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(time.Second))
}

const maxReferencedFileBytes = 1 << 20

var errReferencedTooLarge = errors.New("referenced file exceeds 1MiB digest limit")

type cappedHashWriter struct {
	h    hash.Hash
	n    int64
	max  int64
	over bool
}

func (w *cappedHashWriter) Write(p []byte) (int, error) {
	if w.n+int64(len(p)) > w.max {
		w.over = true
		return 0, errReferencedTooLarge
	}
	w.n += int64(len(p))
	return w.h.Write(p)
}

// computeReferencedDigests reads script files referenced by argv (resolved
// relative to cwd) from inside the sandbox and returns sha256 content digests.
// Files are capped at 1MiB; unreadable/oversized files get a sentinel digest so
// changing them still invalidates approvals.
func computeReferencedDigests(ctx context.Context, sb *nativeSandbox, cwd string, argv []string) map[string]string {
	refs := static.ReferencedFiles(argv)
	if len(refs) == 0 {
		return nil
	}
	out := make(map[string]string, len(refs))
	for _, ref := range refs {
		key := path.Clean(ref)
		if !strings.HasPrefix(key, "/") {
			key = path.Clean(path.Join(cwd, key))
		}
		h := sha256.New()
		w := &cappedHashWriter{h: h, max: maxReferencedFileBytes}
		rctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		_, err := sb.ReadFile(rctx, key, w)
		cancel()
		switch {
		case err == nil:
			out[key] = hex.EncodeToString(h.Sum(nil))
		case w.over || errors.Is(err, errFileTooLarge):
			out[key] = "too_large"
		default:
			out[key] = "unavailable"
		}
	}
	return out
}
