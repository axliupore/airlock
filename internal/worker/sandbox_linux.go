//go:build linux

package worker

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/axliupore/airlock/internal/native/cgroup"
	"github.com/axliupore/airlock/internal/native/diskquota"
	"github.com/axliupore/airlock/internal/native/initproto"
	"github.com/axliupore/airlock/internal/native/netns"
	"github.com/axliupore/airlock/internal/native/rootfs"
	"github.com/axliupore/airlock/pkg/runtime"
	"github.com/creack/pty"
	"golang.org/x/sys/unix"
	"net"
)

var _ runtime.Sandbox = (*nativeSandbox)(nil)

type pendingExec struct {
	started chan initproto.ExecStarted
	errCh   chan error
}

type nativeSandbox struct {
	mgr       *Manager
	id        string
	spec      runtime.Spec
	tmpl      *Template
	resources runtime.Resources

	dir, merged, upper, work string
	uidSlot                  int
	hostUID, hostGID         uint32
	volume                   *diskquota.Volume
	preMounted               bool
	staleSessions            []*cgroup.Session // old warm-pool cgroups pinned by our cgroupns; removed after destroy
	netAttach                *netns.Attachment
	proxyURL                 string
	session                  *cgroup.Session
	cmd                      *exec.Cmd
	conn                     *initproto.Conn
	stderr                   *limitedBuffer
	initDone                 chan struct{}
	waitStarted              bool
	warm                     bool   // pre-warmed container waiting for claim/go
	warmID                   string // original sb-warm-* id before claim
	coldStart                time.Duration

	mu             sync.Mutex
	initExited     bool
	initExitErr    error
	dead           bool
	destroyed      bool
	failedAll      bool
	active         map[string]*nativeExec
	pending        map[string]*pendingExec
	pendingFiles   map[string]chan fileResp
	recentCommands []string

	snapshotMu  sync.Mutex
	destroyOnce sync.Once
	destroyErr  error
}

func (sb *nativeSandbox) ID() string { return sb.id }

// dispatchLoop is the single reader of the control socket. It routes frames to
// pending exec starts and running execs.
func (sb *nativeSandbox) dispatchLoop() {
	for {
		typ, body, fds, err := sb.conn.Recv()
		if err != nil {
			initproto.CloseFDs(fds)
			sb.mu.Lock()
			destroyed := sb.destroyed
			sb.mu.Unlock()
			if !destroyed {
				sb.failAll(fmt.Errorf("sandbox control connection closed: %w", err))
			} else {
				sb.failAll(errors.New("sandbox destroyed"))
			}
			return
		}
		switch typ {
		case initproto.MsgExecStarted:
			var m initproto.ExecStarted
			if err := initproto.DecodeBody(body, &m); err == nil {
				sb.mu.Lock()
				p := sb.pending[m.ExecID]
				sb.mu.Unlock()
				if p != nil {
					select {
					case p.started <- m:
					default:
					}
				}
			}
		case initproto.MsgExecExit:
			var m initproto.ExecExit
			if err := initproto.DecodeBody(body, &m); err == nil {
				sb.mu.Lock()
				e := sb.active[m.ExecID]
				sb.mu.Unlock()
				if e != nil {
					e.deliverExit(initExit{msg: m})
				}
			}
		case initproto.MsgExecErr:
			var m initproto.ExecErr
			if err := initproto.DecodeBody(body, &m); err == nil {
				sb.mu.Lock()
				p := sb.pending[m.ExecID]
				sb.mu.Unlock()
				if p != nil {
					perr := fmt.Errorf("init exec error %s (errno %d): %s", m.Code, m.Errno, m.Message)
					select {
					case p.errCh <- perr:
					default:
					}
				}
			}
		case initproto.MsgError:
			var ep initproto.ErrorPayload
			_ = initproto.DecodeBody(body, &ep)
			sb.failAll(fmt.Errorf("init protocol error %s: %s", ep.Code, ep.Message))
			_ = sb.conn.Close()
			initproto.CloseFDs(fds)
			return
		case initproto.MsgPing:
			var m initproto.Ping
			_ = initproto.DecodeBody(body, &m)
			_ = sb.conn.Send(initproto.MsgPong, initproto.Pong{TS: m.TS, ID: m.ID})
		case initproto.MsgFileOK:
			var m initproto.FileOK
			if err := initproto.DecodeBody(body, &m); err == nil {
				sb.mu.Lock()
				ch := sb.pendingFiles[m.ReqID]
				sb.mu.Unlock()
				if ch != nil {
					// Ownership of the received fd transfers to the waiter.
					select {
					case ch <- fileResp{typ: initproto.MsgFileOK, fds: fds}:
						fds = nil
					default:
					}
				}
			}
		case initproto.MsgFileErr:
			var m initproto.FileErr
			if err := initproto.DecodeBody(body, &m); err == nil {
				sb.mu.Lock()
				ch := sb.pendingFiles[m.ReqID]
				sb.mu.Unlock()
				if ch != nil {
					mc := m
					select {
					case ch <- fileResp{typ: initproto.MsgFileErr, fileErr: &mc}:
					default:
					}
				}
			}
		default:
			// Unknown frame type: ignore and drop any attached fds.
		}
		initproto.CloseFDs(fds)
	}
}

func (sb *nativeSandbox) failAll(err error) {
	sb.mu.Lock()
	if sb.failedAll {
		sb.mu.Unlock()
		return
	}
	sb.failedAll = true
	sb.dead = true
	pending := make([]*pendingExec, 0, len(sb.pending))
	for _, p := range sb.pending {
		pending = append(pending, p)
	}
	active := make([]*nativeExec, 0, len(sb.active))
	for _, e := range sb.active {
		active = append(active, e)
	}
	sb.mu.Unlock()
	for _, p := range pending {
		select {
		case p.errCh <- err:
		default:
		}
	}
	for _, e := range active {
		e.deliverExit(initExit{err: err})
	}
	pendingFiles := make([]chan fileResp, 0, len(sb.pendingFiles))
	sb.mu.Lock()
	for id, ch := range sb.pendingFiles {
		pendingFiles = append(pendingFiles, ch)
		delete(sb.pendingFiles, id)
	}
	sb.mu.Unlock()
	for _, ch := range pendingFiles {
		select {
		case ch <- fileResp{err: err}:
		default:
		}
	}
}

func newExecID() (string, error) {
	var b [5]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "ex_" + hex.EncodeToString(b[:]), nil
}

func makePipe() (r, w *os.File, err error) {
	var p [2]int
	if err := unix.Pipe2(p[:], unix.O_CLOEXEC); err != nil {
		return nil, nil, err
	}
	return os.NewFile(uintptr(p[0]), "pipe-r"), os.NewFile(uintptr(p[1]), "pipe-w"), nil
}

func mergeEnvMaps(maps ...map[string]string) map[string]string {
	out := make(map[string]string)
	for _, m := range maps {
		for k, v := range m {
			out[k] = v
		}
	}
	if _, ok := out["PATH"]; !ok {
		out["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	}
	return out
}

// Exec implements runtime.Sandbox.
func (sb *nativeSandbox) Exec(ctx context.Context, spec runtime.ExecSpec) (runtime.Exec, error) {
	id, err := newExecID()
	if err != nil {
		return nil, err
	}
	return sb.execWithID(ctx, spec, id)
}

// execWithID runs an exec with a caller-chosen id (generated internally for
// Exec, or pre-generated by the WS exec handler so audit/review records share
// the same id).
func (sb *nativeSandbox) execWithID(ctx context.Context, spec runtime.ExecSpec, execID string) (runtime.Exec, error) {
	if len(spec.Argv) == 0 {
		return nil, errors.New("worker: exec argv is empty")
	}
	if !initproto.ValidExecID(execID) {
		return nil, fmt.Errorf("worker: invalid exec id %q", execID)
	}
	cwd := spec.Cwd
	if cwd == "" {
		cwd = sb.spec.Workdir
	}
	if cwd == "" {
		cwd = sb.tmpl.Workdir
	}
	if cwd == "" {
		cwd = "/workspace"
	}
	if !strings.HasPrefix(cwd, "/") {
		return nil, fmt.Errorf("worker: exec cwd must be an absolute sandbox path: %q", cwd)
	}

	sb.mu.Lock()
	if sb.destroyed || sb.dead {
		sb.mu.Unlock()
		return nil, errors.New("worker: sandbox is not running")
	}
	proxyURL := sb.proxyURL
	sb.mu.Unlock()
	if sb.session == nil || sb.cmd == nil || sb.cmd.Process == nil {
		return nil, errors.New("worker: sandbox is not initialized")
	}

	// Prepare stdio. Non-tty uses three pipes; tty allocates a host pty pair
	// and ships the slave fd to __init (stderr is merged into stdout).
	var (
		stdinW      io.WriteCloser
		stdoutFile  *os.File
		stderrFile  *os.File
		ttyMaster   *os.File
		childEnds   []*os.File
		closeKeptFn func()
	)
	if spec.TTY {
		master, slave, err := pty.Open()
		if err != nil {
			return nil, fmt.Errorf("worker: open pty: %w", err)
		}
		rows, cols := spec.Rows, spec.Cols
		if rows == 0 {
			rows = 24
		}
		if cols == 0 {
			cols = 80
		}
		if err := pty.Setsize(master, &pty.Winsize{Rows: rows, Cols: cols}); err != nil {
			_ = master.Close()
			_ = slave.Close()
			return nil, fmt.Errorf("worker: pty setsize: %w", err)
		}
		ttyMaster = master
		stdoutFile = master
		stdinW = &nopWriteCloser{f: master}
		childEnds = []*os.File{slave}
		closeKeptFn = func() { _ = master.Close() }
	} else {
		stdinR, stdinWf, err := makePipe()
		if err != nil {
			return nil, err
		}
		stdoutR, stdoutW, err := makePipe()
		if err != nil {
			_ = stdinR.Close()
			_ = stdinWf.Close()
			return nil, err
		}
		stderrR, stderrW, err := makePipe()
		if err != nil {
			_ = stdinR.Close()
			_ = stdinWf.Close()
			_ = stdoutR.Close()
			_ = stdoutW.Close()
			return nil, err
		}
		stdinW = stdinWf
		stdoutFile = stdoutR
		stderrFile = stderrR
		childEnds = []*os.File{stdinR, stdoutW, stderrW}
		closeKeptFn = func() {
			_ = stdinWf.Close()
			_ = stdoutR.Close()
			_ = stderrR.Close()
		}
	}
	childClosed := false
	keptClosed := false
	closeChildEnds := func() {
		if childClosed {
			return
		}
		childClosed = true
		for _, f := range childEnds {
			_ = f.Close()
		}
	}
	closeKeptOnce := func() {
		if keptClosed {
			return
		}
		keptClosed = true
		closeKeptFn()
	}
	closeAll := func() {
		closeChildEnds()
		closeKeptOnce()
	}

	eg, err := sb.session.CreateExec(execID)
	if err != nil {
		closeAll()
		return nil, fmt.Errorf("worker: create exec cgroup: %w", err)
	}
	cleanupEarly := func(abortCtx context.Context) {
		_ = eg.KillAndRemove(abortCtx)
	}
	abortTimeout := func() (context.Context, context.CancelFunc) {
		return context.WithTimeout(context.Background(), 2*time.Second)
	}

	p := &pendingExec{
		started: make(chan initproto.ExecStarted, 1),
		errCh:   make(chan error, 1),
	}
	sb.mu.Lock()
	if sb.destroyed || sb.dead {
		sb.mu.Unlock()
		closeAll()
		cctx, cancel := abortTimeout()
		cleanupEarly(cctx)
		cancel()
		return nil, errors.New("worker: sandbox is not running")
	}
	sb.pending[execID] = p
	sb.mu.Unlock()
	removePending := func() {
		sb.mu.Lock()
		delete(sb.pending, execID)
		sb.mu.Unlock()
	}

	env := mergeEnvMaps(sb.tmpl.Env, sb.spec.Env, spec.Env)
	if proxyURL != "" {
		env["HTTP_PROXY"] = proxyURL
		env["HTTPS_PROXY"] = proxyURL
		env["http_proxy"] = proxyURL
		env["https_proxy"] = proxyURL
		env["NO_PROXY"] = ""
		env["no_proxy"] = ""
	}
	var timeoutMs int64
	if spec.Timeout > 0 {
		timeoutMs = spec.Timeout.Milliseconds()
	}
	req := initproto.ExecReq{
		ExecID:    execID,
		Argv:      spec.Argv,
		Cwd:       cwd,
		Env:       env,
		TTY:       spec.TTY,
		Rows:      spec.Rows,
		Cols:      spec.Cols,
		TimeoutMs: timeoutMs,
		Rlimits:   initproto.Rlimits{Nofile: 1024, Core: 0},
	}
	sendFds := make([]int, len(childEnds))
	for i, f := range childEnds {
		sendFds[i] = int(f.Fd())
	}
	if err := sb.conn.Send(initproto.MsgExecReq, req, sendFds...); err != nil {
		removePending()
		closeAll()
		cctx, cancel := abortTimeout()
		cleanupEarly(cctx)
		cancel()
		if errors.Is(err, initproto.ErrFrameTooLarge) {
			return nil, fmt.Errorf("worker: exec request exceeds 32KiB (E2BIG): %w", err)
		}
		return nil, fmt.Errorf("worker: send exec_req: %w", err)
	}
	// Kernel duplicated the fds into the socket; drop our copies of the
	// child-side ends. Kept ends are still owned by this function until they
	// are transferred to the output pumps.
	closeChildEnds()

	failBeforeTransfer := func() {
		closeKeptOnce()
	}
	var started initproto.ExecStarted
	select {
	case started = <-p.started:
	case perr := <-p.errCh:
		removePending()
		failBeforeTransfer()
		cctx, cancel := abortTimeout()
		cleanupEarly(cctx)
		cancel()
		return nil, perr
	case <-ctx.Done():
		removePending()
		_ = sb.conn.Send(initproto.MsgExecErr, initproto.ExecErr{
			ExecID: execID, Code: "EIO", Message: "exec start canceled: " + ctx.Err().Error(),
		})
		failBeforeTransfer()
		cctx, cancel := abortTimeout()
		cleanupEarly(cctx)
		cancel()
		return nil, ctx.Err()
	}

	hostPid, err := resolveHostPID(sb.cmd.Process.Pid, started.NSPid)
	if err != nil {
		removePending()
		_ = sb.conn.Send(initproto.MsgExecErr, initproto.ExecErr{
			ExecID: execID, Code: "EIO", Message: err.Error(),
		})
		failBeforeTransfer()
		cctx, cancel := abortTimeout()
		cleanupEarly(cctx)
		cancel()
		return nil, fmt.Errorf("worker: resolve host pid for ns pid %d: %w", started.NSPid, err)
	}
	if err := eg.AddProc(hostPid); err != nil {
		removePending()
		_ = sb.conn.Send(initproto.MsgExecErr, initproto.ExecErr{
			ExecID: execID, Code: "EIO", Message: "cgroup.procs: " + err.Error(),
		})
		failBeforeTransfer()
		cctx, cancel := abortTimeout()
		cleanupEarly(cctx)
		cancel()
		return nil, fmt.Errorf("worker: add pid %d to exec cgroup: %w", hostPid, err)
	}

	e := &nativeExec{
		sb:        sb,
		id:        execID,
		eg:        eg,
		stdin:     stdinW,
		tty:       spec.TTY,
		ttyMaster: ttyMaster,
		exitCh:    make(chan initExit, 1),
	}
	e.stdout = newOutputReader(stdoutFile, sb.mgr.cfg.OutputLimitBytes, &e.truncated)
	if stderrFile != nil {
		e.stderr = newOutputReader(stderrFile, sb.mgr.cfg.OutputLimitBytes, &e.truncated)
	}
	// Ownership of the kept fds is now with the output pumps/stdin writer.
	keptClosed = true
	if ev, err := sb.session.Events(); err == nil {
		e.sessionOOMBase = ev.OOM // session-local OOM trigger count
	}

	sb.mu.Lock()
	if sb.destroyed || sb.dead {
		sb.mu.Unlock()
		removePending()
		cctx, cancel := abortTimeout()
		cleanupEarly(cctx)
		cancel()
		e.waitPumps(time.Second)
		return nil, errors.New("worker: sandbox is not running")
	}
	delete(sb.pending, execID)
	sb.active[execID] = e
	sb.mu.Unlock()

	if err := sb.conn.Send(initproto.MsgExecContinue, initproto.ExecContinue{ExecID: execID}); err != nil {
		sb.mu.Lock()
		delete(sb.active, execID)
		sb.mu.Unlock()
		cctx, cancel := abortTimeout()
		cleanupEarly(cctx)
		cancel()
		e.waitPumps(time.Second)
		return nil, fmt.Errorf("worker: send exec_continue: %w", err)
	}
	if spec.Timeout > 0 {
		e.timer = time.AfterFunc(spec.Timeout, func() {
			e.timedOut.Store(true)
			_ = eg.Kill()
		})
	}
	sb.mu.Lock()
	sb.noteRecentCommandLocked(spec.Argv)
	sb.mu.Unlock()
	return e, nil
}

const maxRecentCommands = 20

func (sb *nativeSandbox) noteRecentCommandLocked(argv []string) {
	s := strings.Join(argv, " ")
	if len(s) > 256 {
		s = s[:256]
	}
	sb.recentCommands = append(sb.recentCommands, s)
	if len(sb.recentCommands) > maxRecentCommands {
		sb.recentCommands = append([]string(nil), sb.recentCommands[len(sb.recentCommands)-maxRecentCommands:]...)
	}
}

func (sb *nativeSandbox) recentCommandList() []string {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	return append([]string(nil), sb.recentCommands...)
}

// attachNetwork creates the sandbox veth/route/nftables guard for proxy mode.
// none mode needs no host-side work (lo is brought up by __init).
func (sb *nativeSandbox) attachNetwork(ctx context.Context) error {
	if sb.spec.Network.Mode != runtime.NetworkProxy {
		return nil
	}
	if sb.mgr == nil || sb.mgr.net == nil {
		return errors.New("worker: network manager unavailable")
	}
	att, err := sb.mgr.net.Attach(ctx, sb.id, sb.cmd.Process.Pid)
	if err != nil {
		return err
	}
	proxyURL := "http://" + net.JoinHostPort(att.HostIP.String(), strconv.Itoa(att.ProxyPort))
	sb.mu.Lock()
	sb.netAttach = att
	sb.proxyURL = proxyURL
	sb.mu.Unlock()
	return nil
}

func (sb *nativeSandbox) detachNetwork(ctx context.Context) error {
	sb.mu.Lock()
	had := sb.netAttach != nil
	sb.netAttach = nil
	sb.proxyURL = ""
	sb.mu.Unlock()
	if !had || sb.mgr == nil || sb.mgr.net == nil {
		return nil
	}
	return sb.mgr.net.Detach(ctx, sb.id)
}

// nopWriteCloser lets PTY master writes go through Exec.Stdin without closing
// the master (and therefore the output stream) on stdin Close.
type nopWriteCloser struct{ f *os.File }

func (n *nopWriteCloser) Write(p []byte) (int, error) { return n.f.Write(p) }
func (n *nopWriteCloser) Close() error                { return nil }

// Stats implements runtime.Sandbox.
func (sb *nativeSandbox) Stats(ctx context.Context) (runtime.Stats, error) {
	if sb.session == nil {
		return runtime.Stats{}, errors.New("worker: sandbox has no cgroup")
	}
	st, err := sb.session.Stats()
	if err != nil {
		return runtime.Stats{}, err
	}
	return runtime.Stats{
		CPUUsec:       st.CPUUsec,
		MemoryCurrent: st.MemoryCurrent,
		MemoryPeak:    st.MemoryPeak,
		PidsCurrent:   st.PidsCurrent,
		PidsPeak:      st.PidsPeak,
		OOMKills:      st.OOMKills,
	}, nil
}

// Destroy implements runtime.Sandbox.
func (sb *nativeSandbox) Destroy(ctx context.Context) error {
	sb.destroyOnce.Do(func() {
		sb.destroyErr = sb.destroy(ctx)
	})
	return sb.destroyErr
}

func (sb *nativeSandbox) destroy(ctx context.Context) error {
	var errs []error
	sb.mu.Lock()
	sb.destroyed = true
	conn := sb.conn
	sb.mu.Unlock()

	// 1) Ask init to shut down.
	if conn != nil {
		_ = conn.Send(initproto.MsgShutdown, initproto.Shutdown{Force: true})
	}
	// 2) Wait for init to exit; fall back to cgroup.kill then SIGKILL.
	if sb.waitStarted {
		if !waitChan(sb.initDone, 2*time.Second) {
			if sb.session != nil {
				_ = sb.session.Kill()
			}
			if !waitChan(sb.initDone, 3*time.Second) && sb.cmd != nil && sb.cmd.Process != nil {
				_ = sb.cmd.Process.Kill()
				waitChan(sb.initDone, 2*time.Second)
			}
		}
	}
	if conn != nil {
		_ = conn.Close()
	}
	sb.failAll(errors.New("sandbox destroyed"))

	// 3) cgroup: kill subtree, wait empty, remove.
	if sb.session != nil {
		cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := sb.session.Destroy(cctx); err != nil && !os.IsNotExist(err) {
			errs = append(errs, fmt.Errorf("cgroup destroy: %w", err))
		}
		cancel()
		sb.session = nil
	}
	sb.cleanupStaleSessions()

	// Detach veth / IPAM / nftables guard for proxy-mode sandboxes.
	ndctx, ndcancel := context.WithTimeout(context.Background(), 3*time.Second)
	if err := sb.detachNetwork(ndctx); err != nil {
		errs = append(errs, fmt.Errorf("network detach: %w", err))
	}
	ndcancel()

	// 4) worker pre-mounted overlay (fallback mode) is visible in host ns.
	if sb.preMounted && sb.merged != "" {
		if err := rootfs.UnmountHostOverlay(sb.merged); err != nil {
			errs = append(errs, err)
		}
		sb.preMounted = false
	}
	// 5) Unmount hard-limited disk and remove directories.
	if sb.volume != nil {
		if err := sb.volume.Close(); err != nil {
			errs = append(errs, err)
		}
		sb.volume = nil
	}
	if sb.dir != "" {
		if err := os.RemoveAll(sb.dir); err != nil {
			errs = append(errs, fmt.Errorf("remove sandbox dir: %w", err))
		}
	}
	if sb.uidSlot >= 0 {
		sb.mgr.uids.Free(sb.uidSlot)
		sb.uidSlot = -1
	}
	sb.mgr.mu.Lock()
	// Only remove the map entry if it still points at this instance; a
	// stale/duplicate sandbox must never evict a newer sandbox with the same
	// id.
	if cur := sb.mgr.sandboxes[sb.id]; cur == sb {
		delete(sb.mgr.sandboxes, sb.id)
	}
	sb.mgr.mu.Unlock()

	if len(errs) > 0 {
		for _, e := range errs {
			log.Printf("worker: sandbox=%s destroy: %v", sb.id, e)
		}
		return errors.Join(errs...)
	}
	return nil
}

// cleanupStaleSessions removes warm-pool cgroups whose cgroup namespace is no
// longer pinned by a live init. They become removable only after the claimed
// sandbox (and its cgroupns) has exited.
func (sb *nativeSandbox) cleanupStaleSessions() {
	sb.mu.Lock()
	stale := sb.staleSessions
	sb.staleSessions = nil
	sb.mu.Unlock()
	var keep []*cgroup.Session
	for _, old := range stale {
		if old == nil {
			continue
		}
		if err := old.RemoveEmpty(); err != nil {
			if !os.IsNotExist(err) {
				log.Printf("worker: sandbox=%s stale cgroup %s: %v", sb.id, old.Path, err)
				keep = append(keep, old)
			}
		}
	}
	if len(keep) > 0 {
		sb.mu.Lock()
		sb.staleSessions = append(sb.staleSessions, keep...)
		sb.mu.Unlock()
	}
}

func waitChan(ch <-chan struct{}, d time.Duration) bool {
	select {
	case <-ch:
		return true
	case <-time.After(d):
		return false
	}
}
