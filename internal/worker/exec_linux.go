//go:build linux

package worker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/axliupore/airlock/internal/native/cgroup"
	"github.com/axliupore/airlock/internal/native/initproto"
	"github.com/axliupore/airlock/pkg/runtime"
	"github.com/creack/pty"
)

var _ runtime.Exec = (*nativeExec)(nil)

type initExit struct {
	msg initproto.ExecExit
	err error
}

type nativeExec struct {
	sb *nativeSandbox
	id string
	eg *cgroup.ExecGroup

	stdin     io.WriteCloser
	stdout    *outputReader
	stderr    *outputReader // nil for PTY (stderr is merged into stdout)
	tty       bool
	ttyMaster *os.File

	timer     *time.Timer
	timedOut  atomic.Bool
	canceled  atomic.Bool
	truncated atomic.Bool

	sessionOOMBase int64

	exitCh   chan initExit
	waitOnce sync.Once
	exit     runtime.Exit
	waitErr  error
}

func (e *nativeExec) ID() string            { return e.id }
func (e *nativeExec) Stdin() io.WriteCloser { return e.stdin }
func (e *nativeExec) Stdout() io.Reader     { return e.stdout }
func (e *nativeExec) Stderr() io.Reader {
	if e.stderr == nil {
		return bytes.NewReader(nil)
	}
	return e.stderr
}

func (e *nativeExec) Resize(rows, cols uint16) error {
	if !e.tty || e.ttyMaster == nil {
		return errors.New("worker: resize requires a PTY exec")
	}
	if rows == 0 {
		rows = 24
	}
	if cols == 0 {
		cols = 80
	}
	return pty.Setsize(e.ttyMaster, &pty.Winsize{Rows: rows, Cols: cols})
}

func (e *nativeExec) Signal(sig os.Signal) error {
	ss, ok := sig.(syscall.Signal)
	if !ok {
		return fmt.Errorf("worker: unsupported signal type %T", sig)
	}
	if err := e.sb.conn.Send(initproto.MsgExecSignal, initproto.ExecSignal{ExecID: e.id, Sig: int(ss)}); err != nil {
		return fmt.Errorf("worker: send exec_signal: %w", err)
	}
	if ss == syscall.SIGKILL {
		// Also kill the whole per-exec subtree, including escaped descendants.
		_ = e.eg.Kill()
	}
	return nil
}

func (e *nativeExec) deliverExit(ex initExit) {
	select {
	case e.exitCh <- ex:
	default:
	}
}

func (e *nativeExec) Wait(ctx context.Context) (runtime.Exit, error) {
	e.waitOnce.Do(func() {
		e.exit, e.waitErr = e.doWait(ctx)
	})
	return e.exit, e.waitErr
}

func (e *nativeExec) doWait(ctx context.Context) (runtime.Exit, error) {
	var ex initExit
	select {
	case ex = <-e.exitCh:
	case <-ctx.Done():
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			e.timedOut.Store(true)
		} else {
			e.canceled.Store(true)
		}
		// Timeout/cancel: kill the whole per-exec cgroup (escaped descendants
		// included), then wait for init to report the root child exit.
		_ = e.eg.Kill()
		ex = <-e.exitCh
	}
	if e.timer != nil {
		e.timer.Stop()
	}

	// Cgroup accounting must be sampled before the cgroup is removed.
	ev, evErr := e.eg.Events()
	st, _ := e.eg.Stats()
	var sessOOM int64
	if e.sb.session != nil {
		if sev, err := e.sb.session.Events(); err == nil {
			sessOOM = sev.OOM // session-level memory.max OOM trigger count
		}
	}
	// memory.events.local semantics:
	//   - ev.OOM > 0: this exec cgroup hit its own memory.max (child OOM).
	//   - ev.OOMKill > 0 while ev.OOM == 0: processes here were killed by an
	//     OOM triggered in an ancestor (session memory.max, parent OOM). With
	//     memory.oom.group=1 the whole exec cgroup is killed together.
	ownOOM := evErr == nil && ev.OOM > 0
	victimOfParentOOM := evErr == nil && sessOOM > e.sessionOOMBase && ev.OOM == 0 && ev.OOMKill > 0
	oom := ownOOM || victimOfParentOOM

	// Kill any remaining descendants (setsid/double-fork) in this exec's
	// cgroup, wait until it is empty and remove it. This also closes all
	// writers of the stdio pipes so the output pumps reach EOF.
	cctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	if err := e.eg.KillAndRemove(cctx); err != nil && !os.IsNotExist(err) {
		log.Printf("worker: sandbox=%s exec=%s cgroup cleanup: %v", e.sb.id, e.id, err)
	}
	cancel()

	// Output pumps run independently of the consumer and finish once every
	// writer is gone; waiting for them makes Truncated deterministic.
	e.waitPumps(2 * time.Second)

	e.sb.mu.Lock()
	delete(e.sb.active, e.id)
	e.sb.mu.Unlock()

	if e.stdin != nil {
		_ = e.stdin.Close()
	}

	var out runtime.Exit
	if ex.err != nil {
		out = runtime.Exit{
			Reason: runtime.ExitKilled,
			Error:  ex.err.Error(),
		}
		return out, ex.err
	}
	msg := ex.msg
	reason := runtime.ExitReason(msg.Reason)
	switch {
	case oom:
		reason = runtime.ExitOOM
	case e.timedOut.Load():
		reason = runtime.ExitTimeout
	case e.canceled.Load():
		reason = runtime.ExitKilled
	default:
		if reason == "" {
			reason = runtime.ExitSignaled
		}
	}
	cpu := msg.Usage.CPUUsec
	if st.CPUUsec > cpu {
		cpu = st.CPUUsec
	}
	peak := msg.Usage.MaxrssBytes
	if st.MemoryPeak > peak {
		peak = st.MemoryPeak
	}
	out = runtime.Exit{
		Reason:          reason,
		Code:            msg.ExitCode,
		Signal:          msg.Signal,
		CPUUsec:         cpu,
		PeakMemoryBytes: peak,
		OOMKilled:       oom,
		Truncated:       e.truncated.Load() || msg.Usage.Truncated,
		Error:           msg.Error,
	}
	return out, nil
}

// outputReader drains a stdio pipe in a background goroutine into a bounded
// buffer (at most limit bytes). The pump never blocks on the consumer, so the
// child can always finish; extra bytes are discarded, Truncated is recorded,
// and the consumer streams whatever was captured.
type outputReader struct {
	f         *os.File
	limit     int64
	truncated *atomic.Bool

	mu     sync.Mutex
	cond   *sync.Cond
	buf    []byte
	eof    bool
	ferr   error
	done   chan struct{}
	closed sync.Once
}

func newOutputReader(f *os.File, limit int64, truncated *atomic.Bool) *outputReader {
	r := &outputReader{f: f, limit: limit, truncated: truncated, done: make(chan struct{})}
	r.cond = sync.NewCond(&r.mu)
	go r.pump()
	return r
}

func (r *outputReader) pump() {
	defer close(r.done)
	defer r.f.Close()
	tmp := make([]byte, 32*1024)
	var stored int64
	for {
		n, err := r.f.Read(tmp)
		if n > 0 {
			r.mu.Lock()
			if r.limit <= 0 || stored+int64(n) <= r.limit {
				r.buf = append(r.buf, tmp[:n]...)
				stored += int64(n)
			} else {
				allowed := r.limit - stored
				if allowed > 0 {
					r.buf = append(r.buf, tmp[:allowed]...)
					stored = r.limit
				}
				r.truncated.Store(true)
			}
			r.cond.Broadcast()
			r.mu.Unlock()
		}
		if err != nil {
			r.mu.Lock()
			if !errors.Is(err, io.EOF) && !errors.Is(err, os.ErrClosed) && !errors.Is(err, syscall.EIO) {
				r.ferr = err
			}
			r.eof = true
			r.cond.Broadcast()
			r.mu.Unlock()
			return
		}
	}
}

func (r *outputReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for len(r.buf) == 0 && !r.eof {
		r.cond.Wait()
	}
	if len(r.buf) > 0 {
		n := copy(p, r.buf)
		r.buf = r.buf[n:]
		if len(r.buf) == 0 {
			r.buf = nil
		}
		return n, nil
	}
	if r.ferr != nil {
		return 0, r.ferr
	}
	return 0, io.EOF
}

func (e *nativeExec) waitPumps(d time.Duration) {
	if e.stdout != nil {
		e.stdout.wait(d)
	}
	if e.stderr != nil {
		e.stderr.wait(d)
	}
}

func (r *outputReader) wait(d time.Duration) {
	select {
	case <-r.done:
	case <-time.After(d):
		r.closed.Do(func() { _ = r.f.Close() })
		select {
		case <-r.done:
		case <-time.After(time.Second):
		}
	}
}
