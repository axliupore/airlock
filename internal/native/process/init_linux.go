//go:build linux

package process

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/axliupore/airlock/internal/native/initproto"
	"github.com/axliupore/airlock/internal/native/landlock"
	"github.com/axliupore/airlock/internal/native/rootfs"
	"github.com/axliupore/airlock/internal/native/seccomp"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const shimSandboxPath = "/.airlock/bin/airlock-sandbox"

// RunInit is the entry point of `airlock-sandbox __init`.
func RunInit() int {
	// __init is PID 1 in the sandbox and runs with sandbox-root credentials.
	// Make it non-dumpable before reading any untrusted input so a sandbox
	// process cannot open /proc/1/mem and hijack it (which would yield init's
	// capabilities and the worker control socket) on hosts with
	// kernel.yama.ptrace_scope=0.
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		fmt.Fprintf(os.Stderr, "airlock-init: prctl(PR_SET_DUMPABLE): %v\n", err)
		return 1
	}
	// fd 3 is the control socketpair end passed via ExtraFiles (no CLOEXEC).
	// Mark it close-on-exec so forked shims/targets never inherit the control
	// channel.
	if _, err := unix.FcntlInt(3, unix.F_SETFD, unix.FD_CLOEXEC); err != nil {
		fmt.Fprintf(os.Stderr, "airlock-init: fcntl(fd 3): %v\n", err)
		return 1
	}
	conn := initproto.NewConn(3)

	cfgFile := os.NewFile(4, "init-config")
	if cfgFile == nil {
		fmt.Fprintln(os.Stderr, "airlock-init: missing config fd")
		return 1
	}
	rawCfg, err := io.ReadAll(cfgFile)
	_ = cfgFile.Close()
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock-init: read config: %v\n", err)
		_ = conn.Send(initproto.MsgError, initproto.ErrorPayload{Code: "EIO", Message: err.Error()})
		return 1
	}
	var cfg InitConfig
	if err := json.Unmarshal(rawCfg, &cfg); err != nil {
		fmt.Fprintf(os.Stderr, "airlock-init: decode config: %v\n", err)
		_ = conn.Send(initproto.MsgError, initproto.ErrorPayload{Code: "EINVAL", Message: err.Error()})
		return 1
	}
	if cfg.Hostname == "" {
		cfg.Hostname = "sandbox"
	}
	if cfg.Workdir == "" {
		cfg.Workdir = "/workspace"
	}
	maskPaths := cfg.MaskPaths
	if len(maskPaths) == 0 {
		maskPaths = DefaultMaskPaths
	}

	warnings, err := rootfs.Setup(rootfs.Config{
		Lower:               cfg.Lower,
		Upper:               cfg.Upper,
		Work:                cfg.Work,
		Merged:              cfg.Merged,
		ShimPath:            cfg.ShimPath,
		OverlayPreMounted:   cfg.OverlayPreMounted,
		Hostname:            cfg.Hostname,
		DevShmSizeBytes:     cfg.DevShmSizeBytes,
		DefaultUID:          cfg.DefaultUID,
		DefaultGID:          cfg.DefaultGID,
		MaskPaths:           maskPaths,
		AllowDegradedMounts: cfg.AllowDegradedMounts,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock-init: rootfs setup: %v\n", err)
		_ = conn.Send(initproto.MsgError, initproto.ErrorPayload{Code: "EINIT", Message: err.Error()})
		return 1
	}

	if err := bringUpLoopback(); err != nil {
		warnings = append(warnings, fmt.Sprintf("set lo up: %v", err))
	}
	caps := []string{"seccomp", "pidns", "netns", "cgroupns"}
	abi, abiErr := landlock.ProbeABI()
	ready := initproto.InitReady{
		PID:             os.Getpid(),
		MountOK:         true,
		Warnings:        warnings,
		ProtocolVersion: int(initproto.Version),
	}
	if abiErr == nil {
		ready.LandlockABI = abi
	}
	if cfg.Landlock != nil && cfg.Landlock.Enabled {
		if abiErr != nil || abi < landlock.RequiredABI {
			msg := fmt.Sprintf("Landlock ABI >= %d required by policy (got abi=%d err=%v)", landlock.RequiredABI, abi, abiErr)
			fmt.Fprintf(os.Stderr, "airlock-init: %s\n", msg)
			_ = conn.Send(initproto.MsgError, initproto.ErrorPayload{Code: "LANDLOCK_UNAVAILABLE", Message: msg})
			return 1
		}
		caps = append(caps, fmt.Sprintf("landlock:abi=%d", abi))
	} else {
		caps = append(caps, "landlock:disabled")
	}
	ready.Capabilities = caps
	if err := conn.Send(initproto.MsgInitReady, ready); err != nil {
		fmt.Fprintf(os.Stderr, "airlock-init: send init_ready: %v\n", err)
		return 1
	}

	// Wait for `go`; the worker will not send it until init is in its cgroup.
	var goMsg initproto.Go
	for {
		t, body, fds, err := conn.Recv()
		initproto.CloseFDs(fds)
		if err != nil {
			fmt.Fprintf(os.Stderr, "airlock-init: waiting for go: %v\n", err)
			return 1
		}
		switch t {
		case initproto.MsgGo:
			if err := initproto.DecodeBody(body, &goMsg); err != nil {
				_ = conn.Send(initproto.MsgError, initproto.ErrorPayload{Code: "EINVAL", Message: err.Error()})
				return 1
			}
		case initproto.MsgError:
			var ep initproto.ErrorPayload
			_ = initproto.DecodeBody(body, &ep)
			fmt.Fprintf(os.Stderr, "airlock-init: worker error before go: %s %s\n", ep.Code, ep.Message)
			return 1
		default:
			_ = conn.Send(initproto.MsgError, initproto.ErrorPayload{Code: "EINVAL", Message: "expected go"})
			return 1
		}
		break
	}

	if goMsg.Hostname != "" {
		if err := unix.Sethostname([]byte(goMsg.Hostname)); err != nil {
			warnings = append(warnings, fmt.Sprintf("sethostname %q: %v", goMsg.Hostname, err))
		}
	}
	baseEnv := mergeEnv(cfg.Env, goMsg.Env)
	workdir := cfg.Workdir
	if goMsg.Workdir != "" {
		workdir = goMsg.Workdir
	}
	seccompProfile := seccomp.DefaultDenyProfile()
	if cfg.Seccomp != nil {
		seccompProfile = *cfg.Seccomp
	}
	landlockPolicy := landlock.DefaultPolicy()
	if cfg.Landlock != nil {
		landlockPolicy = *cfg.Landlock
	}

	rootFD, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock-init: open root fd: %v\n", err)
		_ = conn.Send(initproto.MsgError, initproto.ErrorPayload{Code: "EIO", Message: err.Error()})
		return 1
	}
	s := &supervisor{
		conn:     conn,
		cfg:      cfg,
		baseEnv:  baseEnv,
		workdir:  workdir,
		seccomp:  seccompProfile,
		landlock: landlockPolicy,
		byID:     make(map[string]*execState),
		byPID:    make(map[int]*execState),
		rootFD:   rootFD,
	}
	code := s.run()
	_ = unix.Close(rootFD)
	return code
}

// bringUpLoopback sets lo UP inside the sandbox network namespace (default
// "none" network mode has no other interfaces or routes).
func bringUpLoopback() error {
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		return err
	}
	return netlink.LinkSetUp(lo)
}

type execState struct {
	id      string
	nsPid   int
	pgid    int
	gateW   *os.File
	statusR *os.File
	aborted bool
}

type frameResult struct {
	typ  initproto.MsgType
	body []byte
	fds  []int
	err  error
}

type supervisor struct {
	conn     *initproto.Conn
	cfg      InitConfig
	baseEnv  map[string]string
	workdir  string
	seccomp  seccomp.Profile
	landlock landlock.Policy
	byID     map[string]*execState
	byPID    map[int]*execState
	rootFD   int
}

func (s *supervisor) run() int {
	frames := make(chan frameResult, 16)
	go func() {
		for {
			t, body, fds, err := s.conn.Recv()
			frames <- frameResult{typ: t, body: body, fds: fds, err: err}
			if err != nil {
				return
			}
		}
	}()

	chld := make(chan os.Signal, 16)
	signal.Notify(chld, syscall.SIGCHLD)
	defer signal.Stop(chld)
	terms := make(chan os.Signal, 4)
	signal.Notify(terms, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(terms)

	// Safety net: in case a SIGCHLD is coalesced or lost.
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case fr := <-frames:
			if fr.err != nil {
				s.killAll()
				return 0
			}
			stop := s.handleFrame(fr)
			if fr.typ != initproto.MsgExecReq && fr.typ != initproto.MsgFileOpenReq {
				initproto.CloseFDs(fr.fds)
			}
			if stop {
				s.killAll()
				return 0
			}
		case <-chld:
			s.reapAll()
		case <-ticker.C:
			s.reapAll()
		case <-terms:
			s.killAll()
			return 0
		}
	}
}

func (s *supervisor) handleFrame(fr frameResult) bool {
	switch fr.typ {
	case initproto.MsgExecReq:
		s.startExec(fr.body, fr.fds)
		// fds are consumed/closed inside startExec.
	case initproto.MsgExecContinue:
		var m initproto.ExecContinue
		if err := initproto.DecodeBody(fr.body, &m); err != nil {
			s.sendError("EINVAL", err.Error())
			return false
		}
		s.releaseGate(m.ExecID)
	case initproto.MsgExecSignal:
		var m initproto.ExecSignal
		if err := initproto.DecodeBody(fr.body, &m); err != nil {
			return false
		}
		s.signalExec(m.ExecID, syscall.Signal(m.Sig))
	case initproto.MsgExecErr:
		var m initproto.ExecErr
		if err := initproto.DecodeBody(fr.body, &m); err != nil {
			return false
		}
		s.abortExec(m.ExecID)
	case initproto.MsgPing:
		var m initproto.Ping
		_ = initproto.DecodeBody(fr.body, &m)
		_ = s.conn.Send(initproto.MsgPong, initproto.Pong{TS: m.TS, ID: m.ID})
	case initproto.MsgShutdown:
		return true
	case initproto.MsgError:
		var ep initproto.ErrorPayload
		_ = initproto.DecodeBody(fr.body, &ep)
		fmt.Fprintf(os.Stderr, "airlock-init: worker error: %s %s\n", ep.Code, ep.Message)
		return true
	case initproto.MsgFileOpenReq:
		var m initproto.FileOpenReq
		if err := initproto.DecodeBody(fr.body, &m); err != nil {
			s.sendError("EINVAL", err.Error())
			return false
		}
		s.handleFileOpen(m, fr.fds)
	case initproto.MsgReset:
		// Reserved for warm pool reuse.
	default:
		s.sendError("EINVAL", fmt.Sprintf("unexpected message type 0x%02x", byte(fr.typ)))
		return true
	}
	return false
}

func (s *supervisor) sendError(code, message string) {
	_ = s.conn.Send(initproto.MsgError, initproto.ErrorPayload{Code: code, Message: message})
}

func (s *supervisor) startExec(body []byte, fds []int) {
	closeFDs := func() { initproto.CloseFDs(fds) }
	var req initproto.ExecReq
	if err := initproto.DecodeBody(body, &req); err != nil {
		closeFDs()
		s.sendError("EINVAL", err.Error())
		return
	}
	if !initproto.ValidExecID(req.ExecID) {
		closeFDs()
		_ = s.conn.Send(initproto.MsgExecErr, initproto.ExecErr{ExecID: req.ExecID, Code: "EINVAL", Errno: int(unix.EINVAL), Message: "invalid exec_id"})
		return
	}
	if _, dup := s.byID[req.ExecID]; dup {
		closeFDs()
		_ = s.conn.Send(initproto.MsgExecErr, initproto.ExecErr{ExecID: req.ExecID, Code: "EEXIST", Errno: int(unix.EEXIST), Message: "duplicate exec_id"})
		return
	}
	if len(req.Argv) == 0 {
		closeFDs()
		_ = s.conn.Send(initproto.MsgExecErr, initproto.ExecErr{ExecID: req.ExecID, Code: "EINVAL", Errno: int(unix.EINVAL), Message: "empty argv"})
		return
	}
	if req.TTY {
		if len(fds) < 1 {
			closeFDs()
			_ = s.conn.Send(initproto.MsgExecErr, initproto.ExecErr{ExecID: req.ExecID, Code: "EINVAL", Errno: int(unix.EINVAL), Message: "tty exec needs 1 fd"})
			return
		}
	} else if len(fds) < 3 {
		closeFDs()
		_ = s.conn.Send(initproto.MsgExecErr, initproto.ExecErr{ExecID: req.ExecID, Code: "EINVAL", Errno: int(unix.EINVAL), Message: "non-tty exec needs 3 fds"})
		return
	}

	cwd := req.Cwd
	if cwd == "" {
		cwd = s.workdir
	}
	if cwd == "" {
		cwd = "/"
	}
	env := req.Env
	if len(env) == 0 {
		env = copyEnv(s.baseEnv)
	} else {
		env = mergeEnv(nil, req.Env)
	}
	rlim := RlimitSpec{Nofile: req.Rlimits.Nofile, Core: req.Rlimits.Core}
	if rlim.Nofile == 0 {
		rlim.Nofile = 1024
	}
	spec := ShimSpec{
		Argv:     req.Argv,
		Cwd:      cwd,
		Env:      env,
		Identity: &Identity{UID: s.cfg.DefaultUID, GID: s.cfg.DefaultGID},
		Rlimits:  rlim,
		Seccomp:  s.seccomp,
		Landlock: s.landlock,
	}
	specJSON, err := json.Marshal(spec)
	if err != nil {
		closeFDs()
		_ = s.conn.Send(initproto.MsgExecErr, initproto.ExecErr{ExecID: req.ExecID, Code: "EINVAL", Message: err.Error()})
		return
	}

	memfd, err := unix.MemfdCreate("airlock-exec-spec", unix.MFD_CLOEXEC)
	if err != nil {
		closeFDs()
		_ = s.conn.Send(initproto.MsgExecErr, initproto.ExecErr{ExecID: req.ExecID, Code: "EIO", Errno: int(errnoOf(err)), Message: "memfd: " + err.Error()})
		return
	}
	specFile := os.NewFile(uintptr(memfd), "exec-spec")
	if _, err := specFile.Write(specJSON); err != nil {
		specFile.Close()
		closeFDs()
		_ = s.conn.Send(initproto.MsgExecErr, initproto.ExecErr{ExecID: req.ExecID, Code: "EIO", Message: err.Error()})
		return
	}
	_, _ = specFile.Seek(0, io.SeekStart)

	var gate [2]int
	if err := unix.Pipe2(gate[:], unix.O_CLOEXEC); err != nil {
		specFile.Close()
		closeFDs()
		_ = s.conn.Send(initproto.MsgExecErr, initproto.ExecErr{ExecID: req.ExecID, Code: "EIO", Message: "gate pipe: " + err.Error()})
		return
	}
	var status [2]int
	if err := unix.Pipe2(status[:], unix.O_CLOEXEC); err != nil {
		_ = unix.Close(gate[0])
		_ = unix.Close(gate[1])
		specFile.Close()
		closeFDs()
		_ = s.conn.Send(initproto.MsgExecErr, initproto.ExecErr{ExecID: req.ExecID, Code: "EIO", Message: "status pipe: " + err.Error()})
		return
	}
	_ = unix.SetNonblock(status[0], true)

	gateRFile := os.NewFile(uintptr(gate[0]), "gate-r")
	gateWFile := os.NewFile(uintptr(gate[1]), "gate-w")
	statusRFile := os.NewFile(uintptr(status[0]), "status-r")
	statusWFile := os.NewFile(uintptr(status[1]), "status-w")

	cmd := exec.Command(shimSandboxPath, "__exec")
	cmd.Env = []string{"AIRLOCK_EXEC=1"}
	cmd.Dir = "/"
	cmd.ExtraFiles = []*os.File{specFile, gateRFile, statusWFile}

	var stdioFiles []*os.File
	if req.TTY {
		slave := os.NewFile(uintptr(fds[0]), "tty-slave")
		cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
		stdioFiles = []*os.File{slave}
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	} else {
		for i := 0; i < 3; i++ {
			f := os.NewFile(uintptr(fds[i]), "stdio-"+strconv.Itoa(i))
			stdioFiles = append(stdioFiles, f)
		}
		cmd.Stdin, cmd.Stdout, cmd.Stderr = stdioFiles[0], stdioFiles[1], stdioFiles[2]
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	}

	startErr := cmd.Start()
	// Parent copies of child-side fds.
	_ = specFile.Close()
	_ = gateRFile.Close()
	_ = statusWFile.Close()
	for _, f := range stdioFiles {
		_ = f.Close()
	}
	if req.TTY {
		for _, fd := range fds[1:] {
			_ = unix.Close(fd)
		}
	} else if len(fds) > 3 {
		for _, fd := range fds[3:] {
			_ = unix.Close(fd)
		}
	}
	if startErr != nil {
		_ = gateWFile.Close()
		_ = statusRFile.Close()
		code := "EIO"
		if errors.Is(startErr, os.ErrNotExist) || errors.Is(startErr, syscall.ENOENT) {
			code = "ENOENT"
		}
		_ = s.conn.Send(initproto.MsgExecErr, initproto.ExecErr{
			ExecID: req.ExecID, Code: code, Errno: int(errnoOf(startErr)), Message: startErr.Error(),
		})
		return
	}

	nsPid := cmd.Process.Pid
	st := &execState{
		id:      req.ExecID,
		nsPid:   nsPid,
		pgid:    nsPid,
		gateW:   gateWFile,
		statusR: statusRFile,
	}
	s.byID[req.ExecID] = st
	s.byPID[nsPid] = st

	if err := s.conn.Send(initproto.MsgExecStarted, initproto.ExecStarted{
		ExecID: req.ExecID, NSPid: nsPid, PGID: nsPid,
	}); err != nil {
		// Worker connection broken; kill the shim.
		_ = unix.Kill(-nsPid, unix.SIGKILL)
	}
}

func (s *supervisor) releaseGate(execID string) {
	st := s.byID[execID]
	if st == nil || st.gateW == nil || st.aborted {
		return
	}
	_, _ = unix.Write(int(st.gateW.Fd()), []byte{1})
	_ = st.gateW.Close()
	st.gateW = nil
}

func (s *supervisor) abortExec(execID string) {
	st := s.byID[execID]
	if st == nil {
		return
	}
	st.aborted = true
	if st.gateW != nil {
		_ = st.gateW.Close()
		st.gateW = nil
	}
	_ = unix.Kill(-st.pgid, unix.SIGKILL)
}

func (s *supervisor) signalExec(execID string, sig syscall.Signal) {
	st := s.byID[execID]
	if st == nil {
		return
	}
	if err := unix.Kill(-st.pgid, sig); err != nil && !errors.Is(err, unix.ESRCH) {
		// Fallback to the single pid if it is not a group leader.
		_ = unix.Kill(st.nsPid, sig)
	}
}

func (s *supervisor) reapAll() {
	for {
		var ws unix.WaitStatus
		var ru unix.Rusage
		pid, err := unix.Wait4(-1, &ws, unix.WNOHANG, &ru)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			if !errors.Is(err, unix.ECHILD) {
				fmt.Fprintf(os.Stderr, "airlock-init: wait4: %v\n", err)
			}
			return
		}
		if pid <= 0 {
			return
		}
		st := s.byPID[pid]
		if st == nil {
			// Reaped an orphan/adopted grandchild.
			continue
		}
		delete(s.byPID, pid)
		delete(s.byID, st.id)
		if st.gateW != nil {
			_ = st.gateW.Close()
			st.gateW = nil
		}
		statusMsg := ""
		if st.statusR != nil {
			statusMsg = readNonblocking(st.statusR)
			_ = st.statusR.Close()
		}
		if st.aborted {
			continue
		}
		cpuUsec := (ru.Utime.Sec+ru.Stime.Sec)*1_000_000 + ru.Utime.Usec + ru.Stime.Usec
		exit := initproto.ExecExit{
			ExecID: st.id,
			Usage: initproto.ExecUsage{
				CPUUsec:     cpuUsec,
				MaxrssBytes: ru.Maxrss * 1024,
			},
		}
		switch {
		case statusMsg != "":
			exit.Reason = "start_error"
			exit.ExitCode = shimExitSetupError
			exit.Error = statusMsg
		case ws.Exited():
			exit.Reason = "exited"
			exit.ExitCode = ws.ExitStatus()
		case ws.Signaled():
			sig := ws.Signal()
			exit.Signal = int(sig)
			switch sig {
			case unix.SIGSYS:
				exit.Reason = "denied"
			case unix.SIGXCPU:
				exit.Reason = "timeout"
			default:
				exit.Reason = "signaled"
			}
		default:
			exit.Reason = "signaled"
		}
		_ = s.conn.Send(initproto.MsgExecExit, exit)
	}
}

func readNonblocking(f *os.File) string {
	var out []byte
	buf := make([]byte, 1024)
	for len(out) < 64*1024 {
		n, err := unix.Read(int(f.Fd()), buf)
		if n > 0 {
			out = append(out, buf[:n]...)
			continue
		}
		if err != nil && (errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK)) {
			break
		}
		break
	}
	return strings.TrimSpace(string(out))
}

func (s *supervisor) killAll() {
	for _, st := range s.byID {
		st.aborted = true
		if st.gateW != nil {
			_ = st.gateW.Close()
			st.gateW = nil
		}
		_ = unix.Kill(-st.pgid, unix.SIGKILL)
	}
	// Also kill any descendants that escaped their process group. PID 1 in a
	// pid namespace can address every process in the namespace.
	if entries, err := os.ReadDir("/proc"); err == nil {
		for _, e := range entries {
			pid, err := strconv.Atoi(e.Name())
			if err != nil || pid <= 1 || pid == os.Getpid() {
				continue
			}
			_ = unix.Kill(pid, unix.SIGKILL)
		}
	}
	// Best-effort reap so the namespace drains quickly.
	for i := 0; i < 20; i++ {
		var ws unix.WaitStatus
		pid, err := unix.Wait4(-1, &ws, unix.WNOHANG, nil)
		if err != nil || pid <= 0 {
			if i > 0 {
				return
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func mergeEnv(base, over map[string]string) map[string]string {
	out := make(map[string]string, len(base)+len(over))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range over {
		out[k] = v
	}
	return out
}

func copyEnv(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func errnoOf(err error) syscall.Errno {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno
	}
	return 0
}
