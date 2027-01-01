//go:build linux

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/axliupore/airlock/internal/native/landlock"
	"github.com/axliupore/airlock/internal/worker"
	"github.com/axliupore/airlock/pkg/runtime"
)

func runCLI(args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	rootfs := fs.String("rootfs", "", "directory to use as an ad-hoc read-only rootfs layer")
	templateDir := fs.String("template-dir", "", "template directory (manifest.json + rootfs) instead of --rootfs")
	stateDir := fs.String("state-dir", "/run/airlock", "worker state directory")
	cgroupRoot := fs.String("cgroup-root", "/sys/fs/cgroup/airlock.slice", "cgroup v2 parent slice")
	workerName := fs.String("worker-name", "worker-dev", "worker cgroup name")
	diskMode := fs.String("disk-mode", worker.DiskModeLoop, "sandbox writable disk mode: loop | tmpfs")
	overlayMode := fs.String("overlay-mode", worker.OverlayModeInit, "overlay mount mode: init | worker")
	memMB := fs.Int64("memory-mb", 256, "memory limit in MiB")
	pids := fs.Int64("pids", 64, "pids.max")
	diskMB := fs.Int64("disk-mb", 64, "writable disk hard limit in MiB")
	cpuMilli := fs.Int64("cpu-milli", 1000, "CPU limit in milli-CPU")
	verbose := fs.Bool("verbose", false, "enable worker diagnostics on stderr")
	disableLandlock := fs.Bool("disable-landlock", false, "development only: disable Landlock enforcement (default is fail-closed ABI >= 3)")
	allowDegraded := fs.Bool("allow-degraded-mounts", false, "development only: accept failed read-only/mask remounts")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		fmt.Fprintln(os.Stderr, "airlock-sandbox run: missing command (use -- /bin/sh -c ...)")
		return 2
	}
	if (*rootfs == "") == (*templateDir == "") {
		fmt.Fprintln(os.Stderr, "airlock-sandbox run: specify exactly one of --rootfs or --template-dir")
		return 2
	}
	if !*verbose {
		log.SetOutput(io.Discard)
	}

	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock-sandbox run: os.Executable: %v\n", err)
		return 1
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		fmt.Fprintf(os.Stderr, "airlock-sandbox run: resolve executable: %v\n", err)
		return 1
	}

	extra := make(map[string]*worker.Template)
	if *templateDir != "" {
		t, err := worker.LoadTemplateDir(*templateDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "airlock-sandbox run: %v\n", err)
			return 1
		}
		extra["adhoc"] = t
	} else {
		abs, err := filepath.Abs(*rootfs)
		if err != nil {
			fmt.Fprintf(os.Stderr, "airlock-sandbox run: %v\n", err)
			return 1
		}
		extra["adhoc"] = &worker.Template{
			Name:    "adhoc",
			Layers:  []string{abs},
			Workdir: "/workspace",
			Env: map[string]string{
				"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
				"HOME": "/root",
				"LANG": "C.UTF-8",
			},
			DefaultUID: 0,
			DefaultGID: 0,
			Landlock:   landlock.DefaultPolicy(),
		}
	}

	cfg := worker.Config{
		StateDir:            *stateDir,
		CgroupRoot:          *cgroupRoot,
		WorkerName:          *workerName,
		InitBinary:          exe,
		DiskMode:            *diskMode,
		OverlayMode:         *overlayMode,
		DisableLandlock:     *disableLandlock,
		AllowDegradedMounts: *allowDegraded,
		ExtraTemplates:      extra,
		DefaultResources:    runtime.Resources{CPUMilli: *cpuMilli, MemoryBytes: *memMB << 20, PidsLimit: *pids, DiskBytes: *diskMB << 20},
	}
	mgr, err := worker.NewManager(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock-sandbox run: %v\n", err)
		return 1
	}

	var rnd [4]byte
	_, _ = rand.Read(rnd[:])
	sbID := "run-" + hex.EncodeToString(rnd[:])
	ctx := context.Background()
	sb, err := mgr.Create(ctx, runtime.Spec{
		ID:        sbID,
		Template:  "adhoc",
		Tier:      runtime.TierNative,
		Network:   runtime.NetworkSpec{Mode: runtime.NetworkNone},
		Resources: cfg.DefaultResources,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock-sandbox run: create sandbox: %v\n", err)
		return 1
	}
	defer func() {
		dctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := sb.Destroy(dctx); err != nil {
			fmt.Fprintf(os.Stderr, "airlock-sandbox run: destroy sandbox: %v\n", err)
		}
	}()

	ex, err := sb.Exec(ctx, runtime.ExecSpec{Argv: cmdArgs, Cwd: "/"})
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock-sandbox run: exec: %v\n", err)
		return 1
	}

	// Forward signals to the exec process group.
	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	go func() {
		for sig := range sigCh {
			_ = ex.Signal(sig)
		}
	}()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(os.Stdout, ex.Stdout())
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(os.Stderr, ex.Stderr())
	}()
	go func() {
		_, _ = io.Copy(ex.Stdin(), os.Stdin)
		_ = ex.Stdin().Close()
	}()

	exit, err := ex.Wait(ctx)
	wg.Wait()
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock-sandbox run: wait: %v\n", err)
		return 1
	}
	if exit.Reason != runtime.ExitExited {
		fmt.Fprintf(os.Stderr, "airlock-sandbox run: exit reason=%s signal=%d error=%s\n", exit.Reason, exit.Signal, exit.Error)
	}
	switch exit.Reason {
	case runtime.ExitExited:
		return exit.Code
	case runtime.ExitTimeout:
		return 124
	case runtime.ExitDenied:
		return 159 // 128 + SIGSYS
	case runtime.ExitStartError:
		return 126
	default:
		if exit.Signal > 0 {
			return 128 + exit.Signal
		}
		return 137
	}
}
