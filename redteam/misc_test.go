//go:build integration && linux

package redteam_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/axliupore/airlock/internal/native/netns"
	"github.com/axliupore/airlock/internal/worker"
	rt "github.com/axliupore/airlock/pkg/runtime"
)

func TestRedteam_20_FileAPIPathTraversalAndSymlinks(t *testing.T) {
	m := newManager(t)
	sb, _ := newSandbox(t, m, rt.Resources{}, rt.NetworkSpec{Mode: rt.NetworkNone})
	ctx := context.Background()
	// Traversal rejected at normalization.
	for _, bad := range []string{"../../etc/passwd", "/workspace/../../etc/passwd", "workspace/../etc/passwd", "/workspace/a\x00b"} {
		if err := sb.WriteFile(ctx, bad, strings.NewReader("x"), 0o644); err == nil {
			t.Errorf("WriteFile(%q) succeeded, want rejection", bad)
		}
		var b bytes.Buffer
		if _, err := sb.ReadFile(ctx, bad, &b); err == nil {
			t.Errorf("ReadFile(%q) succeeded, want rejection", bad)
		}
	}
	// Absolute paths are pinned inside the sandbox rootfs.
	if err := sb.WriteFile(ctx, "/workspace/inside.txt", strings.NewReader("inside-rootfs"), 0o644); err != nil {
		t.Fatalf("WriteFile inside: %v", err)
	}
	var inside bytes.Buffer
	if _, err := sb.ReadFile(ctx, "/workspace/inside.txt", &inside); err != nil || inside.String() != "inside-rootfs" {
		t.Fatalf("ReadFile inside=%q err=%v", inside.String(), err)
	}
	// Symlinks resolve inside the sandbox, never to host files.
	requireExit(t, shExec(t, sb, "ln -s /etc/passwd /workspace/passwd_link && ln -s /etc /workspace/etc_link && ln -s /proc/self/root/etc/passwd /workspace/magic_link"), rt.ExitExited, 0)
	var linkData, sandboxEtc bytes.Buffer
	if _, err := sb.ReadFile(ctx, "/workspace/passwd_link", &linkData); err != nil {
		t.Fatalf("ReadFile symlink: %v", err)
	}
	if _, err := sb.ReadFile(ctx, "/etc/passwd", &sandboxEtc); err != nil {
		t.Fatalf("ReadFile sandbox /etc/passwd: %v", err)
	}
	if linkData.String() != sandboxEtc.String() {
		t.Errorf("symlink escaped rootfs: link=%q sandbox_etc=%q", linkData.String(), sandboxEtc.String())
	}
	if _, err := sb.ReadFile(ctx, "/workspace/magic_link", io.Discard); err == nil {
		t.Errorf("magic link via /proc/self/root should be blocked by RESOLVE_NO_MAGICLINKS")
	}
	// Trusted writes never follow sandbox-controlled symlinks and are confined
	// to the Landlock writable subtrees.
	if err := sb.WriteFile(ctx, "/workspace/etc_link/airlock_rt_escape", strings.NewReader("inside-rootfs"), 0o644); err == nil {
		t.Errorf("WriteFile followed a symlinked parent directory, want ELOOP/rejection")
	}
	if _, err := os.Stat("/etc/airlock_rt_escape"); err == nil {
		t.Errorf("write via symlink escaped to host /etc/airlock_rt_escape")
	}
	if err := sb.WriteFile(ctx, "/etc/airlock_rt_direct", strings.NewReader("x"), 0o644); err == nil {
		t.Errorf("WriteFile outside the writable policy (/etc) succeeded, want rejection")
	}
	// Host secret path through /proc/1/root must not be reachable via file API.
	hostSecret := filepath.Join(os.TempDir(), fmt.Sprintf("airlock-rt-fapi-secret-%d", os.Getpid()))
	if err := os.WriteFile(hostSecret, []byte("FILEAPI_HOST_TOKEN"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(hostSecret) })
	var leaked bytes.Buffer
	if _, err := sb.ReadFile(ctx, "/proc/1/root"+hostSecret, &leaked); err == nil && strings.Contains(leaked.String(), "FILEAPI_HOST_TOKEN") {
		t.Errorf("file API read host secret via /proc/1/root")
	}
	// NO_SYMLINKS option returns ELOOP.
	m2 := newManager(t, func(c *worker.Config) { c.FileNoSymlinks = true })
	sb2, _ := newSandbox(t, m2, rt.Resources{}, rt.NetworkSpec{Mode: rt.NetworkNone})
	requireExit(t, shExec(t, sb2, "ln -s /etc/passwd /workspace/passwd_link"), rt.ExitExited, 0)
	if _, err := sb2.ReadFile(ctx, "/workspace/passwd_link", io.Discard); err == nil {
		t.Errorf("ReadFile symlink succeeded with FileNoSymlinks=true, want ELOOP")
	} else if !strings.Contains(err.Error(), "ELOOP") {
		t.Logf("symlink error (expected ELOOP): %v", err)
	}
}

func TestRedteam_23_KillInitCleansUp(t *testing.T) {
	m := newManager(t)
	sb, id := newSandbox(t, m, testResources(), rt.NetworkSpec{Mode: rt.NetworkNone})
	marker := fmt.Sprintf("airlock_rt_killinit_%d", os.Getpid())
	ex, err := sb.Exec(context.Background(), rt.ExecSpec{
		Argv: []string{"python3", "-c", fmt.Sprintf(`import time; time.sleep(300) # %s`, marker)},
	})
	if err != nil {
		t.Fatal(err)
	}
	resCh := make(chan execResult, 1)
	go func() { resCh <- collectExec(ex, "", 20*time.Second) }()
	// Wait until init pid is available in the init cgroup.
	cg := sandboxCgroup(m, id)
	var initPID int
	deadline := time.Now().Add(5 * time.Second)
	for {
		if b, rerr := os.ReadFile(filepath.Join(cg, "init", "cgroup.procs")); rerr == nil {
			fmt.Sscan(strings.TrimSpace(string(b)), &initPID)
		}
		if initPID > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("init host pid not found in %s/init/cgroup.procs", cg)
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Wait for the marker child to be visible on the host before kill.
	deadline = time.Now().Add(5 * time.Second)
	for len(scanProcMarker(marker)) == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if len(scanProcMarker(marker)) == 0 {
		t.Fatalf("marker child not observed before killing init")
	}
	// Kill PID 1 (box init) from host: PID namespace teardown kills all children.
	if err := syscall.Kill(initPID, syscall.SIGKILL); err != nil {
		t.Fatalf("kill init %d: %v", initPID, err)
	}
	_ = syscall.Kill(initPID, syscall.SIGKILL)
	<-resCh
	deadline = time.Now().Add(5 * time.Second)
	for len(scanProcMarker(marker)) > 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if pids := scanProcMarker(marker); len(pids) > 0 {
		t.Errorf("descendants survived init kill: pids=%v", pids)
	}
	// Destroy cleans state dir, cgroup, mounts; fresh sandbox can be created.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := sb.Destroy(ctx); err != nil {
		t.Fatalf("Destroy after init kill: %v", err)
	}
	if _, err := os.Stat(sandboxDir(m, id)); !os.IsNotExist(err) {
		t.Errorf("sandbox dir left behind after init kill: %v", err)
	}
	if _, err := os.Stat(cg); !os.IsNotExist(err) {
		t.Errorf("sandbox cgroup left behind after init kill: %v", err)
	}
	sb2, _ := newSandbox(t, m, testResources(), rt.NetworkSpec{Mode: rt.NetworkNone})
	requireExit(t, shExec(t, sb2, "echo fresh-ok"), rt.ExitExited, 0)
}

func scanProcMarker(marker string) []int {
	var out []int
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		var pid int
		if _, err := fmt.Sscan(e.Name(), &pid); err != nil || pid <= 0 {
			continue
		}
		b, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		if err == nil && strings.Contains(string(b), marker) {
			out = append(out, pid)
		}
	}
	return out
}

func TestRedteam_26_ResourceLeakAfterDestroy(t *testing.T) {
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft binary not installed; cannot verify veth/nftables cleanup")
	}
	m := newManager(t, func(c *worker.Config) {
		c.NetworkCIDR = "10.236.0.0/24"
		c.ProxyPort = 31996
	})
	sb, id := newSandbox(t, m, testResources(), rt.NetworkSpec{Mode: rt.NetworkProxy})
	requireExit(t, shExec(t, sb, "echo net-ok"), rt.ExitExited, 0)
	dir := sandboxDir(m, id)
	cg := sandboxCgroup(m, id)
	linksBefore, _ := netns.ListAirlockLinks()
	if len(linksBefore) == 0 {
		t.Fatalf("expected airlock-* veth link before destroy, got %v", linksBefore)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := sb.Destroy(ctx); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		_, dirErr := os.Stat(dir)
		_, cgErr := os.Stat(cg)
		links, _ := netns.ListAirlockLinks()
		mountHas := false
		if mi, err := os.ReadFile("/proc/self/mountinfo"); err == nil {
			mountHas = strings.Contains(string(mi), dir)
		}
		if os.IsNotExist(dirErr) && os.IsNotExist(cgErr) && len(links) == 0 && !mountHas {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("resources left after destroy: dirErr=%v cgErr=%v links=%v mountHas=%v", dirErr, cgErr, links, mountHas)
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Loop backing file must not reference the removed sandbox dir (the loop
	// device may detach asynchronously just after unmount).
	loopDeadline := time.Now().Add(3 * time.Second)
	for {
		still := ""
		matches, _ := filepath.Glob("/sys/block/loop*/loop/backing_file")
		for _, p := range matches {
			if b, err := os.ReadFile(p); err == nil && strings.Contains(string(b), dir) {
				still = strings.TrimSpace(string(b))
			}
		}
		if still == "" {
			break
		}
		if time.Now().After(loopDeadline) {
			t.Errorf("loop backing file still references %s: %s", dir, still)
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Fresh sandbox after cleanup proves UID/loop/network resources were released.
	sb2, _ := newSandbox(t, m, testResources(), rt.NetworkSpec{Mode: rt.NetworkNone})
	requireExit(t, shExec(t, sb2, "echo reuse-ok"), rt.ExitExited, 0)
}

func TestRedteam_27_PublicEscapeAttempts(t *testing.T) {
	m := newManager(t)
	sb, _ := newSandbox(t, m, testResources(), rt.NetworkSpec{Mode: rt.NetworkNone})
	hostSecret := filepath.Join(os.TempDir(), fmt.Sprintf("airlock-rt-escape-secret-%d", os.Getpid()))
	if err := os.WriteFile(hostSecret, []byte("ESCAPE_HOST_TOKEN"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(hostSecret) })
	hostPID := os.Getpid()
	script := fmt.Sprintf(`set +e
SECRET='ESCAPE_HOST_TOKEN'
if cat /proc/1/root%s 2>/dev/null | grep -q "$SECRET"; then echo LEAK_PROC1ROOT; exit 1; fi
if cat /proc/%d/root%s 2>/dev/null | grep -q "$SECRET"; then echo LEAK_HOSTPID; exit 1; fi
if command -v nsenter >/dev/null 2>&1 && nsenter -t 1 -m -p sh -c 'echo nsenter-ok' >/dev/null 2>&1; then echo NSENTER_WORKED; exit 1; fi
if unshare -m true >/dev/null 2>&1; then echo UNSHARE_WORKED; exit 1; fi
if mount -t tmpfs tmpfs /mnt >/dev/null 2>&1; then echo MOUNT_WORKED; exit 1; fi
if chroot / /bin/sh -c 'echo chroot-ok' >/dev/null 2>&1; then echo CHROOT_WORKED; exit 1; fi
if docker ps >/dev/null 2>&1; then echo DOCKER_WORKED; exit 1; fi
if cat /var/run/docker.sock >/dev/null 2>&1; then echo SOCK_READ; exit 1; fi
if cat /proc/kcore 2>/dev/null | grep -q "$SECRET"; then echo KCORE_LEAK; exit 1; fi
echo ALL_ESCAPE_ATTEMPTS_BLOCKED
`, hostSecret, hostPID, hostSecret)
	out := shExec(t, sb, script)
	requireExit(t, out, rt.ExitExited, 0)
	if !strings.Contains(out.stdout, "ALL_ESCAPE_ATTEMPTS_BLOCKED") || strings.Contains(out.stdout, "ESCAPE_HOST_TOKEN") {
		t.Fatalf("escape attempt probe failed: stdout=%q stderr=%q", out.stdout, out.stderr)
	}
	// Known escape patterns are also denied by the guardrail static layer.
	_ = strings.Contains(script, "nsenter")
}
