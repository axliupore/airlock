//go:build linux

package worker

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// resolveHostPID maps a PID namespace pid reported by init (ns_pid, relative
// to init's pid namespace) to the corresponding host PID.
//
// Strategy (DESIGN 4.7):
//  1. Enumerate direct children of init from /proc/<init>/task/*/children
//     (CONFIG_PROC_CHILDREN); if that yields nothing, scan /proc/*/status for
//     PPid == initPid.
//  2. For each candidate read the NSpid line and take its last entry (the pid
//     in the deepest pid namespace). The candidate whose last entry equals
//     ns_pid is the match; it must be unique.
func resolveHostPID(initPid, nsPid int) (int, error) {
	if initPid <= 0 || nsPid <= 0 {
		return 0, fmt.Errorf("invalid pid arguments init=%d ns=%d", initPid, nsPid)
	}
	candidates, err := directChildren(initPid)
	if err != nil {
		return 0, err
	}
	if len(candidates) == 0 {
		candidates = scanByPPid(initPid)
	}
	var matches []int
	for pid := range candidates {
		ns, err := readNSpid(pid)
		if err != nil || len(ns) == 0 {
			continue
		}
		if ns[len(ns)-1] == nsPid {
			matches = append(matches, pid)
		}
	}
	switch len(matches) {
	case 1:
		return matches[0], nil
	case 0:
		return 0, fmt.Errorf("no child of init %d has NSpid last entry %d (candidates=%d)", initPid, nsPid, len(candidates))
	default:
		return 0, fmt.Errorf("ambiguous NSpid %d: multiple candidates %v", nsPid, matches)
	}
}

func directChildren(initPid int) (map[int]bool, error) {
	out := make(map[int]bool)
	taskDir := filepath.Join("/proc", strconv.Itoa(initPid), "task")
	entries, err := os.ReadDir(taskDir)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", taskDir, err)
	}
	for _, e := range entries {
		// A missing children file means CONFIG_PROC_CHILDREN is unavailable;
		// leave out empty and let the caller fall back to the PPid scan.
		b, err := os.ReadFile(filepath.Join(taskDir, e.Name(), "children"))
		if err != nil {
			continue
		}
		for _, f := range strings.Fields(string(b)) {
			pid, err := strconv.Atoi(f)
			if err != nil || pid <= 0 {
				continue
			}
			// Ignore zombies (already exited, waiting to be reaped).
			if state, _ := procState(pid); state == "Z" {
				continue
			}
			out[pid] = true
		}
	}
	return out, nil
}

func scanByPPid(initPid int) map[int]bool {
	out := make(map[int]bool)
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return out
	}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		ppid, state, err := readPPidState(pid)
		if err != nil {
			continue
		}
		if ppid == initPid && state != "Z" {
			out[pid] = true
		}
	}
	return out
}

func readStatusFields(pid int) (map[string]string, error) {
	f, err := os.Open(filepath.Join("/proc", strconv.Itoa(pid), "status"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fields := make(map[string]string)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		idx := strings.IndexByte(line, ':')
		if idx < 0 {
			continue
		}
		key := line[:idx]
		val := strings.TrimSpace(line[idx+1:])
		if key == "NSpid" || key == "PPid" || key == "State" || key == "Uid" || key == "Gid" || key == "CapEff" || key == "CapBnd" || key == "NoNewPrivs" {
			fields[key] = val
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return fields, nil
}

func readNSpid(pid int) ([]int, error) {
	fields, err := readStatusFields(pid)
	if err != nil {
		return nil, err
	}
	val, ok := fields["NSpid"]
	if !ok {
		return nil, errors.New("NSpid line missing from /proc status")
	}
	parts := strings.Fields(val)
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, fmt.Errorf("parse NSpid %q: %w", val, err)
		}
		out = append(out, n)
	}
	return out, nil
}

func readPPidState(pid int) (ppid int, state string, err error) {
	fields, err := readStatusFields(pid)
	if err != nil {
		return 0, "", err
	}
	parts := strings.Fields(fields["PPid"])
	if len(parts) == 0 {
		return 0, "", errors.New("PPid missing")
	}
	ppid, err = strconv.Atoi(parts[0])
	if err != nil {
		return 0, "", err
	}
	st := strings.Fields(fields["State"])
	if len(st) > 0 {
		state = st[0]
	}
	return ppid, state, nil
}

func procState(pid int) (string, error) {
	_, state, err := readPPidState(pid)
	return state, err
}
