package worker

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Recording limits and layout. Recordings are asciinema v2 casts, one file
// per exec, written best-effort: a recording failure never fails the exec.
const (
	recordingFormatVersion = 2
	// DefaultRecMaxBytes bounds one cast file (header + events).
	DefaultRecMaxBytes = int64(32 << 20)
)

var execIDRe = regexp.MustCompile(`^ex_[0-9a-zA-Z]{6,64}$`)

// execRecorder writes one asciinema v2 cast for a single exec. All methods
// are safe for concurrent use; after Close every write is a no-op.
type execRecorder struct {
	mu       sync.Mutex
	f        *os.File
	start    time.Time
	maxBytes int64
	written  int64
	capped   bool
}

// newExecRecorder opens stateDir/recordings/<sandboxID>/<execID>.cast and
// writes the cast header. A nil recorder (disabled / failed open) is valid:
// recording is best-effort.
func newExecRecorder(stateDir, sandboxID, execID, command string, rows, cols uint16, maxBytes int64) *execRecorder {
	if maxBytes < 0 {
		return nil
	}
	if maxBytes == 0 {
		maxBytes = DefaultRecMaxBytes
	}
	dir := recordingDirFor(stateDir, sandboxID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil
	}
	p := filepath.Join(dir, execID+".cast")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil
	}
	r := &execRecorder{f: f, start: time.Now(), maxBytes: maxBytes}
	hdr := map[string]any{
		"version":   recordingFormatVersion,
		"width":     int(cols),
		"height":    int(rows),
		"timestamp": r.start.Unix(),
		"env":       map[string]string{"TERM": "xterm-256color"},
		"command":   command,
		"airlock":   map[string]string{"sandbox_id": sandboxID, "exec_id": execID},
	}
	if err := r.appendJSON(hdr); err != nil {
		r.Close()
		return nil
	}
	return r
}

// appendJSON writes one JSON line if the size cap allows.
func (r *execRecorder) appendJSON(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f == nil {
		return nil
	}
	if r.written+int64(len(b))+1 > r.maxBytes {
		r.capped = true
		return nil
	}
	if _, err := r.f.Write(append(b, '\n')); err != nil {
		return err
	}
	r.written += int64(len(b)) + 1
	return nil
}

// Output records terminal output (stdout/stderr merged) as an "o" event.
func (r *execRecorder) Output(data string) {
	if r == nil || data == "" {
		return
	}
	_ = r.appendJSON([]any{time.Since(r.start).Seconds(), "o", data})
}

// Input records terminal input as an "i" event (TTY sessions only).
func (r *execRecorder) Input(data string) {
	if r == nil || data == "" {
		return
	}
	_ = r.appendJSON([]any{time.Since(r.start).Seconds(), "i", data})
}

// Close flushes and closes the file. Safe to call multiple times.
func (r *execRecorder) Close() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f != nil {
		_ = r.f.Sync()
		_ = r.f.Close()
		r.f = nil
	}
}

// Capped reports whether the recording hit its byte cap.
func (r *execRecorder) Capped() bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.capped
}

func recordingDirFor(stateDir, sandboxID string) string {
	return filepath.Join(stateDir, "recordings", sandboxID)
}

// RecordingInfo describes one stored recording.
type RecordingInfo struct {
	ExecID    string `json:"exec_id"`
	Bytes     int64  `json:"bytes"`
	Truncated bool   `json:"truncated,omitempty"`
	ModTime   string `json:"modified_at"`
}

// listRecordings returns recordings for a sandbox, newest first.
func listRecordings(stateDir, sandboxID string) ([]RecordingInfo, error) {
	dir := recordingDirFor(stateDir, sandboxID)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []RecordingInfo{}, nil
		}
		return nil, err
	}
	out := make([]RecordingInfo, 0, len(entries))
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".cast") {
			continue
		}
		id := strings.TrimSuffix(name, ".cast")
		if !execIDRe.MatchString(id) {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, RecordingInfo{
			ExecID:  id,
			Bytes:   fi.Size(),
			ModTime: fi.ModTime().UTC().Format(time.RFC3339),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ModTime != out[j].ModTime {
			return out[i].ModTime > out[j].ModTime
		}
		return out[i].ExecID > out[j].ExecID
	})
	return out, nil
}

// openRecording safely opens one recording by exec id (no traversal: the id
// is validated against the exec id pattern before use).
func openRecording(stateDir, sandboxID, execID string) (*os.File, int64, error) {
	if !execIDRe.MatchString(execID) {
		return nil, 0, fmt.Errorf("invalid exec id")
	}
	p := filepath.Join(recordingDirFor(stateDir, sandboxID), execID+".cast")
	f, err := os.Open(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, 0, os.ErrNotExist
		}
		return nil, 0, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, 0, err
	}
	// Defense in depth: reject anything that is not a regular file.
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, 0, fmt.Errorf("invalid recording")
	}
	return f, fi.Size(), nil
}
