// Package initproto implements the framed worker <-> __init control protocol.
//
// Wire format:
//
//	[4B big-endian length][1B version=0x01][1B type-code][JSON body]
//
// length covers version + type-code + body. Frames never exceed 32 KiB.
// File descriptors travel out-of-band via SCM_RIGHTS on the SOCK_SEQPACKET
// socketpair that carries the control channel.
package initproto

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
)

const (
	Version      byte = 0x01
	HeaderSize        = 6
	MaxFrameSize      = 32 * 1024
	MaxBodySize       = MaxFrameSize - 2
)

// MsgType is the one-byte message type stored in the frame header.
type MsgType byte

const (
	MsgInitReady    MsgType = 0x01
	MsgGo           MsgType = 0x02
	MsgExecReq      MsgType = 0x03
	MsgExecStarted  MsgType = 0x04
	MsgExecSignal   MsgType = 0x05
	MsgExecExit     MsgType = 0x06
	MsgFileOpenReq  MsgType = 0x07
	MsgFileOK       MsgType = 0x08
	MsgFileErr      MsgType = 0x09
	MsgExecContinue MsgType = 0x0a
	MsgReset        MsgType = 0x0b
	MsgPing         MsgType = 0x0c
	MsgShutdown     MsgType = 0x0d
	MsgError        MsgType = 0x0e
	MsgExecErr      MsgType = 0x0f
	MsgPong         MsgType = 0x10
)

var msgNames = map[MsgType]string{
	MsgInitReady:    "init_ready",
	MsgGo:           "go",
	MsgExecReq:      "exec_req",
	MsgExecStarted:  "exec_started",
	MsgExecSignal:   "exec_signal",
	MsgExecExit:     "exec_exit",
	MsgFileOpenReq:  "file_open_req",
	MsgFileOK:       "file_ok",
	MsgFileErr:      "file_err",
	MsgExecContinue: "exec_continue",
	MsgReset:        "reset",
	MsgPing:         "ping",
	MsgShutdown:     "shutdown",
	MsgError:        "error",
	MsgExecErr:      "exec_err",
	MsgPong:         "pong",
}

func (t MsgType) String() string {
	if n, ok := msgNames[t]; ok {
		return n
	}
	return fmt.Sprintf("msg(0x%02x)", byte(t))
}

// ErrProtocolMismatch is returned when a peer speaks an unsupported version.
var ErrProtocolMismatch = errors.New("protocol_mismatch")

// ErrFrameTooLarge is returned for frames larger than MaxFrameSize.
var ErrFrameTooLarge = errors.New("frame too large")

// ValidExecID reports whether id is a safe exec identifier (1..32 chars of
// [A-Za-z0-9_-]). Shared by the sandbox supervisor and the worker so both
// sides enforce identical validation.
func ValidExecID(id string) bool {
	if len(id) == 0 || len(id) > 32 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}

// InitReady is sent by __init once mounts are ready.
type InitReady struct {
	PID             int      `json:"pid"`
	MountOK         bool     `json:"mount_ok"`
	Warnings        []string `json:"warnings,omitempty"`
	ProtocolVersion int      `json:"protocol_version"`
	Capabilities    []string `json:"capabilities,omitempty"`
	LandlockABI     int      `json:"landlock_abi,omitempty"`
}

// Go tells __init to apply per-sandbox overrides and enter the supervisor loop.
type Go struct {
	SandboxID string            `json:"sandbox_id"`
	Hostname  string            `json:"hostname"`
	Env       map[string]string `json:"env,omitempty"`
	Workdir   string            `json:"workdir,omitempty"`
}

// Rlimits mirrors rlimits sent with exec_req.
type Rlimits struct {
	Nofile uint64 `json:"nofile"`
	Core   uint64 `json:"core"`
}

// ExecReq asks __init to fork a shim and run a command.
type ExecReq struct {
	ExecID    string            `json:"exec_id"`
	Argv      []string          `json:"argv"`
	Cwd       string            `json:"cwd"`
	Env       map[string]string `json:"env"`
	TTY       bool              `json:"tty,omitempty"`
	Rows      uint16            `json:"rows,omitempty"`
	Cols      uint16            `json:"cols,omitempty"`
	TimeoutMs int64             `json:"timeout_ms,omitempty"`
	Rlimits   Rlimits           `json:"rlimits"`
}

// ExecStarted is sent after the shim has been forked and is blocked on its gate.
type ExecStarted struct {
	ExecID string `json:"exec_id"`
	NSPid  int    `json:"ns_pid"`
	PGID   int    `json:"pgid"`
}

// ExecSignal asks __init to signal an exec's process group.
type ExecSignal struct {
	ExecID string `json:"exec_id"`
	Sig    int    `json:"sig"`
}

// ExecUsage carries accounting returned by wait4 and cgroup samples.
type ExecUsage struct {
	CPUUsec     int64 `json:"cpu_usec"`
	MaxrssBytes int64 `json:"maxrss_bytes"`
	OOMKilled   bool  `json:"oom_killed"`
	Truncated   bool  `json:"truncated"`
}

// ExecExit reports a reaped exec.
type ExecExit struct {
	ExecID   string    `json:"exec_id"`
	Reason   string    `json:"reason"`
	ExitCode int       `json:"exit_code"`
	Signal   int       `json:"signal"`
	Usage    ExecUsage `json:"usage"`
	Error    string    `json:"error,omitempty"`
}

// FileOpenReq asks __init to open a path inside the sandbox root.
type FileOpenReq struct {
	ReqID string `json:"req_id"`
	Path  string `json:"path"`
	Flags uint64 `json:"flags"`
	Mode  uint32 `json:"mode"`
	// Atomic asks __init to write the data fd into a temp file in the same
	// directory and rename it over Path (O_TMPFILE-style replace). Used by
	// the worker WriteFile API so readers never observe a truncated file.
	Atomic bool `json:"atomic,omitempty"`
}

// FileOK carries the opened fd.
type FileOK struct {
	ReqID string `json:"req_id"`
}

// FileErr reports a file open failure.
type FileErr struct {
	ReqID   string `json:"req_id"`
	Code    string `json:"code"`
	Errno   int    `json:"errno,omitempty"`
	Message string `json:"message,omitempty"`
}

// ExecContinue releases an exec gate once the host pid is in its cgroup.
type ExecContinue struct {
	ExecID string `json:"exec_id"`
}

// Reset asks init to clean transient state (reserved for warm pool).
type Reset struct{}

// Ping is a liveness probe.
type Ping struct {
	TS int64  `json:"ts"`
	ID string `json:"id"`
}

// Pong echoes a Ping.
type Pong struct {
	TS int64  `json:"ts"`
	ID string `json:"id"`
}

// Shutdown asks __init to kill all children and exit.
type Shutdown struct {
	Force bool `json:"force,omitempty"`
}

// ErrorPayload is the uniform protocol error body.
type ErrorPayload struct {
	Code    string `json:"code"`
	Errno   int    `json:"errno,omitempty"`
	Message string `json:"message,omitempty"`
}

// ExecErr reports an exec failure to either side.
type ExecErr struct {
	ExecID  string `json:"exec_id,omitempty"`
	Code    string `json:"code"`
	Errno   int    `json:"errno,omitempty"`
	Message string `json:"message,omitempty"`
}

// EncodeFrame serialises one frame.
func EncodeFrame(t MsgType, body any) ([]byte, error) {
	var payload []byte
	if body != nil {
		var err error
		payload, err = json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("marshal %s: %w", t, err)
		}
	}
	length := 2 + len(payload)
	if length > MaxFrameSize {
		return nil, ErrFrameTooLarge
	}
	frame := make([]byte, HeaderSize+len(payload))
	binary.BigEndian.PutUint32(frame[0:4], uint32(length))
	frame[4] = Version
	frame[5] = byte(t)
	copy(frame[HeaderSize:], payload)
	return frame, nil
}

// DecodeFrame validates the header and returns the message type and body.
func DecodeFrame(frame []byte) (MsgType, []byte, error) {
	if len(frame) < HeaderSize {
		return 0, nil, fmt.Errorf("short frame: %d bytes", len(frame))
	}
	length := int(binary.BigEndian.Uint32(frame[0:4]))
	if length < 2 {
		return 0, nil, fmt.Errorf("invalid frame length %d", length)
	}
	if length > MaxFrameSize {
		return 0, nil, ErrFrameTooLarge
	}
	if len(frame) != 4+length {
		return 0, nil, fmt.Errorf("frame length mismatch: header=%d actual=%d", length, len(frame)-4)
	}
	if frame[4] != Version {
		return 0, nil, fmt.Errorf("%w: peer version 0x%02x, want 0x%02x", ErrProtocolMismatch, frame[4], Version)
	}
	t := MsgType(frame[5])
	return t, frame[HeaderSize:], nil
}

// DecodeBody unmarshals a JSON body into v.
func DecodeBody(body []byte, v any) error {
	if len(body) == 0 {
		return nil
	}
	if err := json.Unmarshal(body, v); err != nil {
		return fmt.Errorf("decode body: %w", err)
	}
	return nil
}
