package initproto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func TestFrameFormat(t *testing.T) {
	body := Go{SandboxID: "sb_1", Hostname: "sb-1", Env: map[string]string{"A": "B"}}
	frame, err := EncodeFrame(MsgGo, body)
	if err != nil {
		t.Fatal(err)
	}
	// Header: 4B BE length, 1B version, 1B type code, JSON body.
	if len(frame) < HeaderSize {
		t.Fatalf("short frame %d", len(frame))
	}
	length := int(binary.BigEndian.Uint32(frame[:4]))
	if length != len(frame)-4 {
		t.Fatalf("length field=%d, body+header bytes=%d", length, len(frame)-4)
	}
	if frame[4] != 0x01 || frame[5] != 0x02 {
		t.Fatalf("version/type = 0x%02x/0x%02x, want 0x01/0x02", frame[4], frame[5])
	}
	typ, payload, err := DecodeFrame(frame)
	if err != nil {
		t.Fatal(err)
	}
	if typ != MsgGo {
		t.Fatalf("type=%v, want go", typ)
	}
	var got Go
	if err := DecodeBody(payload, &got); err != nil {
		t.Fatal(err)
	}
	if got.SandboxID != "sb_1" || got.Hostname != "sb-1" || got.Env["A"] != "B" {
		t.Fatalf("decoded mismatch: %+v", got)
	}
}

func TestTypeCodes(t *testing.T) {
	want := map[MsgType]byte{
		MsgInitReady: 0x01, MsgGo: 0x02, MsgExecReq: 0x03, MsgExecStarted: 0x04,
		MsgExecSignal: 0x05, MsgExecExit: 0x06, MsgFileOpenReq: 0x07, MsgFileOK: 0x08,
		MsgFileErr: 0x09, MsgExecContinue: 0x0a, MsgReset: 0x0b, MsgPing: 0x0c,
		MsgShutdown: 0x0d, MsgError: 0x0e, MsgExecErr: 0x0f, MsgPong: 0x10,
	}
	for typ, code := range want {
		if byte(typ) != code {
			t.Errorf("%s = 0x%02x, want 0x%02x", typ, byte(typ), code)
		}
	}
}

func TestEncodeRejectsOversize(t *testing.T) {
	big := ExecReq{ExecID: "ex_1", Argv: []string{string(bytes.Repeat([]byte("a"), MaxFrameSize))}}
	if _, err := EncodeFrame(MsgExecReq, big); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("EncodeFrame err=%v, want ErrFrameTooLarge", err)
	}
	// A Ping whose JSON payload exceeds the frame limit is rejected: the JSON
	// wrapper {"x":"…"} adds 8 bytes, so MaxBodySize-2 of raw payload with the
	// wrapper overshoots by 6.
	raw := bytes.Repeat([]byte("a"), MaxBodySize-2)
	if _, err := EncodeFrame(MsgPing, map[string]string{"x": string(raw)}); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("oversize Ping frame accepted")
	}
	// Exactly at the limit is accepted: length = 2 (reserved) + payload, and
	// the payload is raw + 8 JSON wrapper bytes.
	exact := bytes.Repeat([]byte("a"), MaxFrameSize-10)
	if _, err := EncodeFrame(MsgPing, map[string]string{"x": string(exact)}); err != nil {
		t.Fatalf("exactly-at-limit Ping frame rejected: %v", err)
	}
	frame, err := EncodeFrame(MsgReset, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := binary.BigEndian.Uint32(frame[:4]); got != 2 {
		t.Fatalf("empty body length=%d, want 2", got)
	}
}

func TestDecodeErrors(t *testing.T) {
	if _, _, err := DecodeFrame([]byte{0, 0, 0}); err == nil {
		t.Error("short frame should fail")
	}
	frame, _ := EncodeFrame(MsgPing, Ping{TS: 1, ID: "x"})
	bad := append([]byte(nil), frame...)
	bad[4] = 0x02
	if _, _, err := DecodeFrame(bad); !errors.Is(err, ErrProtocolMismatch) {
		t.Errorf("version mismatch err=%v, want ErrProtocolMismatch", err)
	}
	trunc := frame[:len(frame)-1]
	if _, _, err := DecodeFrame(trunc); err == nil {
		t.Error("length mismatch should fail")
	}
	// Length field larger than max.
	huge := append([]byte(nil), frame...)
	binary.BigEndian.PutUint32(huge[:4], uint32(MaxFrameSize+100))
	if _, _, err := DecodeFrame(huge); !errors.Is(err, ErrFrameTooLarge) {
		t.Errorf("oversize err=%v, want ErrFrameTooLarge", err)
	}
}

func TestErrorPayloadShape(t *testing.T) {
	frame, err := EncodeFrame(MsgError, ErrorPayload{Code: "E2BIG", Errno: 7, Message: "too large"})
	if err != nil {
		t.Fatal(err)
	}
	_, body, err := DecodeFrame(frame)
	if err != nil {
		t.Fatal(err)
	}
	var ep ErrorPayload
	if err := DecodeBody(body, &ep); err != nil {
		t.Fatal(err)
	}
	if ep.Code != "E2BIG" || ep.Errno != 7 || ep.Message != "too large" {
		t.Fatalf("error payload mismatch: %+v", ep)
	}
}

func TestAllMessageBodiesRoundTrip(t *testing.T) {
	cases := []struct {
		typ  MsgType
		body any
		ptr  any
	}{
		{MsgInitReady, InitReady{PID: 1, MountOK: true, Warnings: []string{"w"}, ProtocolVersion: 1, Capabilities: []string{"seccomp"}, LandlockABI: 5}, &InitReady{}},
		{MsgGo, Go{SandboxID: "sb1", Hostname: "sb-sb1", Env: map[string]string{"A": "B"}, Workdir: "/workspace"}, &Go{}},
		{MsgExecReq, ExecReq{ExecID: "ex_1", Argv: []string{"sh", "-c", "id"}, Cwd: "/workspace", Env: map[string]string{"PATH": "/bin"}, TTY: true, Rows: 24, Cols: 80, TimeoutMs: 1000, Rlimits: Rlimits{Nofile: 1024, Core: 0}}, &ExecReq{}},
		{MsgExecStarted, ExecStarted{ExecID: "ex_1", NSPid: 42, PGID: 42}, &ExecStarted{}},
		{MsgExecSignal, ExecSignal{ExecID: "ex_1", Sig: 2}, &ExecSignal{}},
		{MsgExecExit, ExecExit{ExecID: "ex_1", Reason: "exited", ExitCode: 0, Signal: 0, Usage: ExecUsage{CPUUsec: 123, MaxrssBytes: 4096, OOMKilled: false, Truncated: true}}, &ExecExit{}},
		{MsgFileOpenReq, FileOpenReq{ReqID: "f_1", Path: "workspace/a.txt", Flags: 0, Mode: 0o644}, &FileOpenReq{}},
		{MsgFileOK, FileOK{ReqID: "f_1"}, &FileOK{}},
		{MsgFileErr, FileErr{ReqID: "f_1", Code: "ELOOP", Errno: 40, Message: "symlink denied"}, &FileErr{}},
		{MsgExecContinue, ExecContinue{ExecID: "ex_1"}, &ExecContinue{}},
		{MsgReset, Reset{}, &Reset{}},
		{MsgPing, Ping{TS: 1234, ID: "p1"}, &Ping{}},
		{MsgShutdown, Shutdown{Force: true}, &Shutdown{}},
		{MsgError, ErrorPayload{Code: "protocol_mismatch", Errno: 0, Message: "bad version"}, &ErrorPayload{}},
		{MsgExecErr, ExecErr{ExecID: "ex_1", Code: "E2BIG", Errno: 7, Message: "too large"}, &ExecErr{}},
		{MsgPong, Pong{TS: 1234, ID: "p1"}, &Pong{}},
	}
	for _, c := range cases {
		frame, err := EncodeFrame(c.typ, c.body)
		if err != nil {
			t.Fatalf("%s encode: %v", c.typ, err)
		}
		typ, payload, err := DecodeFrame(frame)
		if err != nil || typ != c.typ {
			t.Fatalf("%s decode typ=%v err=%v", c.typ, typ, err)
		}
		if err := DecodeBody(payload, c.ptr); err != nil {
			t.Fatalf("%s decode body: %v", c.typ, err)
		}
		// Re-encode decoded value and ensure same JSON content.
		frame2, err := EncodeFrame(typ, c.ptr)
		if err != nil {
			t.Fatalf("%s re-encode: %v", c.typ, err)
		}
		_, p2, _ := DecodeFrame(frame2)
		if string(p2) != string(payload) {
			t.Errorf("%s roundtrip body changed: %s vs %s", c.typ, payload, p2)
		}
	}
}
