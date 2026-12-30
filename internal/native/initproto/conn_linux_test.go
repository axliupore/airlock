//go:build linux

package initproto

import (
	"errors"
	"io"
	"testing"

	"golang.org/x/sys/unix"
)

func TestConnFramingAndSCMRights(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	a := NewConn(fds[0])
	b := NewConn(fds[1])
	defer a.Close()
	defer b.Close()

	// Carrier fds to pass via SCM_RIGHTS.
	var p [2]int
	if err := unix.Pipe2(p[:], unix.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	defer unix.Close(p[0])
	_, _ = unix.Write(p[1], []byte("payload"))
	defer unix.Close(p[1])

	req := ExecReq{ExecID: "ex_1", Argv: []string{"/bin/echo", "hi"}, Cwd: "/workspace", Env: map[string]string{"PATH": "/bin"}, Rlimits: Rlimits{Nofile: 1024, Core: 0}}
	if err := a.Send(MsgExecReq, req, p[0], p[1]); err != nil {
		t.Fatalf("Send: %v", err)
	}
	typ, body, gotFds, err := b.Recv()
	if err != nil {
		t.Fatalf("Recv: %v", err)
	}
	defer CloseFDs(gotFds)
	if typ != MsgExecReq {
		t.Fatalf("type=%v", typ)
	}
	if len(gotFds) != 2 {
		t.Fatalf("got %d fds, want 2", len(gotFds))
	}
	var got ExecReq
	if err := DecodeBody(body, &got); err != nil {
		t.Fatal(err)
	}
	if got.ExecID != "ex_1" || len(got.Argv) != 2 || got.Rlimits.Nofile != 1024 {
		t.Fatalf("body mismatch: %+v", got)
	}
	// Reading the received read-end returns the bytes written to the pipe.
	buf := make([]byte, 16)
	n, err := unix.Read(gotFds[0], buf)
	if err != nil || string(buf[:n]) != "payload" {
		t.Fatalf("received fd read n=%d err=%v data=%q", n, err, buf[:n])
	}

	// Small frame without fds.
	if err := b.Send(MsgPong, Pong{TS: 42, ID: "ping-1"}); err != nil {
		t.Fatal(err)
	}
	typ, body, fds2, err := a.Recv()
	if err != nil || typ != MsgPong || len(fds2) != 0 {
		t.Fatalf("pong recv typ=%v fds=%d err=%v", typ, len(fds2), err)
	}
	var pong Pong
	_ = DecodeBody(body, &pong)
	if pong.TS != 42 || pong.ID != "ping-1" {
		t.Fatalf("pong mismatch %+v", pong)
	}

	// Version mismatch is reported as ErrProtocolMismatch.
	bad, _ := EncodeFrame(MsgPing, Ping{TS: 1, ID: "x"})
	bad[4] = 0x7f
	if err := b.SendRaw(bad); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := a.Recv(); !errors.Is(err, ErrProtocolMismatch) {
		t.Fatalf("version mismatch err=%v, want ErrProtocolMismatch", err)
	}

	// Closing the peer yields EOF/error.
	_ = b.Close()
	if _, _, _, err := a.Recv(); err == nil || errors.Is(err, ErrProtocolMismatch) {
		t.Fatalf("closed peer err=%v, want io/other error", err)
	} else if !errors.Is(err, io.EOF) && !errors.Is(err, unix.ECONNRESET) {
		// Accept wrapped syscall errors; ensure it is not a protocol parse error.
		t.Logf("closed peer error (acceptable): %v", err)
	}
}
