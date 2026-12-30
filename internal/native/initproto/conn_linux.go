//go:build linux

package initproto

import (
	"errors"
	"fmt"
	"io"
	"sync"

	"golang.org/x/sys/unix"
)

// ErrClosed is returned after the underlying socket has been closed.
var ErrClosed = errors.New("initproto: connection closed")

// Conn is one end of the SOCK_SEQPACKET control channel.
type Conn struct {
	fd     int
	mu     sync.Mutex
	closed bool
}

// NewConn wraps an existing connected socket fd. Ownership is transferred.
func NewConn(fd int) *Conn {
	return &Conn{fd: fd}
}

// RawFD returns the underlying descriptor (used by tests).
func (c *Conn) RawFD() int { return c.fd }

// Close closes the socket.
func (c *Conn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	return unix.Close(c.fd)
}

// Send writes one frame plus optional SCM_RIGHTS fds.
func (c *Conn) Send(t MsgType, body any, fds ...int) error {
	frame, err := EncodeFrame(t, body)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return ErrClosed
	}
	var oob []byte
	if len(fds) > 0 {
		oob = unix.UnixRights(fds...)
	}
	for {
		n, err := unix.SendmsgN(c.fd, frame, oob, nil, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return fmt.Errorf("sendmsg %s: %w", t, err)
		}
		if n != len(frame) {
			return io.ErrShortWrite
		}
		return nil
	}
}

// SendRaw writes an already encoded frame (used for protocol error tests).
func (c *Conn) SendRaw(frame []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return ErrClosed
	}
	_, err := unix.SendmsgN(c.fd, frame, nil, nil, 0)
	return err
}

// Recv reads one frame and any SCM_RIGHTS fds attached to it.
func (c *Conn) Recv() (MsgType, []byte, []int, error) {
	buf := make([]byte, MaxFrameSize+64)
	oob := make([]byte, unix.CmsgSpace(4*64))
	for {
		n, oobn, flags, _, err := unix.Recvmsg(c.fd, buf, oob, unix.MSG_CMSG_CLOEXEC)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return 0, nil, nil, fmt.Errorf("recvmsg: %w", err)
		}
		if n == 0 {
			return 0, nil, nil, io.EOF
		}
		var fds []int
		if oobn > 0 {
			msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
			if err != nil {
				return 0, nil, nil, fmt.Errorf("control message: %w", err)
			}
			for _, m := range msgs {
				rights, err := unix.ParseUnixRights(&m)
				if err != nil {
					closeFDs(fds)
					return 0, nil, nil, fmt.Errorf("rights: %w", err)
				}
				fds = append(fds, rights...)
			}
		}
		if flags&unix.MSG_TRUNC != 0 {
			closeFDs(fds)
			return 0, nil, nil, ErrFrameTooLarge
		}
		t, body, err := DecodeFrame(buf[:n])
		if err != nil {
			closeFDs(fds)
			return 0, nil, nil, err
		}
		return t, body, fds, nil
	}
}

func closeFDs(fds []int) {
	for _, fd := range fds {
		_ = unix.Close(fd)
	}
}

// CloseFDs closes a slice of received file descriptors.
func CloseFDs(fds []int) { closeFDs(fds) }
