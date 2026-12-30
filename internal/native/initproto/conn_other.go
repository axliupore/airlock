//go:build !linux

package initproto

import (
	"errors"
	"io"
)

// ErrClosed is returned after the underlying socket has been closed.
var ErrClosed = errors.New("initproto: connection closed")

// Conn is a stub on non-Linux platforms. Framing lives in proto.go and is
// still testable; SCM_RIGHTS transport is Linux-only.
type Conn struct{}

func NewConn(fd int) *Conn   { return &Conn{} }
func (c *Conn) RawFD() int   { return -1 }
func (c *Conn) Close() error { return nil }
func (c *Conn) Send(MsgType, any, ...int) error {
	return errors.New("initproto: SCM_RIGHTS transport is only supported on Linux")
}
func (c *Conn) SendRaw([]byte) error {
	return errors.New("initproto: SCM_RIGHTS transport is only supported on Linux")
}
func (c *Conn) Recv() (MsgType, []byte, []int, error) {
	return 0, nil, nil, io.EOF
}
func CloseFDs([]int) {}
