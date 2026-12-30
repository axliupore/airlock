//go:build !linux

package snapshot

import (
	"context"
	"errors"
	"io"
)

var ErrUnavailable = errors.New("snapshot: only supported on Linux")

func Freeze(string) (func() error, error) { return func() error { return nil }, ErrUnavailable }
func SyncFS(string) error                 { return ErrUnavailable }
func ArchiveUpper(context.Context, string, string) (string, int64, error) {
	return "", 0, ErrUnavailable
}
func ExtractStream(context.Context, io.Reader, string, int, int) error { return ErrUnavailable }
