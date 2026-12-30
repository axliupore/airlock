//go:build !linux

package landlock

import "errors"

// ProbeABI is a stub outside Linux.
func ProbeABI() (int, error) { return -1, errors.New("landlock: only supported on Linux") }

// Apply is a stub outside Linux.
func Apply(p Policy) error { return ErrUnsupported }

// IsUnsupported reports whether err means Landlock is unavailable.
func IsUnsupported(err error) bool { return errors.Is(err, ErrUnsupported) }
