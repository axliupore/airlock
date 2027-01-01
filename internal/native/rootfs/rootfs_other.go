//go:build !linux

// Package rootfs is a stub outside Linux.
package rootfs

import "errors"

type Config struct {
	Lower               []string
	Upper               string
	Work                string
	Merged              string
	ShimPath            string
	OverlayPreMounted   bool
	Hostname            string
	DevShmSizeBytes     int64
	DefaultUID          uint32
	DefaultGID          uint32
	MaskPaths           []string
	AllowDegradedMounts bool
}

func PrepareUpper(upper string, baseUID, baseGID, userUID, userGID int) error {
	return errors.New("rootfs: only supported on Linux")
}
func MountHostOverlay(lower []string, upper, work, merged string) error {
	return errors.New("rootfs: only supported on Linux")
}
func UnmountHostOverlay(merged string) error { return nil }
func Setup(cfg Config) ([]string, error) {
	return nil, errors.New("rootfs: only supported on Linux")
}
