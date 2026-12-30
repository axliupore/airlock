//go:build !linux

package diskquota

import "errors"

const (
	ModeLoop  = "loop"
	ModeTmpfs = "tmpfs"
)

var ErrUnavailable = errors.New("diskquota: only supported on Linux")

type Config struct {
	Mode     string
	Dir      string
	Image    string
	SizeByte int64
	UID      int
	GID      int
}

type Volume struct {
	Mode   string
	Dir    string
	Upper  string
	Work   string
	Device string
	Image  string
}

func Prepare(Config) (*Volume, error) { return nil, ErrUnavailable }
func (v *Volume) Close() error        { return nil }
