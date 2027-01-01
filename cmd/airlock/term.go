package main

import (
	"os"

	"github.com/creack/pty"
)

// terminalSize returns the current terminal rows/cols (80x24 fallback).
// pty.Getsize works on both darwin and linux.
func terminalSize(f *os.File) (rows, cols uint16) {
	r, c, err := pty.Getsize(f)
	if err != nil || r == 0 || c == 0 {
		return 24, 80
	}
	return uint16(r), uint16(c)
}
