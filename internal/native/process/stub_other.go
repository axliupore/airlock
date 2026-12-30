//go:build !linux

package process

import (
	"fmt"
	"os"
)

// RunInit is a stub outside Linux.
func RunInit() int {
	fmt.Fprintln(os.Stderr, "airlock-sandbox: __init requires Linux")
	return 1
}

// RunShim is a stub outside Linux.
func RunShim() int {
	fmt.Fprintln(os.Stderr, "airlock-sandbox: __exec requires Linux")
	return 1
}
