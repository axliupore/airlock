//go:build !linux

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "airlock-worker: the native sandbox worker requires Linux")
	os.Exit(1)
}
