//go:build !linux

package main

import (
	"fmt"
	"os"
)

func runCLI(args []string) int {
	fmt.Fprintln(os.Stderr, "airlock-sandbox run: the native sandbox engine requires Linux")
	return 1
}
