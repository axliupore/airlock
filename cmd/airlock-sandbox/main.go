// Command airlock-sandbox is both the sandbox init/shim binary and a small
// developer CLI:
//
//	airlock-sandbox run --rootfs DIR -- /bin/sh -c 'id; pwd'
//	airlock-sandbox __init          (invoked by the worker)
//	airlock-sandbox __exec          (invoked by __init inside the sandbox)
package main

import (
	"fmt"
	"os"

	"github.com/axliupore/airlock/internal/native/process"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "__init":
		os.Exit(process.RunInit())
	case "__exec":
		os.Exit(process.RunShim())
	case "run":
		os.Exit(runCLI(os.Args[2:]))
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `usage:
  airlock-sandbox run [flags] [--] -- <command> [args...]
  airlock-sandbox __init
  airlock-sandbox __exec
`)
}
