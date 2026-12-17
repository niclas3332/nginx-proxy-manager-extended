//go:build !linux

package sandbox

import (
	"fmt"
	"os"
)

// ExecMain is "npme sandbox-exec"; the sandbox needs Linux.
func ExecMain(args []string) int {
	fmt.Fprintf(os.Stderr, "%serror: sandbox-exec runs on Linux only\n", StatusPrefix)
	return ExitSpec
}
