package cmd

import (
	"os"
	"syscall"
)

// binaryReplaced returns a check for whether the file this process was
// started from is another file now, as after a package upgrade.
func binaryReplaced() func() bool {
	exe, err := os.Executable()
	if err != nil {
		return func() bool { return false }
	}
	was, err := os.Stat(exe)
	if err != nil {
		return func() bool { return false }
	}
	return func() bool {
		is, err := os.Stat(exe)
		return err == nil && !os.SameFile(was, is)
	}
}

// reexec replaces this process with the program now at its path. It only
// returns when that failed.
func reexec() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	return syscall.Exec(exe, os.Args, os.Environ())
}
