//go:build !linux

package cmd

import "errors"

// The bar runs on Linux; elsewhere a new version waits for a restart.
func binaryReplaced() func() bool { return func() bool { return false } }

func reexec() error { return errors.ErrUnsupported }
