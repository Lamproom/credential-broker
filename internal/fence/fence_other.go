//go:build !linux

package fence

import (
	"os/exec"

	"github.com/Lamproom/credential-broker/internal/agenterr"
)

// Probe reports sandboxing unavailable outside Linux.
func Probe() Capability { return Capability{} }

// BuildPlan returns Unsupported outside Linux.
func BuildPlan(Options) (*Plan, error) {
	return nil, agenterr.New(agenterr.Unsupported, "broker fence is supported on Linux only")
}

// Command returns Unsupported outside Linux.
func Command(*Plan, []string) (*exec.Cmd, func(), error) {
	return nil, nil, agenterr.New(agenterr.Unsupported, "broker fence is supported on Linux only")
}

// BwrapArgs returns Unsupported outside Linux.
func BwrapArgs(*Plan, []string) ([]string, error) {
	return nil, agenterr.New(agenterr.Unsupported, "broker fence is supported on Linux only")
}

// ApplyLandlockFromFD returns Unsupported outside Linux.
func ApplyLandlockFromFD(int) error {
	return agenterr.New(agenterr.Unsupported, "broker fence is supported on Linux only")
}
