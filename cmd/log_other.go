//go:build !linux

package cmd

import (
	"os"
	"sync"

	"github.com/Lamproom/credential-broker/internal/procinfo"
)

var (
	selfCommOnce sync.Once
	selfCommVal  string
)

func defaultBrokerAlive(pid int) bool {
	if pid <= 0 || pid == os.Getpid() {
		return false
	}
	selfCommOnce.Do(func() {
		if self := procinfo.Ancestry(os.Getpid()); len(self) > 0 {
			selfCommVal = self[0]
		}
	})
	if selfCommVal == "" {
		return false
	}
	other := procinfo.Ancestry(pid)
	return len(other) > 0 && other[0] == selfCommVal
}
