//go:build linux

package cmd

import (
	"os"
	"strconv"
	"strings"
	"sync"
)

var (
	selfCommOnce sync.Once
	selfCommVal  string
)

func readProcComm(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func defaultBrokerAlive(pid int) bool {
	if pid <= 0 || pid == os.Getpid() {
		return false
	}
	selfCommOnce.Do(func() {
		selfCommVal = readProcComm("/proc/self/comm")
	})
	if selfCommVal == "" {
		return false
	}
	return readProcComm("/proc/"+strconv.Itoa(pid)+"/comm") == selfCommVal
}
