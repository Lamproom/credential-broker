package procinfo

import (
	"bytes"
	"fmt"
	"os"
	"strconv"
)

// parent reads pid's command name and parent from /proc/<pid>/stat.
func parent(pid int) (string, int, error) {
	stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return "", 0, err
	}
	return parseStat(stat)
}

// parseStat reads comm and ppid from a /proc/<pid>/stat line:
// "pid (comm) state ppid ...". comm may itself hold spaces and
// parentheses, so it runs to the last ')'.
func parseStat(stat []byte) (string, int, error) {
	open := bytes.IndexByte(stat, '(')
	end := bytes.LastIndexByte(stat, ')')
	if open < 0 || end < open {
		return "", 0, fmt.Errorf("malformed stat %q", stat)
	}
	fields := bytes.Fields(stat[end+1:])
	if len(fields) < 2 {
		return "", 0, fmt.Errorf("malformed stat %q", stat)
	}
	ppid, err := strconv.Atoi(string(fields[1]))
	if err != nil {
		return "", 0, fmt.Errorf("malformed stat %q", stat)
	}
	return string(stat[open+1 : end]), ppid, nil
}

// Exe is the path of pid's executable.
func Exe(pid int) (string, error) { return os.Readlink(fmt.Sprintf("/proc/%d/exe", pid)) }

// Cwd is pid's working directory.
func Cwd(pid int) (string, error) { return os.Readlink(fmt.Sprintf("/proc/%d/cwd", pid)) }

// stopCwds are session, terminal, and compositor hosts where ancestor cwd
// walking stops so a shell started in a neutral terminal does not inherit
// an unrelated host process's directory.
var stopCwds = map[string]bool{
	"systemd":   true,
	"init":      true,
	"niri":      true,
	"hyprland":  true,
	"Hyprland":  true,
	"sway":      true,
	"kitty":     true,
	"alacritty": true,
	"foot":      true,
	"wezterm":   true,
	"tmux":      true,
	"t3code":    true,
	"code":      true,
}

// AncestorCwds returns working directories of pid's ancestors up to the
// enclosing terminal/session boundary (excluding pid itself). Duplicates are
// collapsed in walk order (closest ancestor first).
func AncestorCwds(pid int) []string {
	if pid <= 0 {
		return nil
	}
	_, ppid, err := parent(pid)
	if err != nil || ppid == pid {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	cur := ppid
	for depth := 0; cur > 1 && depth < maxDepth; depth++ {
		comm, next, err := parent(cur)
		if err != nil {
			break
		}
		if stopCwds[comm] {
			break
		}
		if cwd, err := Cwd(cur); err == nil && cwd != "" && !seen[cwd] {
			seen[cwd] = true
			out = append(out, cwd)
		}
		if next == cur {
			break
		}
		cur = next
	}
	return out
}
