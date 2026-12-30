// Package fence provides an opt-in Linux execution sandbox (bubblewrap or
// Landlock) that isolates a command to the active repository plus toolchain
// caches while blocking access to sensitive personal files and sibling repos.
package fence

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Lamproom/credential-broker/internal/agenterr"
	"github.com/Lamproom/credential-broker/internal/paths"
	"github.com/Lamproom/credential-broker/internal/zone"
)

// State persists the runtime quick sandbox toggle for the current session.
type State struct {
	Enabled bool      `json:"enabled"`
	Updated time.Time `json:"updated"`
	By      string    `json:"by,omitempty"`
}

// Capability reports which sandbox backends are usable on this host.
type Capability struct {
	Supported   bool   `json:"supported"`
	Bwrap       bool   `json:"bwrap"`
	BwrapPath   string `json:"bwrap_path,omitempty"`
	Landlock    bool   `json:"landlock"`
	LandlockABI int    `json:"landlock_abi,omitempty"`
	Preferred   string `json:"preferred,omitempty"`
}

// Options configures a sandbox Plan.
type Options struct {
	Cwd     string
	Home    string
	Backend string // "auto", "bwrap", "landlock"
	Policy  *zone.Policy
	ExtraRW []string
	ExtraRO []string
}

// Plan is the resolved set of mounts/rules for a sandboxed command.
type Plan struct {
	Backend      string   `json:"backend"`
	RepoRoot     string   `json:"repo_root"`
	GitCommonDir string   `json:"git_common_dir,omitempty"`
	Cwd          string   `json:"cwd"`
	Home         string   `json:"home"`
	RWPaths      []string `json:"rw_paths"`
	ROPaths      []string `json:"ro_paths"`
	Blocked      []string `json:"blocked"`
}

// DefaultRWCaches lists standard toolchain caches mounted read-write.
var DefaultRWCaches = []string{
	"~/.cache/go-build",
	"~/go",
	"~/.cargo",
	"~/.rustup",
	"~/.npm",
	"~/.cache/pnpm",
	"~/.local/share/pnpm",
	"~/.cache/uv",
	"~/.cache/pip",
	"~/.gradle",
	"~/.m2",
	"~/.cache/node",
	"~/.cache/yarn",
}

// DefaultROPaths lists safe non-secret config files mounted read-only.
var DefaultROPaths = []string{
	"~/.gitconfig",
	"~/.gitconfig-work",
	"~/.config/git",
	"~/.gitignore",
	"~/.config/npm",
}

// DefaultBlockedPaths lists paths that are always denied inside the sandbox
// and refused as --fence-rw / --fence-ro overrides.
var DefaultBlockedPaths = []string{
	"~/Sites/notes/personal",
	"~/.git-credentials",
	"~/.claude/.credentials.json",
	"~/.claude",
	"~/.config/broker",
	"~/.local/share/broker",
	"~/.local/state/broker",
	"~/.config/safelight",
	"~/.local/share/safelight",
	"/mnt/Iceberg/private/personal/safelight",
	"~/.ssh",
	"~/.gnupg",
	"~/.config/gh",
	"~/.config/glab-cli",
	"~/.config/google-chrome",
}

// LoadState reads fence-mode.json. Returns (State{}, false, nil) when absent.
func LoadState(file string) (State, bool, error) {
	b, err := os.ReadFile(file)
	if errors.Is(err, fs.ErrNotExist) {
		return State{}, false, nil
	}
	if err != nil {
		return State{}, false, err
	}
	var st State
	if err := json.Unmarshal(b, &st); err != nil {
		return State{}, false, err
	}
	return st, true, nil
}

// SaveState writes fence-mode.json atomically at 0600.
func SaveState(file string, st State) error {
	if st.Updated.IsZero() {
		st.Updated = time.Now().UTC()
	}
	if err := paths.MkdirAll(filepath.Dir(file)); err != nil {
		return err
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return paths.WriteFile(file, append(b, '\n'))
}

// EffectiveEnabled resolves whether sandboxing is active for an invocation:
// --no-fence -> false; explicit --fence -> flagVal; BROKER_FENCE=1 -> true;
// runtime toggle file -> its value; else policy.Fence.Default.
func EffectiveEnabled(flagSet, flagVal, noFence bool, policy *zone.Policy, stateFile string) bool {
	if noFence {
		return false
	}
	if flagSet {
		return flagVal
	}
	if v := strings.TrimSpace(os.Getenv("BROKER_FENCE")); v == "1" || strings.EqualFold(v, "true") {
		return true
	}
	if stateFile != "" {
		if st, ok, err := LoadState(stateFile); err == nil && ok {
			return st.Enabled
		}
	}
	if policy != nil {
		return policy.Fence.Default
	}
	return false
}

// DetectRepoRoot resolves the active repository root (or cwd if outside git)
// and refuses "/" or home itself so a sandbox cannot mount all of $HOME.
func DetectRepoRoot(cwd, home string) (repoRoot, gitCommonDir string, err error) {
	absCwd, err := filepath.Abs(cwd)
	if err != nil {
		return "", "", err
	}
	absCwd = filepath.Clean(absCwd)
	absHome := ""
	if home != "" {
		if h, herr := filepath.Abs(home); herr == nil {
			absHome = filepath.Clean(h)
		}
	}
	repoRoot, gitCommonDir, err = zone.FindGitRepo(absCwd)
	if err != nil {
		return "", "", agenterr.New(agenterr.FenceBlocked, "inspect git repo: %v", err)
	}
	if repoRoot == "" {
		repoRoot = absCwd
	}
	if repoRoot == string(filepath.Separator) || (absHome != "" && repoRoot == absHome) {
		return "", "", agenterr.New(agenterr.FenceBlocked, "refusing to fence broad root %s; run from a project directory", repoRoot)
	}
	if absHome != "" && repoRoot == filepath.Join(absHome, "Sites") {
		return "", "", agenterr.New(agenterr.FenceBlocked, "refusing to fence all of %s; run from a specific repo", repoRoot)
	}
	return repoRoot, gitCommonDir, nil
}

// ValidateNoBlockedOverlap fails with FenceBlocked if any requested path is
// equal to or inside a blocked path (or tries to mount a parent that contains
// a blocked path when requested explicitly).
func ValidateNoBlockedOverlap(requested, blocked []string) error {
	for _, r := range requested {
		rc, err := filepath.Abs(r)
		if err != nil {
			continue
		}
		rc = filepath.Clean(rc)
		for _, b := range blocked {
			bc := filepath.Clean(b)
			if pathWithin(rc, bc) {
				return agenterr.New(agenterr.FenceBlocked, "path %s is blocked by sandbox policy (%s)", rc, bc)
			}
			if pathWithin(bc, rc) {
				return agenterr.New(agenterr.FenceBlocked, "path %s encompasses blocked path %s", rc, bc)
			}
		}
	}
	return nil
}

func expandList(raw []string, home string) []string {
	out := make([]string, 0, len(raw))
	seen := map[string]bool{}
	for _, item := range raw {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		exp := filepath.Clean(zone.ExpandHome(item, home))
		if abs, err := filepath.Abs(exp); err == nil {
			exp = filepath.Clean(abs)
		}
		if !seen[exp] {
			seen[exp] = true
			out = append(out, exp)
		}
	}
	return out
}

func blockedList(policy *zone.Policy, home string) []string {
	var raw []string
	raw = append(raw, DefaultBlockedPaths...)
	if policy != nil {
		raw = append(raw, policy.Fence.BlockedPaths...)
	}
	return expandList(raw, home)
}

func isBlocked(p string, blocked []string) bool {
	cp := filepath.Clean(p)
	for _, b := range blocked {
		if pathWithin(cp, b) {
			return true
		}
	}
	return false
}

func pathWithin(target, prefix string) bool {
	target = filepath.Clean(target)
	prefix = filepath.Clean(prefix)
	if target == prefix {
		return true
	}
	sep := string(filepath.Separator)
	if prefix == sep {
		return strings.HasPrefix(target, sep)
	}
	return strings.HasPrefix(target, prefix+sep)
}

func existingDirsOrFiles(pathsIn, blocked []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, p := range pathsIn {
		if seen[p] || isBlocked(p, blocked) {
			continue
		}
		if _, err := os.Stat(p); err == nil {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func fmtSummary(p *Plan) string {
	return fmt.Sprintf("%s root=%s rw=%d ro=%d blocked=%d", p.Backend, p.RepoRoot, len(p.RWPaths), len(p.ROPaths), len(p.Blocked))
}

// Summary returns a short one-line description of p.
func (p *Plan) Summary() string { return fmtSummary(p) }
