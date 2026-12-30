//go:build linux

package fence

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/Lamproom/credential-broker/internal/agenterr"
)

const (
	// Landlock syscall flags and access masks (stable Linux UAPI).
	landlockCreateRulesetVersion = 1 << 0
	landlockAccessFSExecute      = 1 << 0
	landlockAccessFSWriteFile    = 1 << 1
	landlockAccessFSReadFile     = 1 << 2
	landlockAccessFSReadDir      = 1 << 3
	landlockAccessFSRemoveDir    = 1 << 4
	landlockAccessFSRemoveFile   = 1 << 5
	landlockAccessFSMakeChar     = 1 << 6
	landlockAccessFSMakeDir      = 1 << 7
	landlockAccessFSMakeReg      = 1 << 8
	landlockAccessFSMakeSock     = 1 << 9
	landlockAccessFSMakeFIFO     = 1 << 10
	landlockAccessFSMakeBlock    = 1 << 11
	landlockAccessFSMakeSym      = 1 << 12
	landlockAccessFSRefer        = 1 << 13 // ABI v2
	landlockAccessFSTruncate     = 1 << 14 // ABI v3

	landlockRORightsV1 = landlockAccessFSExecute | landlockAccessFSReadFile | landlockAccessFSReadDir
	landlockRWRightsV1 = landlockAccessFSExecute |
		landlockAccessFSWriteFile |
		landlockAccessFSReadFile |
		landlockAccessFSReadDir |
		landlockAccessFSRemoveDir |
		landlockAccessFSRemoveFile |
		landlockAccessFSMakeChar |
		landlockAccessFSMakeDir |
		landlockAccessFSMakeReg |
		landlockAccessFSMakeSock |
		landlockAccessFSMakeFIFO |
		landlockAccessFSMakeBlock |
		landlockAccessFSMakeSym
)

// Probe inspects available Linux sandbox backends (bwrap and Landlock).
func Probe() Capability {
	cap := Capability{Supported: true}
	if p, err := exec.LookPath("bwrap"); err == nil {
		cap.Bwrap = true
		cap.BwrapPath = p
	}
	if abi, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, landlockCreateRulesetVersion); errno == 0 && int(abi) >= 1 {
		cap.Landlock = true
		cap.LandlockABI = int(abi)
	}
	switch {
	case cap.Bwrap:
		cap.Preferred = "bwrap"
	case cap.Landlock:
		cap.Preferred = "landlock"
	}
	return cap
}

// BuildPlan resolves the sandbox backend, active repo root, allowed RW/RO
// paths, and blocked paths.
func BuildPlan(opts Options) (*Plan, error) {
	cwd := opts.Cwd
	if cwd == "" {
		var err error
		cwd, err = os.Getwd()
		if err != nil {
			return nil, err
		}
	}
	cwd, err := filepath.Abs(cwd)
	if err != nil {
		return nil, err
	}
	cwd = filepath.Clean(cwd)
	home := opts.Home
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	if home != "" {
		if h, herr := filepath.Abs(home); herr == nil {
			home = filepath.Clean(h)
		}
	}

	cap := Probe()
	backend := opts.Backend
	if backend == "" && opts.Policy != nil {
		backend = opts.Policy.Fence.Backend
	}
	if backend == "" || backend == "auto" {
		switch {
		case cap.Bwrap:
			backend = "bwrap"
		case cap.Landlock:
			backend = "landlock"
		default:
			return nil, agenterr.New(agenterr.Unsupported, "no sandbox backend available (install bubblewrap or use a Landlock-enabled kernel)")
		}
	}
	switch backend {
	case "bwrap":
		if !cap.Bwrap {
			return nil, agenterr.New(agenterr.Unsupported, "bubblewrap (bwrap) is not installed")
		}
	case "landlock":
		if !cap.Landlock {
			return nil, agenterr.New(agenterr.Unsupported, "kernel Landlock is unavailable")
		}
	default:
		return nil, agenterr.New(agenterr.Usage, "invalid fence backend %q: want auto, bwrap, or landlock", backend)
	}

	repoRoot, gitCommon, err := DetectRepoRoot(cwd, home)
	if err != nil {
		return nil, err
	}

	blocked := blockedList(opts.Policy, home)
	if err := ValidateNoBlockedOverlap(opts.ExtraRW, blocked); err != nil {
		return nil, err
	}
	if err := ValidateNoBlockedOverlap(opts.ExtraRO, blocked); err != nil {
		return nil, err
	}
	// If the repo root itself is directly inside a blocked path (e.g. ~/.ssh),
	// refuse to mount it.
	if isBlocked(repoRoot, blocked) {
		return nil, agenterr.New(agenterr.FenceBlocked, "refusing to run fenced inside blocked directory %s", repoRoot)
	}

	rwRaw := []string{repoRoot}
	if gitCommon != "" && !pathWithin(gitCommon, repoRoot) {
		rwRaw = append(rwRaw, gitCommon)
	}
	if opts.Policy != nil && len(opts.Policy.Fence.RWCaches) > 0 {
		rwRaw = append(rwRaw, opts.Policy.Fence.RWCaches...)
	} else {
		rwRaw = append(rwRaw, DefaultRWCaches...)
	}
	if opts.Policy != nil {
		rwRaw = append(rwRaw, opts.Policy.Fence.ExtraRW...)
	}
	rwRaw = append(rwRaw, opts.ExtraRW...)

	var roRaw []string
	if opts.Policy != nil && len(opts.Policy.Fence.ROPaths) > 0 {
		roRaw = append(roRaw, opts.Policy.Fence.ROPaths...)
	} else {
		roRaw = append(roRaw, DefaultROPaths...)
	}
	if opts.Policy != nil {
		roRaw = append(roRaw, opts.Policy.Fence.ExtraRO...)
	}
	roRaw = append(roRaw, opts.ExtraRO...)

	rwPaths := existingDirsOrFiles(expandList(rwRaw, home), blocked)
	roPaths := existingDirsOrFiles(expandList(roRaw, home), blocked)

	return &Plan{
		Backend:      backend,
		RepoRoot:     repoRoot,
		GitCommonDir: gitCommon,
		Cwd:          cwd,
		Home:         home,
		RWPaths:      rwPaths,
		ROPaths:      roPaths,
		Blocked:      blocked,
	}, nil
}

// Command returns an *exec.Cmd executing argv inside the sandbox described by
// plan. Callers must close any returned cleanup function after the command finishes.
func Command(plan *Plan, argv []string) (*exec.Cmd, func(), error) {
	if len(argv) == 0 {
		return nil, nil, agenterr.New(agenterr.Usage, "fence needs a command to run")
	}
	switch plan.Backend {
	case "bwrap":
		args, err := BwrapArgs(plan, argv)
		if err != nil {
			return nil, nil, err
		}
		bwrap, err := exec.LookPath("bwrap")
		if err != nil {
			return nil, nil, agenterr.New(agenterr.Unsupported, "bwrap not found: %v", err)
		}
		cmd := exec.Command(bwrap, args...)
		cmd.Dir = plan.Cwd
		return cmd, func() {}, nil
	case "landlock":
		exe, err := os.Executable()
		if err != nil {
			return nil, nil, err
		}
		r, w, err := os.Pipe()
		if err != nil {
			return nil, nil, err
		}
		payload, err := json.Marshal(struct {
			Plan *Plan    `json:"plan"`
			Argv []string `json:"argv"`
		}{Plan: plan, Argv: argv})
		if err != nil {
			r.Close()
			w.Close()
			return nil, nil, err
		}
		if _, err := w.Write(payload); err != nil {
			r.Close()
			w.Close()
			return nil, nil, err
		}
		_ = w.Close()
		cmd := exec.Command(exe, "__fence-exec")
		cmd.Dir = plan.Cwd
		cmd.ExtraFiles = []*os.File{r} // fd 3 inside child
		cleanup := func() { _ = r.Close() }
		return cmd, cleanup, nil
	default:
		return nil, nil, agenterr.New(agenterr.Usage, "unknown fence backend %q", plan.Backend)
	}
}

// BwrapArgs constructs the bubblewrap invocation for plan and argv.
func BwrapArgs(plan *Plan, argv []string) ([]string, error) {
	args := []string{"--die-with-parent"}

	// Mirror top-level OS directories and symlinks dynamically (handles Arch
	// merged-/usr layouts where /bin, /sbin, /lib, /lib64 are symlinks).
	entries, err := os.ReadDir("/")
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		name := e.Name()
		full := "/" + name
		switch name {
		case "proc", "dev", "sys", "tmp", "home", "run", "mnt", "media", "root":
			continue
		}
		fi, lerr := os.Lstat(full)
		if lerr != nil {
			continue
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			if target, rerr := os.Readlink(full); rerr == nil {
				args = append(args, "--symlink", target, full)
			}
			continue
		}
		if fi.IsDir() {
			args = append(args, "--ro-bind", full, full)
		}
	}
	args = append(args,
		"--dev", "/dev",
		"--proc", "/proc",
		"--ro-bind", "/sys", "/sys",
		"--bind", "/tmp", "/tmp",
		"--ro-bind-try", "/run/systemd/resolve", "/run/systemd/resolve",
	)
	if plan.Home != "" {
		// Hide all of $HOME (including unrelated ~/Sites/* repos and dotfiles)
		// before selectively re-binding only the active repo and toolchain caches.
		args = append(args, "--tmpfs", plan.Home)
	}

	// Ensure /tmp-rooted test repos still work cleanly: bind RW and RO paths.
	// Bind RO paths first, then RW paths so an RW repo inside a read-only parent works.
	for _, p := range plan.ROPaths {
		args = append(args, "--ro-bind", p, p)
	}
	for _, p := range plan.RWPaths {
		args = append(args, "--bind", p, p)
	}

	// Overmount any blocked path that exists inside a mounted subtree
	// (for example, ~/Sites/notes/personal when RepoRoot is ~/Sites/notes).
	for _, b := range plan.Blocked {
		fi, berr := os.Stat(b)
		if berr != nil {
			continue
		}
		if !isInsideAny(b, plan.RWPaths) && !isInsideAny(b, plan.ROPaths) {
			continue
		}
		if fi.IsDir() {
			args = append(args, "--tmpfs", b)
		} else {
			args = append(args, "--ro-bind", "/dev/null", b)
		}
	}

	args = append(args, "--chdir", plan.Cwd, "--")
	args = append(args, argv...)
	return args, nil
}

func isInsideAny(target string, roots []string) bool {
	for _, r := range roots {
		if pathWithin(target, r) {
			return true
		}
	}
	return false
}

// ApplyLandlockFromFD reads a serialized {plan, argv} from fd 3, enforces a
// Landlock filesystem ruleset restricting the process to OS dirs, tmp, active
// repo, and toolchain caches (excluding $HOME and blocked paths), and execs argv.
func ApplyLandlockFromFD(fd int) error {
	f := os.NewFile(uintptr(fd), "fence-plan")
	if f == nil {
		return fmt.Errorf("invalid fence plan fd %d", fd)
	}
	raw, err := io.ReadAll(io.LimitReader(f, 4<<20))
	_ = f.Close()
	if err != nil {
		return fmt.Errorf("read fence plan: %w", err)
	}
	var spec struct {
		Plan Plan     `json:"plan"`
		Argv []string `json:"argv"`
	}
	if err := json.Unmarshal(raw, &spec); err != nil {
		return fmt.Errorf("decode fence plan: %w", err)
	}
	if len(spec.Argv) == 0 {
		return fmt.Errorf("empty fence command")
	}
	if err := applyLandlock(&spec.Plan); err != nil {
		return err
	}
	bin, err := exec.LookPath(spec.Argv[0])
	if err != nil {
		return agenterr.New(agenterr.CommandNotFound, "%v", err)
	}
	return syscall.Exec(bin, spec.Argv, os.Environ())
}

func applyLandlock(plan *Plan) error {
	cap := Probe()
	if !cap.Landlock {
		return agenterr.New(agenterr.Unsupported, "kernel Landlock is unavailable")
	}
	handled := uint64(landlockRWRightsV1)
	if cap.LandlockABI >= 2 {
		handled |= landlockAccessFSRefer
	}
	if cap.LandlockABI >= 3 {
		handled |= landlockAccessFSTruncate
	}
	roRights := uint64(landlockRORightsV1)
	rwRights := handled

	attr := unix.LandlockRulesetAttr{Handled_access_fs: handled}
	attrSize := unsafe.Sizeof(attr)
	switch {
	case cap.LandlockABI < 4:
		attrSize = 8
	case cap.LandlockABI < 6:
		attrSize = 16
	case cap.LandlockABI < 9:
		attrSize = 24
	}
	rulesetFD, _, errno := unix.Syscall(
		unix.SYS_LANDLOCK_CREATE_RULESET,
		uintptr(unsafe.Pointer(&attr)),
		attrSize,
		0,
	)
	if errno != 0 {
		return fmt.Errorf("landlock_create_ruleset: %w", errno)
	}
	defer unix.Close(int(rulesetFD))

	addPath := func(p string, rights uint64) error {
		fi, err := os.Stat(p)
		if err != nil {
			return nil
		}
		if !fi.IsDir() {
			// Landlock requires file rules to strip directory-only access rights.
			fileMask := uint64(landlockAccessFSExecute | landlockAccessFSWriteFile | landlockAccessFSReadFile)
			if cap.LandlockABI >= 3 {
				fileMask |= landlockAccessFSTruncate
			}
			rights &= fileMask
		}
		fd, err := unix.Open(p, unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil
		}
		defer unix.Close(fd)
		rule := unix.LandlockPathBeneathAttr{
			Allowed_access: rights,
			Parent_fd:      int32(fd),
		}
		_, _, errno := unix.Syscall6(
			unix.SYS_LANDLOCK_ADD_RULE,
			rulesetFD,
			unix.LANDLOCK_RULE_PATH_BENEATH,
			uintptr(unsafe.Pointer(&rule)),
			0,
			0,
			0,
		)
		if errno != 0 {
			return fmt.Errorf("landlock_add_rule(%s): %w", p, errno)
		}
		return nil
	}

	// Read-only OS directories (never /home, /mnt, /media, or /root).
	for _, p := range []string{"/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/opt", "/var", "/sys", "/proc", "/run/systemd/resolve"} {
		if err := addPath(p, roRights); err != nil {
			return err
		}
	}
	// Standard writable runtime/temp directories. Skip a temp root if Home
	// lives beneath it (additive Landlock rules cannot subtract Home back out).
	for _, p := range []string{"/tmp", "/dev", "/var/tmp"} {
		if plan.Home != "" && pathWithin(plan.Home, p) {
			continue
		}
		if err := addPath(p, rwRights); err != nil {
			return err
		}
	}
	// Allowed RO configs and RW repo/cache directories.
	// Note: Landlock is strictly additive; blocked paths are never added and
	// $HOME / ~/Sites are never added.
	for _, p := range plan.ROPaths {
		if err := addPath(p, roRights); err != nil {
			return err
		}
	}
	for _, p := range plan.RWPaths {
		if err := addPath(p, rwRights); err != nil {
			return err
		}
	}

	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("prctl(PR_SET_NO_NEW_PRIVS): %w", err)
	}
	_, _, errno = unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, rulesetFD, 0, 0)
	if errno != 0 {
		return fmt.Errorf("landlock_restrict_self: %w", errno)
	}
	return nil
}
