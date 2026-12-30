// Package zone enforces work vs personal trust-zone boundaries between
// process contexts (working directory, ancestor working directories, and git
// remotes) and broker secrets.
package zone

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/Lamproom/credential-broker/internal/procinfo"
	"github.com/Lamproom/credential-broker/internal/vault"
)

const (
	Work       = "work"
	Personal   = "personal"
	Shared     = "shared"
	Unassigned = ""
)

const (
	ModeEnforce = "enforce"
	ModeAudit   = "audit"
	ModeOff     = "off"
)

// Policy is zones.toml. A missing file returns ModeOff so vaults without a
// policy keep working unchanged.
type Policy struct {
	Mode    string                 `toml:"mode" json:"mode"`
	Context map[string]ContextRule `toml:"context" json:"context,omitempty"`
	Secrets SecretRules            `toml:"secrets" json:"secrets"`
	Fence   FenceConfig            `toml:"fence" json:"fence"`
	Source  string                 `toml:"-" json:"source,omitempty"`
	Exists  bool                   `toml:"-" json:"exists"`
}

// ContextRule defines how a directory or git repo maps to a trust zone.
type ContextRule struct {
	Paths         []string `toml:"paths" json:"paths,omitempty"`
	GitRemotes    []string `toml:"git_remotes" json:"git_remotes,omitempty"`
	GitEmail      string   `toml:"git_email" json:"git_email,omitempty"`
	ChromeProfile string   `toml:"chrome_profile" json:"chrome_profile,omitempty"`
}

// SecretRules maps secret name glob patterns to trust zones.
type SecretRules struct {
	Work     []string `toml:"work" json:"work,omitempty"`
	Personal []string `toml:"personal" json:"personal,omitempty"`
	Shared   []string `toml:"shared" json:"shared,omitempty"`
}

// FenceConfig configures the Linux execution sandbox (bwrap / Landlock).
type FenceConfig struct {
	Backend      string   `toml:"backend" json:"backend,omitempty"`
	Default      bool     `toml:"default" json:"default"`
	RWCaches     []string `toml:"rw_caches" json:"rw_caches,omitempty"`
	ROPaths      []string `toml:"ro_paths" json:"ro_paths,omitempty"`
	BlockedPaths []string `toml:"blocked_paths" json:"blocked_paths,omitempty"`
	ExtraRW      []string `toml:"extra_rw" json:"extra_rw,omitempty"`
	ExtraRO      []string `toml:"extra_ro" json:"extra_ro,omitempty"`
}

// ContextResult describes how a caller's trust zone was determined.
type ContextResult struct {
	Zone     string `json:"zone"`
	Source   string `json:"source"`
	Path     string `json:"path,omitempty"`
	Remote   string `json:"remote,omitempty"`
	RepoRoot string `json:"repo_root,omitempty"`
}

// SecretAssignment is a secret mapped to its effective trust zone.
type SecretAssignment struct {
	Name   string `json:"name"`
	Zone   string `json:"zone"`
	Source string `json:"source"`
}

// CheckResult is the outcome of checking a secret request against a context.
type CheckResult struct {
	Allowed     bool               `json:"allowed"`
	Enforced    bool               `json:"enforced"`
	Violation   bool               `json:"violation"`
	Kind        string             `json:"kind,omitempty"` // "cross_zone" or "mixed_zone"
	ContextZone string             `json:"context_zone,omitempty"`
	SecretZone  string             `json:"secret_zone,omitempty"` // work, personal, shared, mixed, or ""
	Blocked     []string           `json:"blocked,omitempty"`
	Reason      string             `json:"reason,omitempty"`
	Assigned    []SecretAssignment `json:"assigned,omitempty"`
}

// DefaultPolicy returns a disabled policy for vaults without zones.toml.
func DefaultPolicy() *Policy {
	return &Policy{
		Mode:    ModeOff,
		Context: map[string]ContextRule{},
		Fence:   FenceConfig{Backend: "auto"},
	}
}

// Load parses zones.toml strictly, returning DefaultPolicy when absent.
func Load(file string) (*Policy, error) {
	data, err := os.ReadFile(file)
	if errors.Is(err, fs.ErrNotExist) {
		p := DefaultPolicy()
		p.Source = file
		return p, nil
	}
	if err != nil {
		return nil, err
	}
	var p Policy
	md, err := toml.Decode(string(data), &p)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	if extra := md.Undecoded(); len(extra) > 0 {
		return nil, fmt.Errorf("%s: unknown setting %s", file, extra[0])
	}
	p.Source = file
	p.Exists = true
	if p.Context == nil {
		p.Context = map[string]ContextRule{}
	}
	if p.Mode == "" {
		if hasRules(&p) {
			p.Mode = ModeEnforce
		} else {
			p.Mode = ModeOff
		}
	}
	if p.Fence.Backend == "" {
		p.Fence.Backend = "auto"
	}
	if err := p.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return &p, nil
}

func hasRules(p *Policy) bool {
	return len(p.Context) > 0 || len(p.Secrets.Work) > 0 || len(p.Secrets.Personal) > 0 || len(p.Secrets.Shared) > 0
}

// Validate checks mode, context keys, glob patterns, and fence backend.
func (p *Policy) Validate() error {
	switch p.Mode {
	case ModeEnforce, ModeAudit, ModeOff:
	default:
		return fmt.Errorf("mode is %q, want enforce, audit, or off", p.Mode)
	}
	switch p.Fence.Backend {
	case "auto", "bwrap", "landlock":
	default:
		return fmt.Errorf("fence.backend is %q, want auto, bwrap, or landlock", p.Fence.Backend)
	}
	for k := range p.Context {
		if k != Work && k != Personal {
			return fmt.Errorf("unknown context zone %q, want work or personal", k)
		}
	}
	checkPatterns := func(label string, pats []string) error {
		for _, pat := range pats {
			if _, err := path.Match(pat, ""); err != nil {
				return fmt.Errorf("%s: bad pattern %q", label, pat)
			}
		}
		return nil
	}
	if err := checkPatterns("secrets.work", p.Secrets.Work); err != nil {
		return err
	}
	if err := checkPatterns("secrets.personal", p.Secrets.Personal); err != nil {
		return err
	}
	if err := checkPatterns("secrets.shared", p.Secrets.Shared); err != nil {
		return err
	}
	return nil
}

// SecretZone returns the effective trust zone and rule source for s.
// Explicit metadata takes precedence over pattern rules in zones.toml.
func (p *Policy) SecretZone(s vault.Secret) (string, string) {
	if s.Zone != "" {
		return s.Zone, "metadata"
	}
	if p == nil {
		return Unassigned, "untagged"
	}
	for _, pat := range p.Secrets.Shared {
		if ok, _ := path.Match(pat, s.Name); ok {
			return Shared, "rule:" + pat
		}
	}
	for _, pat := range p.Secrets.Work {
		if ok, _ := path.Match(pat, s.Name); ok {
			return Work, "rule:" + pat
		}
	}
	for _, pat := range p.Secrets.Personal {
		if ok, _ := path.Match(pat, s.Name); ok {
			return Personal, "rule:" + pat
		}
	}
	return Unassigned, "untagged"
}

// ResolveContext determines the trust zone of a caller from cwd, falling back
// to ancestor cwds of pid only when cwd itself is neutral.
func (p *Policy) ResolveContext(cwd string, pid int, home string) ContextResult {
	if p == nil {
		return ContextResult{Source: "neutral", Path: cwd}
	}
	var candidates []struct {
		dir      string
		ancestor bool
	}
	if cwd != "" {
		candidates = append(candidates, struct {
			dir      string
			ancestor bool
		}{dir: cwd, ancestor: false})
	}
	if pid > 0 {
		for _, ac := range procinfo.AncestorCwds(pid) {
			if ac != "" && ac != cwd {
				candidates = append(candidates, struct {
					dir      string
					ancestor bool
				}{dir: ac, ancestor: true})
			}
		}
	}
	for _, cand := range candidates {
		res := p.matchDir(cand.dir, home)
		if res.Zone != "" {
			if cand.ancestor {
				res.Source = "ancestor:" + res.Source
			}
			return res
		}
	}
	return ContextResult{Source: "neutral", Path: cwd}
}

func (p *Policy) matchDir(dir, home string) ContextResult {
	clean := filepath.Clean(dir)
	if abs, err := filepath.Abs(clean); err == nil {
		clean = abs
	}
	// Check explicit path prefixes first (longest match wins).
	var bestZone, bestPath string
	for _, z := range []string{Work, Personal} {
		rule, ok := p.Context[z]
		if !ok {
			continue
		}
		for _, raw := range rule.Paths {
			prefix := filepath.Clean(ExpandHome(raw, home))
			if pathWithin(clean, prefix) && len(prefix) > len(bestPath) {
				bestZone = z
				bestPath = prefix
			}
		}
	}
	if bestZone != "" {
		return ContextResult{Zone: bestZone, Source: "path:" + bestPath, Path: clean}
	}

	// Walk up for a git repo (including worktrees) and inspect remote URLs.
	repoRoot, gitCommon, err := FindGitRepo(clean)
	if err != nil || repoRoot == "" {
		return ContextResult{Source: "neutral", Path: clean}
	}
	remotes := ParseGitConfigRemotes(filepath.Join(gitCommon, "config"))
	for _, z := range []string{Work, Personal} {
		rule, ok := p.Context[z]
		if !ok {
			continue
		}
		for _, remote := range remotes {
			for _, pat := range rule.GitRemotes {
				if MatchRemote(pat, remote) {
					return ContextResult{
						Zone:     z,
						Source:   "remote:" + pat,
						Path:     clean,
						Remote:   remote,
						RepoRoot: repoRoot,
					}
				}
			}
		}
	}
	return ContextResult{Source: "neutral", Path: clean, RepoRoot: repoRoot}
}

// Check verifies whether secrets may be accessed from ctx under policy p.
func (p *Policy) Check(ctx ContextResult, secrets []vault.Secret) CheckResult {
	res := CheckResult{
		Allowed:     true,
		ContextZone: ctx.Zone,
		Assigned:    make([]SecretAssignment, 0, len(secrets)),
	}
	var workNames, personalNames []string
	var sawShared bool
	for _, s := range secrets {
		z, src := p.SecretZone(s)
		res.Assigned = append(res.Assigned, SecretAssignment{Name: s.Name, Zone: z, Source: src})
		switch z {
		case Work:
			workNames = append(workNames, s.Name)
		case Personal:
			personalNames = append(personalNames, s.Name)
		case Shared:
			sawShared = true
		}
	}
	switch {
	case len(workNames) > 0 && len(personalNames) > 0:
		res.SecretZone = "mixed"
	case len(workNames) > 0:
		res.SecretZone = Work
	case len(personalNames) > 0:
		res.SecretZone = Personal
	case sawShared:
		res.SecretZone = Shared
	}

	if p == nil || p.Mode == ModeOff {
		return res
	}

	// Mixed work + personal secrets in one call is always a violation.
	if len(workNames) > 0 && len(personalNames) > 0 {
		blocked := slices.Concat(workNames, personalNames)
		sort.Strings(blocked)
		res.Violation = true
		res.Kind = "mixed_zone"
		res.Blocked = blocked
		res.Reason = fmt.Sprintf("cannot mix work secrets (%s) and personal secrets (%s) in one command",
			strings.Join(workNames, ", "), strings.Join(personalNames, ", "))
	} else if ctx.Zone == Work && len(personalNames) > 0 {
		sort.Strings(personalNames)
		res.Violation = true
		res.Kind = "cross_zone"
		res.Blocked = personalNames
		res.Reason = fmt.Sprintf("work context (%s) cannot access personal secret(s): %s",
			describeCtx(ctx), strings.Join(personalNames, ", "))
	} else if ctx.Zone == Personal && len(workNames) > 0 {
		sort.Strings(workNames)
		res.Violation = true
		res.Kind = "cross_zone"
		res.Blocked = workNames
		res.Reason = fmt.Sprintf("personal context (%s) cannot access work secret(s): %s",
			describeCtx(ctx), strings.Join(workNames, ", "))
	}

	if res.Violation && p.Mode == ModeEnforce {
		res.Allowed = false
		res.Enforced = true
	}
	return res
}

func describeCtx(ctx ContextResult) string {
	if ctx.Remote != "" {
		return ctx.Remote
	}
	if ctx.RepoRoot != "" {
		return ctx.RepoRoot
	}
	if ctx.Path != "" {
		return ctx.Path
	}
	return ctx.Source
}

// RuleCounts reports how many patterns each zone holds.
func (p *Policy) RuleCounts() (work, personal, shared int) {
	if p == nil {
		return 0, 0, 0
	}
	return len(p.Secrets.Work), len(p.Secrets.Personal), len(p.Secrets.Shared)
}

// ExpandHome resolves a leading "~" or "~/" against home.
func ExpandHome(p, home string) string {
	if home == "" {
		return p
	}
	if p == "~" {
		return home
	}
	if strings.HasPrefix(p, "~/") {
		return filepath.Join(home, p[2:])
	}
	return p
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

// FindGitRepo walks up from start to find the enclosing git working tree root
// and its shared git common dir (handling both .git directories and worktree
// .git pointer files).
func FindGitRepo(start string) (repoRoot, gitCommonDir string, err error) {
	dir, err := filepath.Abs(start)
	if err != nil {
		return "", "", err
	}
	for {
		dotGit := filepath.Join(dir, ".git")
		fi, statErr := os.Stat(dotGit)
		if statErr == nil {
			if fi.IsDir() {
				return dir, dotGit, nil
			}
			// Linked worktree: ".git" is a file containing "gitdir: <path>".
			gitDir, parseErr := readGitDirFile(dotGit)
			if parseErr != nil {
				return dir, "", parseErr
			}
			if !filepath.IsAbs(gitDir) {
				gitDir = filepath.Join(dir, gitDir)
			}
			gitDir = filepath.Clean(gitDir)
			common := gitDir
			if b, rerr := os.ReadFile(filepath.Join(gitDir, "commondir")); rerr == nil {
				cd := strings.TrimSpace(string(b))
				if cd != "" {
					if !filepath.IsAbs(cd) {
						cd = filepath.Join(gitDir, cd)
					}
					common = filepath.Clean(cd)
				}
			}
			return dir, common, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", "", nil
		}
		dir = parent
	}
}

func readGitDirFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	line := strings.TrimSpace(string(b))
	rest, ok := strings.CutPrefix(line, "gitdir:")
	if !ok {
		return "", fmt.Errorf("malformed .git file %s", path)
	}
	return strings.TrimSpace(rest), nil
}

// ParseGitConfigRemotes reads remote URLs from a git config file without
// spawning git.
func ParseGitConfigRemotes(cfgPath string) []string {
	f, err := os.Open(cfgPath)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	inRemote := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			sec := strings.TrimSpace(line[1 : len(line)-1])
			inRemote = strings.HasPrefix(strings.ToLower(sec), "remote ")
			continue
		}
		if !inRemote {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(k), "url") {
			u := strings.TrimSpace(v)
			if u != "" {
				out = append(out, u)
			}
		}
	}
	return out
}

// MatchRemote checks whether remote matches pattern case-insensitively.
// Patterns ending in "/**" or "/*" match any subpath under the prefix, and
// bare hosts/prefixes normalize trailing ".git" and scheme variants.
func MatchRemote(pattern, remote string) bool {
	pat := strings.ToLower(strings.TrimSpace(pattern))
	rem := strings.ToLower(strings.TrimSpace(remote))
	if pat == "" || rem == "" {
		return false
	}
	// Strip URL scheme and ssh user prefix for consistent matching when the
	// pattern omits them, while also allowing full scheme patterns.
	normPat := normalizeRemote(pat)
	normRem := normalizeRemote(rem)
	if strings.HasSuffix(normPat, "/**") {
		pfx := strings.TrimSuffix(normPat, "/**")
		return normRem == pfx || strings.HasPrefix(normRem, pfx+"/")
	}
	if strings.HasSuffix(normPat, "/*") {
		pfx := strings.TrimSuffix(normPat, "/*")
		return normRem == pfx || strings.HasPrefix(normRem, pfx+"/")
	}
	if ok, _ := path.Match(normPat, normRem); ok {
		return true
	}
	// Treat a plain prefix like "gitlab.com/digitalturbine" as a subtree match.
	return normRem == normPat || strings.HasPrefix(normRem, normPat+"/")
}

func normalizeRemote(u string) string {
	for _, s := range []string{"https://", "http://", "ssh://git@", "ssh://", "git://"} {
		if strings.HasPrefix(u, s) {
			u = strings.TrimPrefix(u, s)
			break
		}
	}
	if rest, ok := strings.CutPrefix(u, "git@"); ok {
		u = rest
	}
	// Convert SCP-style "host:path" into "host/path".
	if slash := strings.IndexByte(u, '/'); slash < 0 {
		u = strings.Replace(u, ":", "/", 1)
	} else if colon := strings.IndexByte(u, ':'); colon > 0 && colon < slash {
		u = u[:colon] + "/" + u[colon+1:]
	}
	u = strings.TrimSuffix(u, ".git")
	u = strings.TrimSuffix(u, "/")
	return u
}
