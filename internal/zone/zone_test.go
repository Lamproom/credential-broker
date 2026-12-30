package zone

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Lamproom/credential-broker/internal/vault"
)

func TestPolicySecretZoneAndCheck(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "zones.toml")
	err := os.WriteFile(file, []byte(`
mode = "enforce"

[context.work]
paths = ["~/work-notes"]
git_remotes = ["gitlab.com/digitalturbine/**"]
git_email = "nate@digitalturbine.com"
chrome_profile = "Profile 1"

[context.personal]
paths = ["~/personal-notes"]
git_remotes = ["github.com/lamproom/**"]
git_email = "nate@theoestudio.com"
chrome_profile = "Profile 3"

[secrets]
work = ["JIRA_*", "FASTLY_*", "GL_TOKEN"]
personal = ["NAS_ROOT_SSH_KEY", "DISCORD_*"]
shared = ["FIGMA_TOKEN"]
`), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	p, err := Load(file)
	if err != nil {
		t.Fatal(err)
	}

	// Metadata overrides glob rule.
	if z, src := p.SecretZone(vault.Secret{Name: "JIRA_API_TOKEN", Zone: Personal}); z != Personal || src != "metadata" {
		t.Fatalf("metadata override: got %q %q", z, src)
	}
	if z, src := p.SecretZone(vault.Secret{Name: "FASTLY_API_TOKEN"}); z != Work || !strings.HasPrefix(src, "rule:") {
		t.Fatalf("work glob: got %q %q", z, src)
	}
	if z, _ := p.SecretZone(vault.Secret{Name: "FIGMA_TOKEN"}); z != Shared {
		t.Fatalf("shared glob: got %q", z)
	}

	// Work context requesting personal secret is blocked.
	workCtx := ContextResult{Zone: Work, Source: "remote:gitlab.com/digitalturbine/**", Remote: "https://gitlab.com/digitalturbine/app.git"}
	res := p.Check(workCtx, []vault.Secret{{Name: "NAS_ROOT_SSH_KEY"}})
	if res.Allowed || !res.Enforced || res.Kind != "cross_zone" || strings.Join(res.Blocked, ",") != "NAS_ROOT_SSH_KEY" {
		t.Fatalf("work->personal: got %+v", res)
	}

	// Personal context requesting work secret is blocked.
	persCtx := ContextResult{Zone: Personal, Source: "remote:github.com/lamproom/**"}
	res = p.Check(persCtx, []vault.Secret{{Name: "GL_TOKEN"}})
	if res.Allowed || !res.Enforced || res.Kind != "cross_zone" {
		t.Fatalf("personal->work: got %+v", res)
	}

	// Mixed secrets blocked even from neutral context.
	neutral := ContextResult{Source: "neutral"}
	res = p.Check(neutral, []vault.Secret{{Name: "JIRA_API_TOKEN"}, {Name: "DISCORD_MEDIA_WEBHOOK"}})
	if res.Allowed || !res.Enforced || res.Kind != "mixed_zone" || res.SecretZone != "mixed" {
		t.Fatalf("mixed: got %+v", res)
	}

	// Shared and matching zone secrets allowed.
	if res = p.Check(workCtx, []vault.Secret{{Name: "JIRA_API_TOKEN"}, {Name: "FIGMA_TOKEN"}}); !res.Allowed || res.Violation {
		t.Fatalf("work+shared allowed: got %+v", res)
	}

	// Audit mode allows but flags Violation.
	p.Mode = ModeAudit
	res = p.Check(workCtx, []vault.Secret{{Name: "NAS_ROOT_SSH_KEY"}})
	if !res.Allowed || res.Enforced || !res.Violation {
		t.Fatalf("audit mode: got %+v", res)
	}
}

func TestResolveContextWorktreeAndGitHygiene(t *testing.T) {
	home := t.TempDir()
	sites := filepath.Join(home, "Sites")
	mainRepo := filepath.Join(sites, "LaunchPad")
	wtRepo := filepath.Join(sites, "LaunchPad-wt")
	wtGit := filepath.Join(mainRepo, ".git", "worktrees", "wt")
	if err := os.MkdirAll(wtGit, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(wtRepo, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := "[remote \"origin\"]\n\turl = https://gitlab.com/digitalturbine/appmedia/ignite/client/LaunchPad.git\n"
	if err := os.WriteFile(filepath.Join(mainRepo, ".git", "config"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wtGit, "commondir"), []byte("../..\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wtRepo, ".git"), []byte("gitdir: "+wtGit+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	p := DefaultPolicy()
	p.Mode = ModeEnforce
	p.Context[Work] = ContextRule{GitRemotes: []string{"gitlab.com/digitalturbine/**"}}
	ctx := p.ResolveContext(wtRepo, 0, home)
	if ctx.Zone != Work || ctx.RepoRoot != wtRepo {
		t.Fatalf("worktree context: got %+v", ctx)
	}

	// Dirty git hygiene: global email leaks into work repo + helper = store + .git-credentials.
	os.WriteFile(filepath.Join(home, ".git-credentials"), []byte("x"), 0o600)
	os.WriteFile(filepath.Join(home, ".gitconfig"), []byte("[user]\n\temail = me@personal.example\n[credential]\n\thelper = store\n"), 0o600)
	h := InspectGitHygiene(home, sites)
	if h.OK || !h.GitCredentialsFile || !h.StoreHelper || len(h.LeakedRepos) == 0 {
		t.Fatalf("dirty hygiene: got %+v", h)
	}

	// Clean git hygiene with includeIf and removed credentials file.
	os.Remove(filepath.Join(home, ".git-credentials"))
	os.WriteFile(filepath.Join(home, ".gitconfig-work"), []byte("[user]\n\temail = nate@digitalturbine.com\n"), 0o600)
	os.WriteFile(filepath.Join(home, ".gitconfig"), []byte("[user]\n\temail = me@personal.example\n[includeIf \"hasconfig:remote.*.url:https://gitlab.com/digitalturbine/**\"]\n\tpath = ~/.gitconfig-work\n"), 0o600)
	h = InspectGitHygiene(home, sites)
	if !h.OK || h.WorkRepos < 1 || len(h.LeakedRepos) != 0 {
		t.Fatalf("clean hygiene: got %+v", h)
	}
}
