package fence

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Lamproom/credential-broker/internal/zone"
)

func TestBuildPlanRejectsBlockedOverlap(t *testing.T) {
	home := t.TempDir()
	repo := filepath.Join(home, "Sites", "myrepo")
	secretDir := filepath.Join(home, "Sites", "notes", "personal")
	if err := os.MkdirAll(repo, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(secretDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	_, err := BuildPlan(Options{
		Cwd:     repo,
		Home:    home,
		Backend: "bwrap",
		ExtraRW: []string{secretDir},
	})
	if err == nil || !strings.Contains(err.Error(), "fence_blocked") {
		t.Fatalf("expected fence_blocked for blocked extra RW, got %v", err)
	}
	_, err = BuildPlan(Options{
		Cwd:     home,
		Home:    home,
		Backend: "bwrap",
	})
	if err == nil || !strings.Contains(err.Error(), "fence_blocked") {
		t.Fatalf("expected fence_blocked for home root, got %v", err)
	}
}

func TestBwrapSandboxIsolation(t *testing.T) {
	cap := Probe()
	if !cap.Bwrap {
		t.Skip("bwrap not installed")
	}
	home := t.TempDir()
	repo := filepath.Join(home, "Sites", "active")
	sibling := filepath.Join(home, "Sites", "other")
	notesPersonal := filepath.Join(home, "Sites", "notes", "personal")
	creds := filepath.Join(home, ".claude", ".credentials.json")
	gitCreds := filepath.Join(home, ".git-credentials")
	for _, d := range []string{filepath.Join(repo, ".git"), sibling, notesPersonal, filepath.Dir(creds)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(filepath.Join(repo, "ok.txt"), []byte("hello"), 0o600)
	os.WriteFile(filepath.Join(sibling, "secret.txt"), []byte("nope"), 0o600)
	os.WriteFile(filepath.Join(notesPersonal, "diary.md"), []byte("private"), 0o600)
	os.WriteFile(creds, []byte("{}"), 0o600)
	os.WriteFile(gitCreds, []byte("https://x"), 0o600)

	pol := zone.DefaultPolicy()
	plan, err := BuildPlan(Options{
		Cwd:     repo,
		Home:    home,
		Backend: "bwrap",
		Policy:  pol,
	})
	if err != nil {
		t.Fatal(err)
	}
	script := `
set -e
test "$(cat ok.txt)" = "hello"
echo "wrote" > out.txt
test ! -e "$1"
test ! -e "$2"
test ! -e "$3"
test ! -e "$4"
`
	cmd, cleanup, err := Command(plan, []string{"sh", "-c", script, "sh",
		filepath.Join(sibling, "secret.txt"),
		filepath.Join(notesPersonal, "diary.md"),
		creds,
		gitCreds,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("bwrap sandbox test failed: %v stderr=%s", err, stderr.String())
	}
	if b, err := os.ReadFile(filepath.Join(repo, "out.txt")); err != nil || strings.TrimSpace(string(b)) != "wrote" {
		t.Fatalf("expected repo write, got %q %v", b, err)
	}
}

func TestLandlockSandboxIsolation(t *testing.T) {
	cap := Probe()
	if !cap.Landlock {
		t.Skip("landlock unavailable")
	}
	if os.Getenv("BROKER_TEST_LANDLOCK_HELPER") == "1" {
		if err := ApplyLandlockFromFD(3); err != nil {
			os.Stderr.WriteString(err.Error() + "\n")
			os.Exit(2)
		}
		return
	}
	home := t.TempDir()
	repo := filepath.Join(home, "Sites", "active")
	sibling := filepath.Join(home, "Sites", "other")
	creds := filepath.Join(home, ".claude", ".credentials.json")
	for _, d := range []string{filepath.Join(repo, ".git"), sibling, filepath.Dir(creds)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(filepath.Join(repo, "ok.txt"), []byte("hello"), 0o600)
	os.WriteFile(filepath.Join(sibling, "secret.txt"), []byte("nope"), 0o600)
	os.WriteFile(creds, []byte("{}"), 0o600)

	plan, err := BuildPlan(Options{
		Cwd:     repo,
		Home:    home,
		Backend: "landlock",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Run ApplyLandlockFromFD via this test binary helper so we test the exact syscall path.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	// Reuse JSON format via Command? Simpler: write inline JSON matching ApplyLandlockFromFD.
	script := `set -e
test "$(cat ok.txt)" = "hello"
echo "ll" > out.txt
! cat "$1" 2>/dev/null
! cat "$2" 2>/dev/null
`
	payload := `{"plan":{` +
		`"backend":"landlock","repo_root":` + q(plan.RepoRoot) +
		`,"cwd":` + q(plan.Cwd) +
		`,"home":` + q(plan.Home) +
		`,"rw_paths":[` + q(plan.RepoRoot) + `]` +
		`,"ro_paths":[],"blocked":[]},` +
		`"argv":["sh","-c",` + q(script) + `,"sh",` + q(filepath.Join(sibling, "secret.txt")) + `,` + q(creds) + `]}`
	w.WriteString(payload)
	w.Close()

	cmd := exec.Command(os.Args[0], "-test.run=TestLandlockSandboxIsolation")
	cmd.Dir = repo
	cmd.Env = append(os.Environ(), "BROKER_TEST_LANDLOCK_HELPER=1")
	cmd.ExtraFiles = []*os.File{r}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err = cmd.Run()
	r.Close()
	if err != nil {
		t.Fatalf("landlock test failed: %v stderr=%s", err, stderr.String())
	}
	if b, err := os.ReadFile(filepath.Join(repo, "out.txt")); err != nil || strings.TrimSpace(string(b)) != "ll" {
		t.Fatalf("expected repo write, got %q %v", b, err)
	}
}

func q(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return `"` + s + `"`
}
