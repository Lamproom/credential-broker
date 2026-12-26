package cmd

import (
	"errors"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/Lamproom/credential-broker/internal/keyring"
	"github.com/Lamproom/credential-broker/internal/keyring/keyringtest"
	"github.com/Lamproom/credential-broker/internal/paths"
)

// TestGrantd runs the real grant agent the way macOS does: started by the
// first grant, detached, serving this BROKER_HOME's socket.
func TestGrantd(t *testing.T) {
	t.Setenv("BROKER_HOME", t.TempDir())
	p, err := paths.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	c := &keyring.Client{Socket: p.GrantSocket(), Start: keyring.StartAgent}
	if _, err := c.Read("API_TOKEN"); !errors.Is(err, keyring.ErrNotGranted) {
		t.Fatalf("Read before any agent: %v", err)
	}
	if _, err := os.Stat(p.GrantSocket()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a read started an agent")
	}
	if _, err := c.Add("API_TOKEN", []byte("token-value"), "", time.Minute); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Revoke("API_TOKEN") })
	if v, err := c.Read("API_TOKEN"); err != nil || string(v) != "token-value" {
		t.Fatalf("Read = %q, %v", v, err)
	}
	if fi, err := os.Stat(p.GrantSocket()); err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0) {
		t.Fatalf("socket %v, %v; want it private", fi, err)
	}

	// A second agent finds the first serving and leaves.
	if err := keyring.StartAgent(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if v, err := c.Read("API_TOKEN"); err != nil || string(v) != "token-value" {
		t.Fatalf("Read after a second start = %q, %v", v, err)
	}
}

func TestGrantdMatch(t *testing.T) {
	keyringtest.Require(t)
	t.Setenv("BROKER_HOME", t.TempDir())
	p, err := paths.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	c := &keyring.Client{Socket: p.GrantSocket(), Start: keyring.StartAgent}
	if _, err := c.Add("DB_PASS", []byte("MyP4ss0rd_rn|1"), "v1", time.Minute); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Revoke("DB_PASS") })
	info, err := c.DigestKey()
	if err != nil {
		t.Fatal(err)
	}
	if !info.Live || info.MinLen != keyring.MatchMinLen || info.Fold != keyring.MatchFoldVersion {
		t.Fatalf("DigestKey = %+v", info)
	}
	hit, ok := keyring.MatchDigest(info.Key, []byte("MyP4ssOrd_m1l"))
	if !ok {
		t.Fatal("expected digest for folded OCR word")
	}
	miss, ok := keyring.MatchDigest(info.Key, []byte("not_a_secret"))
	if !ok {
		t.Fatal("expected digest for non-matching word")
	}
	// One-shot caller omitting key_id (Lineside's flow).
	matches, err := c.MatchDigests("", []string{miss, hit})
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 1 || matches[0].Index != 1 || len(matches[0].Names) != 1 || matches[0].Names[0] != "DB_PASS" {
		t.Fatalf("MatchDigests(empty key_id) = %+v", matches)
	}
	// Caching caller supplying key_id.
	matches, err = c.MatchDigests(info.KeyID, []string{miss, hit})
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 1 || matches[0].Index != 1 || len(matches[0].Names) != 1 || matches[0].Names[0] != "DB_PASS" {
		t.Fatalf("MatchDigests(key_id) = %+v", matches)
	}
	if _, err := c.Revoke("DB_PASS"); err != nil {
		t.Fatal(err)
	}
	if matches, err := c.MatchDigests(info.KeyID, []string{hit}); err != nil || len(matches) != 0 {
		t.Fatalf("MatchDigests after revoke = %+v, %v", matches, err)
	}
}
