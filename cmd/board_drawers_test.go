package cmd

import (
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestDrawerOpenedHidesTheOthers(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the drawers are Linux layer-shell panels; Windows reports a refused socket differently")
	}
	// Unix socket paths have a short limit; t.TempDir() can be too long.
	dir, err := os.MkdirTemp("", "drawers")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)

	hidden := make(chan string, 4)
	for _, name := range []string{"broker-board", "tannoy", "roundhouse"} {
		name := name
		stop, err := listenDrawers(dir, name, func() { hidden <- name })
		if err != nil {
			t.Fatal(err)
		}
		defer stop()
	}
	// A socket left by a process that is gone.
	dead := filepath.Join(dir, "tablet.sock")
	ln, err := net.Listen("unix", dead)
	if err != nil {
		t.Fatal(err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	ln.Close()

	at := markDrawer(dir, "broker-board")
	if got := tellDrawers(dir, "broker-board", at); got != 2 {
		t.Fatalf("told %d drawers, want 2", got)
	}
	seen := map[string]bool{}
	for len(seen) < 2 {
		select {
		case n := <-hidden:
			seen[n] = true
		case <-time.After(time.Second):
			t.Fatalf("only %v hid", seen)
		}
	}
	if seen["broker-board"] {
		t.Fatal("Signal Box hid itself")
	}
	if _, err := os.Stat(dead); !os.IsNotExist(err) {
		t.Fatal("the dead socket was not removed")
	}
	if _, err := listenDrawers(dir, "tannoy", func() {}); err == nil {
		t.Fatal("a second tannoy listener was allowed")
	}
}

func TestDrawerStartingIsLeftAlone(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the drawers are Linux layer-shell panels")
	}
	dir, err := os.MkdirTemp("", "drawers")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "tablet.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	ln.Close()
	lock, err := lockDrawer(filepath.Join(dir, "tablet.lock"))
	if err != nil || lock == nil {
		t.Fatalf("no lock: %v", err)
	}
	tellDrawers(dir, "broker-board", 1)
	if _, err := os.Stat(path); err != nil {
		t.Fatal("a drawer that holds its lock lost its socket")
	}
	if _, err := listenDrawers(dir, "tablet", func() {}); err == nil {
		t.Fatal("a second tablet listener was allowed")
	}
	lock.Close()
	stop, err := listenDrawers(dir, "tablet", func() {})
	if err != nil {
		t.Fatal(err)
	}
	stop()
}

func TestDrawerOpenedLastStays(t *testing.T) {
	const own = int64(1_000_000_000_000)
	for _, c := range []struct {
		lines []string
		own   int64
		want  bool
	}{
		{[]string{"hide", ""}, own, true},
		{[]string{"hide", "opened 1000000000001"}, own, true},
		{[]string{"hide", "opened 999999999999"}, own, false},
		{[]string{"hide", "opened 999999999999"}, 0, true},
		{[]string{"hide", "opened 1"}, own, true},
		{[]string{"hide", "opened soon"}, own, true},
		{[]string{"show", ""}, 0, false},
		{[]string{"", ""}, 0, false},
	} {
		if got := drawerHides(c.lines, c.own); got != c.want {
			t.Errorf("%q at %d: %v", c.lines, c.own, got)
		}
	}
}

func TestDrawersDirForDevelopment(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", "/run/user/1")
	t.Setenv("BAR_ANCHOR_RUNTIME_DIR", "")
	if got, want := drawersDir(), filepath.Join("/run/user/1", "bar-anchor", "drawers"); got != want {
		t.Errorf("%s, want %s", got, want)
	}
	t.Setenv("BAR_ANCHOR_RUNTIME_DIR", "/tmp/dev")
	if got, want := drawersDir(), filepath.Join("/tmp/dev", "drawers"); got != want {
		t.Errorf("%s, want %s", got, want)
	}
}

func TestDrawerActiveFastPathAndFallback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the drawers are Linux layer-shell panels")
	}
	dir, err := os.MkdirTemp("", "drawers")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)

	hidden := make(chan string, 4)
	drain := func() []string {
		var got []string
		deadline := time.After(150 * time.Millisecond)
		for {
			select {
			case n := <-hidden:
				got = append(got, n)
			case <-deadline:
				return got
			}
		}
	}
	for _, name := range []string{"broker-board", "tannoy", "roundhouse"} {
		name := name
		stop, err := listenDrawers(dir, name, func() { hidden <- name })
		if err != nil {
			t.Fatal(err)
		}
		defer stop()
	}

	// Fast path: only the recorded active drawer is notified.
	setActiveDrawer(dir, "tannoy")
	if got := readActiveDrawer(dir); got != "tannoy" {
		t.Fatalf("readActiveDrawer = %q, want tannoy", got)
	}
	// clearActiveDrawer leaves another drawer's marker alone.
	clearActiveDrawer(dir, "broker-board")
	if got := readActiveDrawer(dir); got != "tannoy" {
		t.Fatalf("clearActiveDrawer removed wrong owner: %q", got)
	}
	at := markDrawer(dir, "broker-board")
	if got := tellDrawers(dir, "broker-board", at); got != 1 {
		t.Fatalf("fast path told %d drawers, want 1", got)
	}
	if seen := drain(); len(seen) != 1 || seen[0] != "tannoy" {
		t.Fatalf("fast path hid %v, want [tannoy]", seen)
	}

	// Clear active removes it when equal to owner.
	clearActiveDrawer(dir, "tannoy")
	if got := readActiveDrawer(dir); got != "" {
		t.Fatalf("active remained %q after owner clear", got)
	}

	// Fallback: stale/dead active marker falls back to full broadcast and cleans dead socket.
	dead := filepath.Join(dir, "tablet.sock")
	ln, err := net.Listen("unix", dead)
	if err != nil {
		t.Fatal(err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	ln.Close()
	setActiveDrawer(dir, "tablet")
	if got := tellDrawers(dir, "broker-board", at); got != 2 {
		t.Fatalf("stale active fallback told %d drawers, want 2", got)
	}
	if _, err := os.Stat(dead); !os.IsNotExist(err) {
		t.Fatal("dead active socket was not removed")
	}
	if seen := drain(); len(seen) != 2 {
		t.Fatalf("stale active fallback hid %v, want 2 drawers", seen)
	}

	// Fallback: invalid or self active name falls back to full broadcast.
	for _, bad := range []string{"broker-board", "../escape", "missing"} {
		if bad == "../escape" {
			_ = os.WriteFile(activeDrawerPath(dir), []byte(bad), 0o600)
		} else {
			setActiveDrawer(dir, bad)
		}
		if got := tellDrawers(dir, "broker-board", at); got != 2 {
			t.Fatalf("fallback for active=%q told %d drawers, want 2", bad, got)
		}
		_ = drain()
	}

	// claimActiveDrawer and clearActiveDrawer serialize on active.lock.
	lockPath := filepath.Join(dir, drawerActiveLockFile)
	lock, err := lockActiveDrawer(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	setActiveDrawer(dir, "tannoy")
	claimed := make(chan string, 1)
	go func() {
		_, prev := claimActiveDrawer(dir, "broker-board")
		claimed <- prev
	}()
	select {
	case prev := <-claimed:
		lock.Close()
		t.Fatalf("claimActiveDrawer did not wait for active.lock (prev=%q)", prev)
	case <-time.After(50 * time.Millisecond):
	}
	setActiveDrawer(dir, "roundhouse")
	lock.Close()
	select {
	case prev := <-claimed:
		if prev != "roundhouse" {
			t.Fatalf("claimActiveDrawer prev = %q, want roundhouse", prev)
		}
	case <-time.After(time.Second):
		t.Fatal("claimActiveDrawer did not resume after active.lock release")
	}
	if got := readActiveDrawer(dir); got != "broker-board" {
		t.Fatalf("active after claim = %q, want broker-board", got)
	}

	// clearActiveDrawer waits on active.lock and leaves a newer owner intact.
	lock, err = lockActiveDrawer(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	cleared := make(chan struct{}, 1)
	go func() {
		clearActiveDrawer(dir, "broker-board")
		cleared <- struct{}{}
	}()
	select {
	case <-cleared:
		lock.Close()
		t.Fatal("clearActiveDrawer did not wait for active.lock")
	case <-time.After(50 * time.Millisecond):
	}
	setActiveDrawer(dir, "tannoy")
	lock.Close()
	select {
	case <-cleared:
	case <-time.After(time.Second):
		t.Fatal("clearActiveDrawer did not resume after active.lock release")
	}
	if got := readActiveDrawer(dir); got != "tannoy" {
		t.Fatalf("clearActiveDrawer clobbered newer owner: got %q, want tannoy", got)
	}
	clearActiveDrawer(dir, "tannoy")
	if got := readActiveDrawer(dir); got != "" {
		t.Fatalf("active remained %q after owner clear", got)
	}
	if _, err := os.Stat(lockPath); err != nil {
		t.Fatalf("active.lock was removed: %v", err)
	}

	for _, bad := range []string{"", ".", "..", "active", "active.lock", " a ", "a/b", "a\\b", "a\x00b", "a\nb"} {
		if validDrawerName(bad) {
			t.Fatalf("validDrawerName(%q) = true, want false", bad)
		}
		if _, err := listenDrawers(dir, bad, func() {}); err == nil {
			t.Fatalf("listenDrawers(%q) succeeded, want error", bad)
		}
	}
}
