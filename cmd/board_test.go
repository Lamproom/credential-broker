package cmd

import (
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Lamproom/credential-broker/internal/audit"
	"github.com/Lamproom/credential-broker/internal/board"
	"github.com/Lamproom/credential-broker/internal/paths"
)

func barOnce(t *testing.T) board.BarOutput {
	t.Helper()
	out, _ := mustRun(t, "bar", "--once")
	var b board.BarOutput
	if err := json.Unmarshal([]byte(out), &b); err != nil {
		t.Fatalf("bar output %q: %v", out, err)
	}
	return b
}

func boardJSON(t *testing.T) board.Snapshot {
	t.Helper()
	out, _ := mustRun(t, "board", "--json")
	var s board.Snapshot
	if err := json.Unmarshal([]byte(out), &s); err != nil {
		t.Fatalf("board --json output %q: %v", out, err)
	}
	return s
}

func TestBarAndBoard(t *testing.T) {
	grantVault(t)
	if b := barOnce(t); b.Class != "quiet" || !strings.Contains(b.Tooltip, "Nothing live") {
		t.Fatalf("quiet bar: %+v", b)
	}
	mustRun(t, "grant", "API_TOKEN", "--for", "1h")
	b := barOnce(t)
	if b.Class != "live" || !strings.HasSuffix(b.Text, " 1") || !strings.Contains(b.Tooltip, "API_TOKEN ends in 59m") {
		t.Fatalf("live bar: %+v", b)
	}

	home := os.Getenv("BROKER_HOME")
	os.WriteFile(filepath.Join(home, "config", "board.toml"), []byte(`
[bar]
glyphs = "unicode"

[[bundle]]
name = "work"
secrets = ["API_*", "DB_PASS"]
key = "w"
`), 0o600)
	s := boardJSON(t)
	if len(s.Grants) != 1 || s.Grants[0].Names[0] != "API_TOKEN" || s.Grants[0].Total != 3600 {
		t.Fatalf("grants: %+v", s.Grants)
	}
	if len(s.Bundles) != 1 || strings.Join(s.Bundles[0].Names, ",") != "API_TOKEN,DB_PASS" || s.Bundles[0].Live {
		t.Fatalf("bundles: %+v", s.Bundles)
	}
	if s.Vault.Total != 3 || s.Vault.Public != 1 {
		t.Fatalf("vault: %+v", s.Vault)
	}
	if b := barOnce(t); !strings.HasPrefix(b.Text, "●") {
		t.Fatalf("unicode glyph: %+v", b)
	}

	mustRun(t, "revoke", "--all")
	if b := barOnce(t); b.Class != "quiet" {
		t.Fatalf("after revoke: %+v", b)
	}

	os.WriteFile(filepath.Join(home, "config", "board.toml"), []byte("[lock]\non_screen_lock = \"sometimes\"\n"), 0o600)
	if b := barOnce(t); b.Class != "error" || !strings.Contains(b.Tooltip, "on_screen_lock") {
		t.Fatalf("bad config: %+v", b)
	}
	if _, stderr, code := runStdin(t, "", "board", "--json"); code == 0 || errorCode(t, stderr) != "usage" {
		t.Fatalf("board --json with a bad config: exit %d, %s", code, stderr)
	}
}

func TestBoardTabFlag(t *testing.T) {
	seedVault(t)
	if _, stderr, code := runStdin(t, "", "board", "--tab", "nope"); code == 0 || errorCode(t, stderr) != "usage" {
		t.Fatalf("board --tab nope: exit %d, %s", code, stderr)
	}
}

func TestRequestShowsOnBoard(t *testing.T) {
	grantVault(t)
	seen := filepath.Join(t.TempDir(), "asks")
	t.Setenv(envAsksSeen, seen)
	useWindow(t, "approve")
	mustRun(t, "request", "API_TOKEN", "--reason", "deploy the dev box")

	b, err := os.ReadFile(seen)
	if err != nil {
		t.Fatal(err)
	}
	var a board.Ask
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(b))), &a); err != nil {
		t.Fatalf("open request file %q: %v", b, err)
	}
	if strings.Join(a.Names, ",") != "API_TOKEN" || a.Reason != "deploy the dev box" || a.Queued || a.PID != os.Getpid() {
		t.Fatalf("open request %+v", a)
	}
	// Gone once the request ended.
	files, _ := os.ReadDir(filepath.Join(os.Getenv("BROKER_HOME"), "run", "asks"))
	if len(files) != 0 {
		t.Fatalf("request file left behind: %v", files)
	}
	s := boardJSON(t)
	if len(s.Asks) != 0 || len(s.Grants) != 1 || s.Grants[0].Reason != "deploy the dev box" {
		t.Fatalf("board after the request: asks %+v grants %+v", s.Asks, s.Grants)
	}
}

func TestBoardActionsRunBroker(t *testing.T) {
	home := initVault(t)
	var ran [][]string
	orig := runSelf
	runSelf = func(args ...string) ([]byte, error) {
		ran = append(ran, args)
		if args[0] == "revoke" {
			return []byte("revoked A_TOKEN\nrevoked B_TOKEN\n"), nil
		}
		return nil, nil
	}
	t.Cleanup(func() { runSelf = orig })
	p, _ := paths.Resolve()
	s := &boardServer{p: p, stderr: io.Discard}

	s.act(boardAction{Action: "revoke", Names: []string{"A_TOKEN"}})
	s.act(boardAction{Action: "revoke_all"})
	s.act(boardAction{Action: "request", Names: []string{"A_TOKEN", "B_TOKEN"}, For: 5400, Reason: "From Signal Box: extend by an hour"})
	s.act(boardAction{Action: "request", Names: []string{"--all"}, For: 60})
	s.act(boardAction{Action: "dismiss", Keys: []string{"2026-11-10T12:04:00Z"}})

	want := []string{
		"revoke A_TOKEN",
		"revoke --all",
		"request A_TOKEN B_TOKEN --for 1h30m --exact --reason From Signal Box: extend by an hour",
	}
	if len(ran) != len(want) {
		t.Fatalf("ran %q", ran)
	}
	for i, w := range want {
		if got := strings.Join(ran[i], " "); got != w {
			t.Errorf("run %d: %q, want %q", i, got, w)
		}
	}
	if d := board.LoadDismissed(filepath.Join(home, "run", "board-dismissed.json")); !d["2026-11-10T12:04:00Z"] {
		t.Errorf("dismissed: %v", d)
	}
}

// fakeBoardWindow puts a stand-in broker-board on PATH that takes a moment
// to load, like WebKit does, and records every line it is sent.
func fakeBoardWindow(t *testing.T) (got string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in broker-board is a shell script")
	}
	dir := t.TempDir()
	got = filepath.Join(dir, "got")
	script := "#!/bin/sh\nsleep 0.3\necho '{\"type\":\"ready\"}'\ncat >> " + got + "\n"
	if err := os.WriteFile(filepath.Join(dir, "broker-board"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return got
}

// The first click after the panel lingered out used to show nothing: the
// old window's hiddenAt let tick retire the new one while it loaded, and
// the server still called the panel open, so the next click closed it.
func TestShowSurvivesLingerWhileLoading(t *testing.T) {
	t.Setenv("BAR_ANCHOR_RUNTIME_DIR", t.TempDir())
	initVault(t)
	got := fakeBoardWindow(t)
	p, _ := paths.Resolve()
	s := &boardServer{p: p, stderr: io.Discard, hiddenAt: time.Now().Add(-time.Hour)}
	t.Cleanup(func() {
		s.mu.Lock()
		if s.childIn != nil {
			_ = s.childIn.Close()
		}
		s.mu.Unlock()
	})

	done := make(chan error, 1)
	go func() { done <- s.show(nil, "") }()
	for {
		s.retire(time.Minute)
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("show: %v", err)
			}
			s.mu.Lock()
			alive, vis := s.childIn != nil, s.visible
			s.mu.Unlock()
			if !alive || !vis {
				t.Fatalf("after show: window alive %v, visible %v", alive, vis)
			}
			for i := 0; i < 100; i++ {
				if b, _ := os.ReadFile(got); strings.Contains(string(b), `"type":"show"`) {
					return
				}
				time.Sleep(20 * time.Millisecond)
			}
			b, _ := os.ReadFile(got)
			t.Fatalf("the window never got show; it got %q", b)
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// A press on the bar icon closes the panel, and the bar then runs its toggle
// for the same click, which must not open it again.
func TestToggleAfterAPressOnTheBar(t *testing.T) {
	t.Setenv("BAR_ANCHOR_RUNTIME_DIR", t.TempDir())
	newServer := func() *boardServer {
		return &boardServer{stderr: io.Discard, visible: true, opening: 3}
	}
	closing := boardAction{Type: "closing", Opening: 3, Bar: true}

	s := newServer()
	s.closing(closing)
	if s.visible || s.hiddenAt.IsZero() {
		t.Fatal("still visible")
	}
	if s.swallowToggle("asks") {
		t.Error("a click asking for another tab does not open it")
	}
	s = newServer()
	s.closing(closing)
	if !s.swallowToggle("") {
		t.Error("the toggle of the same click opens the panel again")
	}
	if s.swallowToggle("") {
		t.Error("a press counts twice")
	}

	s = newServer()
	s.closing(closing)
	s.barPress = time.Now().Add(-sameClick)
	if s.swallowToggle("") {
		t.Error("a later click does nothing")
	}

	s = newServer()
	s.closing(boardAction{Type: "closing", Opening: 3})
	if s.swallowToggle("") {
		t.Error("a press on the desktop counts as the bar's")
	}

	s = newServer()
	s.closing(closing)
	s.toldAt = time.Now()
	if s.swallowToggle("") {
		t.Error("a press that opened another drawer counts")
	}

	// The toggle came first and has closed the panel already.
	s = newServer()
	s.hide()
	s.closing(closing)
	if s.swallowToggle("") {
		t.Error("the next click does nothing")
	}

	// It was shown again before the window said so.
	s = newServer()
	s.opening = 4
	s.closing(closing)
	if !s.visible {
		t.Error("an earlier opening's close hides this one")
	}
}

type nopWriteCloser struct{ writes int }

func (w *nopWriteCloser) Write(p []byte) (int, error) { w.writes++; return len(p), nil }
func (w *nopWriteCloser) Close() error                { return nil }

func TestHideDoesNotResetHiddenAtOrResend(t *testing.T) {
	t.Setenv("BAR_ANCHOR_RUNTIME_DIR", t.TempDir())
	past := time.Now().Add(-5 * time.Minute)
	wc := &nopWriteCloser{}
	s := &boardServer{
		stderr:   io.Discard,
		childIn:  wc,
		visible:  false,
		hiddenAt: past,
		opening:  2,
	}
	s.hide()
	if !s.hiddenAt.Equal(past) || wc.writes != 0 {
		t.Fatalf("hide while already hidden: hiddenAt=%v (want %v) writes=%d", s.hiddenAt, past, wc.writes)
	}

	// readWindow's "hidden" message must not refresh hiddenAt if already hidden.
	pr, pw := io.Pipe()
	go func() {
		_, _ = io.WriteString(pw, "{\"type\":\"hidden\",\"opening\":2}\n")
		_ = pw.Close()
	}()
	ready := make(chan struct{})
	s.readWindow(exec.Command("never-started"), pr, ready)
	<-ready
	if !s.hiddenAt.Equal(past) {
		t.Fatalf("readWindow hidden reset hiddenAt: got %v, want %v", s.hiddenAt, past)
	}
}

func TestLingerCancelledOnReopenAndRetireClearsLogCache(t *testing.T) {
	t.Setenv("BAR_ANCHOR_RUNTIME_DIR", t.TempDir())
	initVault(t)
	p, _ := paths.Resolve()
	clearLogCache()
	if err := audit.Append(p.LogFile(), audit.Entry{TS: time.Now().UTC(), Action: audit.Get, Names: []string{"A"}, OK: true}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := cachedLog(p.LogFile(), time.Now().Add(-time.Hour), nil, false); err != nil {
		t.Fatal(err)
	}
	wc := &nopWriteCloser{}
	s := &boardServer{
		p:        p,
		stderr:   io.Discard,
		child:    exec.Command("never-started"),
		childIn:  wc,
		visible:  false,
		hiddenAt: time.Now().Add(-time.Minute),
	}
	// Schedule a short timer, then reopen (invalidate generation) before it fires.
	s.lingerGen = 1
	gen := s.lingerGen
	s.lingerTimer = time.AfterFunc(40*time.Millisecond, func() { s.retireIf(gen) })
	s.mu.Lock()
	s.visible = true
	s.lingerGen++
	s.lingerTimer.Stop()
	s.lingerTimer = nil
	s.mu.Unlock()
	time.Sleep(80 * time.Millisecond)
	s.mu.Lock()
	stillAlive := s.child != nil
	s.mu.Unlock()
	if !stillAlive {
		t.Fatal("reopened window was retired by stale linger timer")
	}

	// Hide and retire explicitly: clears logCache and child.
	s.hide()
	s.mu.Lock()
	s.hiddenAt = time.Now().Add(-20 * time.Minute)
	s.mu.Unlock()
	s.retire(10 * time.Minute)
	s.retire(10 * time.Minute) // idempotent

	logCache.Lock()
	cleared := logCache.file == "" && len(logCache.entries) == 0 && logCache.olderLast == nil
	logCache.Unlock()
	if !cleared {
		t.Fatal("retire did not clear logCache")
	}
	if s.child != nil || s.childIn != nil {
		t.Fatal("retire did not clear child")
	}
}

func TestCachedLogWindowAndBackfill(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "log.jsonl")
	now := time.Now().UTC()

	// Entry 40d ago (exec), 30h ago (grant of OLD_GRANT), 10m ago (exec).
	if err := audit.Append(file, audit.Entry{TS: now.Add(-40 * 24 * time.Hour), Action: audit.Exec, Names: []string{"ANCIENT"}, OK: true}); err != nil {
		t.Fatal(err)
	}
	if err := audit.Append(file, audit.Entry{TS: now.Add(-30 * time.Hour), Action: audit.Grant, Names: []string{"OLD_GRANT"}, For: "48h", OK: true}); err != nil {
		t.Fatal(err)
	}
	if err := audit.Append(file, audit.Entry{TS: now.Add(-10 * time.Minute), Action: audit.Exec, Names: []string{"RECENT"}, OK: true}); err != nil {
		t.Fatal(err)
	}
	clearLogCache()
	t.Cleanup(clearLogCache)

	// Bar window (24h) without live grants drops the 30h grant.
	got, _, err := cachedLog(file, now.Add(-24*time.Hour), nil, false)
	if err != nil || len(got) != 1 || got[0].Names[0] != "RECENT" {
		t.Fatalf("bar window: %+v err=%v", got, err)
	}

	// Bar window with live OLD_GRANT backfills back to the 30h grant, once
	// its line has had time to be written.
	if got, _, err = cachedLog(file, now.Add(-24*time.Hour), []string{"OLD_GRANT"}, false); err != nil || len(got) != 1 {
		t.Fatalf("a grant just seen read the whole log: %+v err=%v", got, err)
	}
	logCache.missingSince["OLD_GRANT"] = time.Now().Add(-grantLineWait)
	got, _, err = cachedLog(file, now.Add(-24*time.Hour), []string{"OLD_GRANT"}, false)
	if err != nil || len(got) != 2 || got[0].Names[0] != "OLD_GRANT" || got[1].Names[0] != "RECENT" {
		t.Fatalf("bar backfill: %+v err=%v", got, err)
	}

	// Board 30d window keeps 30h + 10m and records 40d exec in olderLast.
	got, older, err := cachedLog(file, now.Add(-30*24*time.Hour), nil, true)
	if err != nil || len(got) != 2 || older["ANCIENT"].IsZero() {
		t.Fatalf("board window: entries=%d older=%v err=%v", len(got), older, err)
	}
	// A subsequent bar call (wantOlderLast=false) must keep folding pruned
	// execs into olderLast while hasOlderLast remains true: ANCIENT2 hits
	// tailLogLocked (before windowStart) and RECENT hits pruneLogLocked.
	if err := audit.Append(file, audit.Entry{TS: now.Add(-45 * 24 * time.Hour), Action: audit.Exec, Names: []string{"ANCIENT2"}, OK: true}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := cachedLog(file, now, nil, false); err != nil {
		t.Fatalf("bar after board: %v", err)
	}
	logCache.Lock()
	foldedBoth := !logCache.olderLast["ANCIENT2"].IsZero() && !logCache.olderLast["RECENT"].IsZero()
	hasOlder := logCache.hasOlderLast
	logCache.Unlock()
	if !foldedBoth || !hasOlder {
		t.Fatalf("bar after board failed to fold into olderLast: foldedBoth=%v hasOlder=%v", foldedBoth, hasOlder)
	}
	// Restore board 30d window with OLD_GRANT for the append assertion below.
	got, older, err = cachedLog(file, now.Add(-30*24*time.Hour), []string{"OLD_GRANT"}, true)
	if err != nil || len(got) != 2 || older["ANCIENT"].IsZero() || older["ANCIENT2"].IsZero() {
		t.Fatalf("board after bar: entries=%d older=%v err=%v", len(got), older, err)
	}
	if err := audit.Append(file, audit.Entry{TS: now.Add(-1 * time.Minute), Action: audit.Exec, Names: []string{"APPENDED"}, OK: true}); err != nil {
		t.Fatal(err)
	}
	got, older, err = cachedLog(file, now.Add(-30*24*time.Hour), nil, true)
	if err != nil || len(got) != 3 || got[2].Names[0] != "APPENDED" || older["ANCIENT"].IsZero() {
		t.Fatalf("incremental append: entries=%+v older=%v err=%v", got, older, err)
	}

	// Replace file completely: cache resets.
	repl := filepath.Join(dir, "repl.jsonl")
	if err := audit.Append(repl, audit.Entry{TS: now, Action: audit.Exec, Names: []string{"REPLACED"}, OK: true}); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(repl, file); err != nil {
		t.Fatal(err)
	}
	got, older, err = cachedLog(file, now.Add(-30*24*time.Hour), nil, true)
	if err != nil || len(got) != 1 || got[0].Names[0] != "REPLACED" || len(older) != 0 {
		t.Fatalf("replaced: entries=%+v older=%v err=%v", got, older, err)
	}
}

func TestBarLampMatchesSnapshot(t *testing.T) {
	grantVault(t)
	clearLogCache()
	t.Cleanup(clearLogCache)
	p, _ := paths.Resolve()
	check := func(label string) {
		t.Helper()
		snap, _, err := boardSnapshot(p)
		if err != nil {
			t.Fatalf("%s snapshot: %v", label, err)
		}
		lamp, _, err := barLamp(p)
		if err != nil {
			t.Fatalf("%s barLamp: %v", label, err)
		}
		if lamp.Level != snap.Lamp.Level || lamp.Count != snap.Lamp.Count || lamp.Tooltip != snap.Lamp.Tooltip {
			t.Fatalf("%s mismatch: lamp=%+v snap=%+v", label, lamp, snap.Lamp)
		}
	}
	check("quiet")
	mustRun(t, "grant", "API_TOKEN", "DB_PASS", "--for", "1h")
	check("live")
	home := os.Getenv("BROKER_HOME")
	if err := os.WriteFile(filepath.Join(home, "config", "board.toml"), []byte("[[bundle]]\nname = \"open\"\nsecrets = [\"*\"]\nalarm = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	check("alarm-open")
	mustRun(t, "revoke", "--all")
	check("after-revoke")
}

func TestBarAndBoardNoVault(t *testing.T) {
	t.Setenv("BROKER_HOME", t.TempDir())
	clearLogCache()
	t.Cleanup(clearLogCache)
	b := barOnce(t)
	if b.Class != "quiet" || !strings.Contains(b.Tooltip, "broker init") {
		t.Fatalf("no-vault bar: %+v", b)
	}
	s := boardJSON(t)
	if !s.NoVault || s.Lamp.Level != "quiet" {
		t.Fatalf("no-vault board: %+v", s)
	}
	if s.Grants == nil || s.Asks == nil || s.Missed == nil || s.Bundles == nil || s.Register.Strip == nil || s.Register.Episodes == nil || s.Vault.Rows == nil {
		t.Fatalf("no-vault board has nil slice: %+v", s)
	}
}

// A typo in board.toml, or a grant approved on the phone while the screen
// was locked, used to defeat on_screen_lock = "revoke".
func TestLockWatch(t *testing.T) {
	locked, revoked := false, 0
	w := lockWatch{
		locked: func([]string) bool { return locked },
		revoke: func() error { revoked++; return nil },
	}
	now := time.Now()
	step := func(live bool, want int, what string) {
		t.Helper()
		now = now.Add(time.Second)
		if w.step(now, live); revoked != want {
			t.Fatalf("%s: revoked %d times, want %d", what, revoked, want)
		}
	}
	step(true, 0, "no settings read yet")
	w.cfg = &board.LockConfig{OnScreenLock: "revoke"}
	step(true, 0, "unlocked")
	locked = true
	step(true, 1, "locked")
	step(false, 1, "nothing left")
	step(true, 1, "granted while locked")
	locked = false
	step(true, 1, "unlocked again")
	locked = true
	step(true, 2, "locked again")
}

// A window whose page never loads used to hold every later click.
func TestShowGivesUpOnAWindowThatNeverLoads(t *testing.T) {
	t.Setenv("BAR_ANCHOR_RUNTIME_DIR", t.TempDir())
	initVault(t)
	fakeBoardWindow(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "broker-board"), []byte("#!/bin/sh\nexec sleep 60\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	good := os.Getenv("PATH")
	t.Setenv("PATH", dir+string(os.PathListSeparator)+good)
	orig := loadTimeout
	loadTimeout = 200 * time.Millisecond
	t.Cleanup(func() { loadTimeout = orig })
	p, _ := paths.Resolve()
	s := &boardServer{p: p, stderr: io.Discard}
	if err := s.show(nil, ""); err == nil {
		t.Fatal("show succeeded with no page")
	}
	loadTimeout = 5 * time.Second
	t.Setenv("PATH", good)
	if err := s.show(nil, ""); err != nil {
		t.Fatalf("the next click: %v", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.childIn.Close()
}

// The server used to outlive its window for good, so an upgrade never
// reached it. It waits for work in hand: a request takes minutes.
func TestServerExitsOnceItsWindowLingeredOut(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the panel runs on Linux")
	}
	t.Setenv("BAR_ANCHOR_RUNTIME_DIR", t.TempDir())
	initVault(t)
	p, _ := paths.Resolve()
	s := &boardServer{p: p, stderr: io.Discard}
	ended := make(chan error, 1)
	go func() { ended <- s.serve() }()
	for i := 0; ; i++ {
		if _, err := boardCall(p.BoardSocket(), boardRequest{Cmd: "ping"}); err == nil {
			break
		} else if i > 200 {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !s.begin() {
		t.Fatal("no work taken")
	}
	s.mu.Lock()
	s.child, s.childIn, s.hiddenAt = exec.Command("never-started"), &nopWriteCloser{}, time.Now().Add(-time.Hour)
	s.mu.Unlock()
	s.retire(time.Minute)
	select {
	case <-ended:
		t.Fatal("exited with work in hand")
	case <-time.After(100 * time.Millisecond):
	}
	s.done()
	select {
	case err := <-ended:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("still running")
	}
}
