package cmd

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/Lamproom/credential-broker/internal/board"
	"github.com/Lamproom/credential-broker/internal/paths"
)

func newBoardServeCmd() *cobra.Command {
	return &cobra.Command{
		Use:    "serve",
		Short:  "Run the Signal Box panel (started by broker board)",
		Hidden: true,
		Args:   usageArgs(cobra.NoArgs),
		RunE: func(c *cobra.Command, _ []string) error {
			runtime.GOMAXPROCS(1)
			p, err := paths.Resolve()
			if err != nil {
				return err
			}
			s := &boardServer{p: p, stderr: c.ErrOrStderr()}
			return s.serve()
		},
	}
}

// boardServer owns the panel: it listens on the board socket for
// toggles, keeps the panel's window program (broker-board) fed with
// snapshots while it shows, and carries out what the human does in it by
// running broker's own commands.
type boardServer struct {
	p      paths.Paths
	stderr io.Writer

	mu       sync.Mutex
	child    *exec.Cmd
	childIn  io.WriteCloser
	ready    chan struct{}
	visible  bool
	anchor   *board.Anchor
	hiddenAt time.Time
	lastSent []byte
	// tab is the tab the page last said it shows.
	tab string
	// notice is a failure the human has yet to see: its action closed the
	// panel. The next show says it.
	notice string
	// ln is the server's socket. work counts the requests and actions being
	// carried out, and retired is set once the window lingered out: with no
	// work left, the server then closes ln and exits, so the next click
	// runs whatever version is installed by then.
	ln      net.Listener
	work    int
	retired bool
	// opening counts shows; the window sends back the one it speaks of.
	opening int64
	// lingerGen invalidates older linger timers on reopen or hide;
	// lingerTimer retires the hidden window once after board.linger.
	lingerGen   int64
	lingerTimer *time.Timer
	// tickStop stops the 1s snapshot ticker while hidden.
	tickStop chan struct{}
	// barPress is when a press on the bar closed the panel, and toldAt when
	// another drawer last told it to hide.
	barPress, toldAt time.Time
	// drawerMu serializes active-drawer file updates; lock order is drawerMu -> mu.
	drawerMu sync.Mutex

	// Optional Tier 5 Trust Console window (broker-board --window).
	console        *exec.Cmd
	consoleIn      io.WriteCloser
	consoleReady   chan struct{}
	consoleVisible bool
	consoleOpening int64
	// themeStamp detects live Lamproom theme.json switches while open.
	themeStamp string
}

// sameClick is how soon after a press on the bar a toggle is that same press.
const sameClick = 600 * time.Millisecond

// swallowToggle says whether a toggle of the closed panel is the second half
// of a click on the bar that has already closed it: the press closed the
// panel, and the bar then runs its command for the same click. A press that
// opened another drawer was not for this one, and a toggle that asks for
// another tab opens on it. Each press counts once.
func (s *boardServer) swallowToggle(tab string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	at := s.barPress
	s.barPress = time.Time{}
	return (tab == "" || tab == s.tab) && !at.IsZero() && time.Since(at) < sameClick && s.toldAt.Before(at)
}

// closing notes that the panel began to close by itself, ahead of its
// animation.
func (s *boardServer) closing(m boardAction) {
	s.mu.Lock()
	// The panel was shown again, or a toggle closed it first.
	if m.Opening != s.opening || !s.visible {
		s.mu.Unlock()
		return
	}
	s.visible, s.hiddenAt = false, time.Now()
	s.barPress = time.Time{}
	if m.Bar {
		s.barPress = s.hiddenAt
	}
	gen, needTimer := s.beginHideLocked()
	s.mu.Unlock()
	if needTimer {
		go s.scheduleLinger(gen)
	}
	dir := drawersDir()
	go s.clearDrawerActive(dir)
}

// told hides the panel because another app's drawer opened.
func (s *boardServer) told() {
	s.mu.Lock()
	s.toldAt = time.Now()
	s.mu.Unlock()
	s.hide()
}

func (s *boardServer) serve() error {
	sock := s.p.BoardSocket()
	if _, err := boardCall(sock, boardRequest{Cmd: "ping"}); err == nil {
		return errors.New("the Signal Box panel is already running")
	}
	if err := paths.MkdirAll(s.p.Run); err != nil {
		return err
	}
	_ = os.Remove(sock)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		return err
	}
	defer ln.Close()
	_ = os.Chmod(sock, paths.FileMode)
	// Another app's drawer opening closes this panel.
	if stop, err := listenDrawers(drawersDir(), drawerName, s.told); err != nil {
		fmt.Fprintf(s.stderr, "board: %v\n", err)
	} else {
		defer stop()
	}
	s.mu.Lock()
	s.ln = ln
	s.mu.Unlock()
	for {
		conn, err := ln.Accept()
		if errors.Is(err, net.ErrClosed) {
			return nil
		}
		if err != nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if !s.begin() {
			// Too late: the caller finds no server and starts a new one.
			_ = conn.Close()
			return nil
		}
		go func() {
			defer s.done()
			s.handle(conn)
		}()
	}
}

// begin counts a piece of work, unless the server is exiting.
func (s *boardServer) begin() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.retired && s.ln == nil {
		return false
	}
	s.work++
	return true
}

func (s *boardServer) done() {
	s.mu.Lock()
	s.work--
	s.mu.Unlock()
	s.exitIfIdle()
}

// exitIfIdle ends serve once the window has lingered out and nothing is
// being carried out.
func (s *boardServer) exitIfIdle() {
	s.mu.Lock()
	ln := s.ln
	if !s.retired || s.child != nil || s.console != nil || s.work > 0 || ln == nil {
		s.mu.Unlock()
		return
	}
	s.ln = nil
	s.mu.Unlock()
	_ = ln.Close()
}

func (s *boardServer) handle(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	line, err := bufio.NewReader(io.LimitReader(conn, 1<<20)).ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return
	}
	var req boardRequest
	reply := map[string]any{"ok": true}
	if err := json.Unmarshal(line, &req); err != nil {
		reply = map[string]any{"ok": false, "error": "bad request"}
	} else {
		switch req.Cmd {
		case "ping":
		case "snapshot":
			snap, _, err := boardSnapshot(s.p)
			if err != nil {
				reply = map[string]any{"ok": false, "error": err.Error()}
				break
			}
			reply["lamp"] = snap.Lamp
			reply["live"] = snap.Lamp.Count
			reply["asks"] = len(snap.Asks)
			reply["missed"] = len(snap.Missed)
		case "toggle":
			s.mu.Lock()
			vis := s.visible
			other := vis && req.Tab != "" && req.Tab != s.tab
			if other {
				s.tab = req.Tab
			}
			s.mu.Unlock()
			if other {
				s.send(map[string]string{"type": "tab", "tab": req.Tab})
			} else if vis {
				s.hide()
			} else if s.swallowToggle(req.Tab) {
				// The press that closed it was this click's.
			} else if err := s.show(req.Anchor, req.Tab); err != nil {
				reply = map[string]any{"ok": false, "error": err.Error()}
			}
		case "show":
			if err := s.show(req.Anchor, req.Tab); err != nil {
				reply = map[string]any{"ok": false, "error": err.Error()}
			}
		case "open_console":
			if err := s.showConsole(req.Tab); err != nil {
				reply = map[string]any{"ok": false, "error": err.Error()}
			}
		case "hide_console":
			s.hideConsole()
		case "hide":
			fmt.Fprintln(s.stderr, "board: hide asked on the socket")
			s.hide()
		case "board_visible":
			s.mu.Lock()
			reply["visible"] = s.visible
			s.mu.Unlock()
		default:
			reply = map[string]any{"ok": false, "error": "unknown cmd " + strconv.Quote(req.Cmd)}
		}
	}
	b, _ := json.Marshal(reply)
	_, _ = conn.Write(append(b, '\n'))
}

// send writes one message to the panel's window, if it is running.
func (s *boardServer) send(msg any) {
	b, err := json.Marshal(msg)
	if err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.childIn == nil {
		return
	}
	if _, err := s.childIn.Write(append(b, '\n')); err != nil {
		fmt.Fprintf(s.stderr, "board: write to window: %v\n", err)
	}
}

func (s *boardServer) sendConsole(msg any) {
	b, err := json.Marshal(msg)
	if err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.consoleIn == nil {
		return
	}
	if _, err := s.consoleIn.Write(append(b, '\n')); err != nil {
		fmt.Fprintf(s.stderr, "board: write to console: %v\n", err)
	}
}

func (s *boardServer) ensureConsole() error {
	s.mu.Lock()
	if s.console != nil {
		ready := s.consoleReady
		s.mu.Unlock()
		select {
		case <-ready:
			return nil
		case <-time.After(loadTimeout):
			return errNotLoaded
		}
	}
	path, err := boardWindowPath()
	if err != nil {
		s.mu.Unlock()
		return err
	}
	cmd := exec.Command(path, "--window")
	in, err := cmd.StdinPipe()
	if err != nil {
		s.mu.Unlock()
		return err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		s.mu.Unlock()
		return err
	}
	cmd.Stderr = s.stderr
	if err := cmd.Start(); err != nil {
		s.mu.Unlock()
		return err
	}
	ready := make(chan struct{})
	s.console, s.consoleIn, s.consoleReady, s.lastSent = cmd, in, ready, nil
	s.retired = false
	s.mu.Unlock()
	go s.readConsole(cmd, out, ready)
	select {
	case <-ready:
	case <-time.After(loadTimeout):
		_ = cmd.Process.Kill()
		s.mu.Lock()
		if s.console == cmd {
			s.console, s.consoleIn = nil, nil
		}
		s.mu.Unlock()
		return errNotLoaded
	}
	home, _ := os.UserHomeDir()
	s.sendConsole(map[string]any{"type": "init", "mode": "console", "theme": board.LoadTheme(board.DrawersCSS(home), s.p.BoardCSS())})
	return nil
}

func (s *boardServer) readConsole(cmd *exec.Cmd, out io.Reader, ready chan struct{}) {
	readyOnce := sync.Once{}
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 4096), 1<<20)
	for sc.Scan() {
		var m boardAction
		if json.Unmarshal(sc.Bytes(), &m) != nil {
			continue
		}
		switch m.Type {
		case "ready":
			readyOnce.Do(func() { close(ready) })
		case "hidden":
			s.mu.Lock()
			if s.console == cmd {
				s.consoleVisible = false
				if !s.visible && s.tickStop != nil {
					close(s.tickStop)
					s.tickStop = nil
				}
			}
			s.mu.Unlock()
		case "action":
			if s.begin() {
				go func() {
					defer s.done()
					s.act(m)
				}()
			}
		case "log":
			fmt.Fprintf(s.stderr, "console: %s\n", sc.Bytes())
		}
	}
	_ = cmd.Wait()
	s.mu.Lock()
	if s.console == cmd {
		s.console, s.consoleIn, s.consoleVisible = nil, nil, false
		if !s.visible && s.tickStop != nil {
			close(s.tickStop)
			s.tickStop = nil
		}
		if s.child == nil {
			s.retired = true
		}
	}
	s.mu.Unlock()
	readyOnce.Do(func() { close(ready) })
	s.exitIfIdle()
}

func (s *boardServer) showConsole(tab string) error {
	if err := s.ensureConsole(); err != nil {
		return err
	}
	s.mu.Lock()
	s.consoleVisible = true
	s.consoleOpening++
	op := s.consoleOpening
	s.lastSent = nil
	if s.tickStop == nil {
		stop := make(chan struct{})
		s.tickStop = stop
		go s.tick(stop)
	}
	s.mu.Unlock()
	home, _ := os.UserHomeDir()
	s.sendConsole(map[string]any{"type": "theme", "theme": board.LoadTheme(board.DrawersCSS(home), s.p.BoardCSS())})
	s.push()
	s.sendConsole(map[string]any{"type": "show", "mode": "console", "tab": tab, "opening": op})
	return nil
}

func (s *boardServer) hideConsole() {
	s.mu.Lock()
	if !s.consoleVisible {
		s.mu.Unlock()
		return
	}
	s.consoleVisible = false
	if !s.visible && s.tickStop != nil {
		close(s.tickStop)
		s.tickStop = nil
	}
	s.mu.Unlock()
	s.sendConsole(map[string]string{"type": "hide"})
}

// loadTimeout is how long the panel's page may take to load.
var loadTimeout = 8 * time.Second

// ensureWindow starts broker-board if it is not running, and waits for
// its page to load.
func (s *boardServer) ensureWindow() error {
	s.mu.Lock()
	if s.child != nil {
		ready := s.ready
		s.mu.Unlock()
		select {
		case <-ready:
			return nil
		case <-time.After(loadTimeout):
			return errNotLoaded
		}
	}
	path, err := boardWindowPath()
	if err != nil {
		s.mu.Unlock()
		return err
	}
	cmd := exec.Command(path)
	in, err := cmd.StdinPipe()
	if err != nil {
		s.mu.Unlock()
		return err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		s.mu.Unlock()
		return err
	}
	cmd.Stderr = s.stderr
	if err := cmd.Start(); err != nil {
		s.mu.Unlock()
		return err
	}
	ready := make(chan struct{})
	// A new window has not been hidden yet: without this, a hiddenAt left
	// from the last window (which lingered out long ago) let retire drop
	// this one while its page loaded, and the click that opened it showed
	// nothing.
	s.lingerGen++
	if s.lingerTimer != nil {
		s.lingerTimer.Stop()
		s.lingerTimer = nil
	}
	s.child, s.childIn, s.ready, s.lastSent, s.hiddenAt = cmd, in, ready, nil, time.Time{}
	s.retired = false
	s.mu.Unlock()
	go s.readWindow(cmd, out, ready)
	// The first snapshot reads the whole log: start on it while the page
	// loads, so push finds it read.
	go func() { _, _, _ = boardSnapshot(s.p) }()

	cfg, _ := cachedBoardConfig(s.p.BoardConfig())
	if cfg == nil {
		cfg = &board.Config{}
		cfg.Defaults()
	}
	home, _ := os.UserHomeDir()
	select {
	case <-ready:
	case <-time.After(loadTimeout):
		// Let go of it, so the next click gets a new one.
		_ = cmd.Process.Kill()
		s.mu.Lock()
		if s.child == cmd {
			s.child, s.childIn = nil, nil
		}
		s.mu.Unlock()
		return errNotLoaded
	}
	s.send(map[string]any{"type": "init", "theme": board.LoadTheme(board.DrawersCSS(home), s.p.BoardCSS()), "bar": cfg.Board.Namespace})
	return nil
}

var errNotLoaded = errors.New("the Signal Box window did not load; see board.log")

// readWindow handles what the panel's page says until the window exits.
func (s *boardServer) readWindow(cmd *exec.Cmd, out io.Reader, ready chan struct{}) {
	readyOnce := sync.Once{}
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 4096), 1<<20)
	for sc.Scan() {
		var m boardAction
		if json.Unmarshal(sc.Bytes(), &m) != nil {
			continue
		}
		switch m.Type {
		case "ready":
			readyOnce.Do(func() { close(ready) })
		case "hidden":
			fmt.Fprintf(s.stderr, "board: %s\n", sc.Bytes())
			s.mu.Lock()
			var gen int64
			var needTimer, wasVis bool
			if m.Opening == s.opening && s.visible {
				s.visible, s.hiddenAt = false, time.Now()
				gen, needTimer = s.beginHideLocked()
				wasVis = true
			}
			s.mu.Unlock()
			if needTimer {
				go s.scheduleLinger(gen)
			}
			if wasVis {
				dir := drawersDir()
				go s.clearDrawerActive(dir)
			}
		case "closing":
			s.closing(m)
		case "tab":
			s.mu.Lock()
			s.tab = m.Tab
			s.mu.Unlock()
		case "action":
			if s.begin() {
				go func() {
					defer s.done()
					s.act(m)
				}()
			}
		case "log":
			fmt.Fprintf(s.stderr, "board: %s\n", sc.Bytes())
		}
	}
	err := cmd.Wait()
	s.mu.Lock()
	wasVis := false
	if s.child == cmd {
		wasVis = s.visible
		s.lingerGen++
		if s.lingerTimer != nil {
			s.lingerTimer.Stop()
			s.lingerTimer = nil
		}
		if s.tickStop != nil {
			close(s.tickStop)
			s.tickStop = nil
		}
		s.child, s.childIn, s.visible = nil, nil, false
		if err != nil {
			fmt.Fprintf(s.stderr, "board: window exited: %v\n", err)
		}
	}
	s.mu.Unlock()
	if wasVis {
		s.clearDrawerActive(drawersDir())
	}
	// After the state is cleared, so a show waiting on ready sees the
	// window is gone.
	readyOnce.Do(func() { close(ready) })
}

func (s *boardServer) show(a *board.Anchor, tab string) error {
	// A window that quits while it loads gets one more try; never mark
	// the panel visible with no window behind it, or the next click is
	// taken as a close.
	var anchor *board.Anchor
	var opening int64
	for try := 0; ; try++ {
		if err := s.ensureWindow(); err != nil {
			return err
		}
		s.mu.Lock()
		if s.childIn == nil {
			s.mu.Unlock()
			if try == 1 {
				return errors.New("the Signal Box window quit as it opened; see board.log")
			}
			continue
		}
		if a != nil {
			s.anchor = a
		}
		anchor = s.anchor
		s.visible = true
		s.lastSent = nil
		s.barPress = time.Time{}
		s.opening++
		opening = s.opening
		s.lingerGen++
		if s.lingerTimer != nil {
			s.lingerTimer.Stop()
			s.lingerTimer = nil
		}
		if s.tickStop == nil {
			stop := make(chan struct{})
			s.tickStop = stop
			go s.tick(stop)
		}
		s.mu.Unlock()
		break
	}
	home, _ := os.UserHomeDir()
	s.send(map[string]any{"type": "theme", "theme": board.LoadTheme(board.DrawersCSS(home), s.p.BoardCSS())})
	s.push()
	if b, err := json.Marshal(anchor); err == nil {
		fmt.Fprintf(s.stderr, "board: show anchor %s\n", b)
	}
	s.send(map[string]any{"type": "show", "anchor": anchor, "tab": tab, "opening": opening})
	s.mu.Lock()
	notice := s.notice
	s.notice = ""
	s.mu.Unlock()
	if notice != "" {
		s.send(map[string]any{"type": "result", "ok": false, "text": notice, "hold": true})
	}
	// One drawer open at a time across the waybar apps: claim active
	// synchronously under drawerMu (and active.lock), then notify off-thread.
	dir := drawersDir()
	s.drawerMu.Lock()
	s.mu.Lock()
	still := s.visible && s.opening == opening
	s.mu.Unlock()
	if !still {
		s.drawerMu.Unlock()
		return nil
	}
	at, prev := claimActiveDrawer(dir, drawerName)
	s.drawerMu.Unlock()
	go tellDrawersFrom(dir, drawerName, prev, at)
	return nil
}

func (s *boardServer) clearDrawerActive(dir string) {
	s.drawerMu.Lock()
	defer s.drawerMu.Unlock()
	s.mu.Lock()
	vis := s.visible
	s.mu.Unlock()
	if !vis {
		clearActiveDrawer(dir, drawerName)
	}
}

func (s *boardServer) hide() {
	s.mu.Lock()
	if !s.visible {
		s.mu.Unlock()
		return
	}
	s.visible, s.hiddenAt = false, time.Now()
	gen, needTimer := s.beginHideLocked()
	s.mu.Unlock()
	if needTimer {
		go s.scheduleLinger(gen)
	}
	dir := drawersDir()
	go s.clearDrawerActive(dir)
	s.send(map[string]string{"type": "hide"})
}

// beginHideLocked stops the snapshot ticker and invalidates any previous
// linger timer. Caller must hold s.mu.
func (s *boardServer) beginHideLocked() (gen int64, needTimer bool) {
	if !s.consoleVisible && s.tickStop != nil {
		close(s.tickStop)
		s.tickStop = nil
	}
	s.lingerGen++
	if s.lingerTimer != nil {
		s.lingerTimer.Stop()
		s.lingerTimer = nil
	}
	return s.lingerGen, s.child != nil && !s.hiddenAt.IsZero()
}

// readLinger is how long the hidden panel stays: board.linger, else what
// every drawer uses, with 0 for always.
func (s *boardServer) readLinger() time.Duration {
	home, _ := os.UserHomeDir()
	linger, ok := board.SuiteIdleExit(board.SuiteConfig(home))
	if !ok {
		linger = board.DefaultLinger
	}
	if s.p.Config != "" {
		if cfg, err := cachedBoardConfig(s.p.BoardConfig()); err == nil && cfg.Board.Linger.D() > 0 {
			linger = cfg.Board.Linger.D()
		}
	}
	return linger
}

func (s *boardServer) scheduleLinger(gen int64) {
	linger := s.readLinger()
	if linger <= 0 {
		return
	}
	s.mu.Lock()
	if s.lingerGen != gen || s.visible || s.child == nil || s.hiddenAt.IsZero() {
		s.mu.Unlock()
		return
	}
	s.lingerTimer = time.AfterFunc(linger, func() { s.retireIf(gen) })
	s.mu.Unlock()
}

// push sends a fresh snapshot to open views when it changed.
func (s *boardServer) push() {
	snap, _, err := boardSnapshot(s.p)
	if err != nil {
		msg := map[string]any{"type": "error", "text": err.Error()}
		s.send(msg)
		s.sendConsole(msg)
		return
	}
	// Now, and the lamp's fraction and tooltip, change every second. The
	// page counts down on its own and never reads the tooltip; compare
	// without them, so it only redraws when something it shows changed.
	lamp := snap.Lamp
	snap.Now, snap.Lamp.Frac, snap.Lamp.Tooltip = time.Time{}, 0, ""
	b, _ := json.Marshal(snap)
	snap.Lamp = lamp
	s.mu.Lock()
	same := bytes.Equal(b, s.lastSent)
	s.lastSent = b
	vis := s.visible
	cvis := s.consoleVisible
	s.mu.Unlock()
	if same {
		return
	}
	snap.Now = time.Now()
	msg := map[string]any{"type": "snapshot", "snapshot": snap}
	if vis {
		s.send(msg)
	}
	if cvis {
		s.sendConsole(msg)
	}
}

func (s *boardServer) pushThemeIfChanged() {
	home, _ := os.UserHomeDir()
	tp := board.LamproomThemePath(home)
	fi, err := os.Stat(tp)
	stamp := ""
	if err == nil {
		stamp = fmt.Sprintf("%d:%d", fi.Size(), fi.ModTime().UnixNano())
	}
	s.mu.Lock()
	if s.themeStamp == stamp {
		s.mu.Unlock()
		return
	}
	s.themeStamp = stamp
	vis, cvis := s.visible, s.consoleVisible
	s.mu.Unlock()
	msg := map[string]any{"type": "theme", "theme": board.LoadTheme(board.DrawersCSS(home), s.p.BoardCSS())}
	if vis {
		s.send(msg)
	}
	if cvis {
		s.sendConsole(msg)
	}
}

// tick refreshes open views every second until stop closes or all hide.
func (s *boardServer) tick(stop <-chan struct{}) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			s.mu.Lock()
			vis := s.visible || s.consoleVisible
			s.mu.Unlock()
			if !vis {
				return
			}
			s.pushThemeIfChanged()
			s.push()
		}
	}
}

// retire lets the hidden window go once it has lingered: closing its
// stdin makes it quit. It checks again under the lock, since a click may
// have opened the panel or started a new window since the caller looked.
func (s *boardServer) retire(linger time.Duration) {
	s.mu.Lock()
	if s.visible || s.child == nil || s.hiddenAt.IsZero() || time.Since(s.hiddenAt) <= linger {
		s.mu.Unlock()
		return
	}
	s.retireLocked()
}

func (s *boardServer) retireIf(gen int64) {
	s.mu.Lock()
	if s.lingerGen != gen || s.visible || s.child == nil || s.hiddenAt.IsZero() {
		s.mu.Unlock()
		return
	}
	s.retireLocked()
}

// retireLocked clears the hidden child and releases s.mu before closing its
// stdin and dropping cached log state. Caller must hold s.mu.
func (s *boardServer) retireLocked() {
	s.lingerGen++
	if s.lingerTimer != nil {
		s.lingerTimer.Stop()
		s.lingerTimer = nil
	}
	if !s.consoleVisible && s.tickStop != nil {
		close(s.tickStop)
		s.tickStop = nil
	}
	childIn := s.childIn
	s.childIn = nil
	s.child = nil
	s.lastSent = nil
	if !s.consoleVisible && s.console == nil {
		s.retired = true
	}
	s.mu.Unlock()
	if childIn != nil {
		_ = childIn.Close()
	}
	clearLogCache()
	debug.FreeOSMemory()
	s.exitIfIdle()
}

// boardAction is a message from the panel's page.
type boardAction struct {
	Type   string   `json:"type"`
	Action string   `json:"action"`
	ID     string   `json:"id"`
	Names  []string `json:"names"`
	For    int64    `json:"for"`
	Reason string   `json:"reason"`
	Keys    []string `json:"keys"`
	Tab     string   `json:"tab"`
	Enabled bool     `json:"enabled"`
	// Opening and Bar come with closing and hidden: which show the panel
	// speaks of, and whether a press on the bar closed it.
	Opening int64 `json:"opening"`
	Bar     bool  `json:"bar"`
}

// act carries out one thing the human did in the panel. Taking access
// away runs at once; anything that grants goes through broker request,
// so the request window (or the phone) asks for the touch as always.
func (s *boardServer) act(m boardAction) {
	result := func(ok bool, text string) {
		msg := map[string]any{"type": "result", "id": m.ID, "ok": ok, "text": text}
		s.send(msg)
		s.sendConsole(msg)
		s.mu.Lock()
		s.lastSent = nil
		if !ok && !s.visible && !s.consoleVisible {
			s.notice = text
		}
		s.mu.Unlock()
		s.push()
	}
	for _, n := range m.Names {
		if err := validName(n); err != nil {
			result(false, err.Error())
			return
		}
	}
	switch m.Action {
	case "revoke":
		if len(m.Names) == 0 {
			return
		}
		out, err := runSelf(append([]string{"revoke"}, m.Names...)...)
		if err != nil {
			result(false, "Could not revoke: "+err.Error())
			return
		}
		result(true, summarize("Revoked", out, "revoked "))
	case "revoke_all":
		out, err := runSelf("revoke", "--all")
		if err != nil {
			result(false, "Could not revoke: "+err.Error())
			return
		}
		result(true, summarize("Revoked", out, "revoked "))
	case "request":
		if len(m.Names) == 0 || m.For <= 0 {
			return
		}
		dur := shortDuration(time.Duration(m.For) * time.Second)
		args := append([]string{"request"}, m.Names...)
		args = append(args, "--for", dur, "--exact")
		if m.Reason != "" {
			args = append(args, "--reason", m.Reason)
		}
		out, err := runSelf(args...)
		if err != nil {
			result(false, "Not granted: "+err.Error())
			return
		}
		result(true, grantedText(out, m.Names, dur))
	case "dismiss", "dismiss_blocked":
		if err := board.Dismiss(s.p.BoardDismissed(), m.Keys...); err != nil {
			result(false, err.Error())
			return
		}
		result(true, "Dismissed")
	case "fence_toggle":
		arg := "off"
		if m.Enabled {
			arg = "on"
		}
		if _, err := runSelf("fence", arg); err != nil {
			result(false, "Could not toggle fence: "+err.Error())
			return
		}
		result(true, "Fence default: "+arg)
	case "open_console":
		tab := m.Tab
		if tab != "" && !contains(consoleTabs, tab) {
			tab = "zones"
		}
		if err := s.showConsole(tab); err != nil {
			result(false, "Could not open Trust Console: "+err.Error())
		}
	}
}

// grantedText says what broker request granted, from its "granted NAME for
// 1h (until ...)" lines: the human may have picked another duration in the
// request window, and with no lines there was nothing to grant.
func grantedText(out []byte, asked []string, dur string) string {
	var names []string
	for _, l := range bytes.Split(out, []byte("\n")) {
		f := strings.Fields(string(l))
		if len(f) >= 4 && f[0] == "granted" && f[2] == "for" {
			names, dur = append(names, f[1]), f[3]
		}
	}
	if len(names) == 0 {
		return joinNames(asked) + " already granted for " + dur
	}
	return "Granted " + joinNames(names) + " for " + dur
}

func validName(n string) error {
	for _, r := range n {
		if !(r == '_' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9') {
			return fmt.Errorf("invalid secret name %q", n)
		}
	}
	if n == "" || n[0] == '-' {
		return fmt.Errorf("invalid secret name %q", n)
	}
	return nil
}

// summarize turns "revoked A\nrevoked B" into "Revoked A, B".
func summarize(verb string, out []byte, prefix string) string {
	var names []string
	for _, l := range bytes.Split(out, []byte("\n")) {
		if n, ok := bytes.CutPrefix(l, []byte(prefix)); ok {
			names = append(names, string(bytes.TrimSpace(n)))
		}
	}
	if len(names) == 0 {
		return "Nothing was granted"
	}
	return verb + " " + joinNames(names)
}

func joinNames(names []string) string {
	if len(names) > 3 {
		return fmt.Sprintf("%s and %d more", names[0], len(names)-1)
	}
	out := ""
	for i, n := range names {
		if i > 0 {
			out += ", "
		}
		out += n
	}
	return out
}
