package outside

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

const wait = 5 * time.Second

func TestParsePress(t *testing.T) {
	if p, ok := parsePress("custom>>bar-anchor-press tannoy 2000.5 -40", "tannoy"); !ok || p != (Press{2000.5, -40}) {
		t.Fatalf("got %v %v", p, ok)
	}
	for _, line := range []string{
		"custom>>bar-anchor-press waybill 1 2",
		"custom>>bar-anchor-press tannoy 1",
		"custom>>bar-anchor-press tannoy x 2",
		"custom>>something else",
		"workspace>>2",
		"",
	} {
		if _, ok := parsePress(line, "tannoy"); ok {
			t.Errorf("%q is a press", line)
		}
	}
}

func TestScopedName(t *testing.T) {
	if n := scoped(`tan"noy`, ""); n != "tannoy" {
		t.Errorf("got %q", n)
	}
	dev := scoped("tannoy", "/tmp/dev")
	if !strings.HasPrefix(dev, "tannoy-") || dev == scoped("tannoy", "/tmp/other") {
		t.Errorf("got %q", dev)
	}
	if _, ok := parsePress("custom>>bar-anchor-press tannoy 1 2", dev); ok {
		t.Error("a development panel hears the installed one's presses")
	}
}

// Both run inside the user's Hyprland, so any change is on purpose.
func TestLua(t *testing.T) {
	unbind := `if _G["__bar_anchor_tannoy"] and _G["__bar_anchor_tannoy"].id=="12-3" then ` +
		`for _,b in ipairs(_G["__bar_anchor_tannoy"]) do pcall(function() b:remove() end) end ` +
		`_G["__bar_anchor_tannoy"]=nil end`
	if got := unbindCode("tannoy", "12-3"); got != unbind {
		t.Errorf("unbind: %s", got)
	}
	bind := `if _G["__bar_anchor_tannoy"] then ` +
		`for _,b in ipairs(_G["__bar_anchor_tannoy"]) do pcall(function() b:remove() end) end ` +
		`_G["__bar_anchor_tannoy"]=nil end ` +
		`_G["__bar_anchor_tannoy"]={id="12-3"} for _,k in ipairs({272,273,274}) do ` +
		`table.insert(_G["__bar_anchor_tannoy"], hl.bind("mouse:"..k, function() ` +
		`local c=hl.get_cursor_pos() ` +
		`if c then hl.dispatch(hl.dsp.event("bar-anchor-press tannoy "..c.x.." "..c.y)) end end, ` +
		`{non_consuming=true, ignore_mods=true, transparent=true, submap_universal=true, ` +
		`description="bar-anchor: a press outside closes tannoy"})) end`
	if got := bindCode("tannoy", "12-3", true); got != bind {
		t.Errorf("bind: %s", got)
	}
	if got := bindCode("tannoy", "12-3", false); got != strings.Replace(bind, "submap_universal=true, ", "", 1) {
		t.Errorf("bind without submaps: %s", got)
	}
}

func TestOrderCompositors(t *testing.T) {
	names := func(ours string, all ...candidate) string {
		var out []string
		for _, c := range order(ours, all) {
			out = append(out, c.name)
		}
		return strings.Join(out, " ")
	}
	hypr, sw := candidate{name: hyprland, display: "wayland-1"}, candidate{name: sway}
	for _, c := range []struct{ got, want string }{
		{names("wayland-1", hypr, sw), "Hyprland sway"},
		{names("/run/user/1000/wayland-1", hypr, sw), "Hyprland sway"},
		// Inside another one, on its display.
		{names("wayland-2", hypr, sw), "sway Hyprland"},
		{names("wayland-2", hypr, candidate{name: niri, display: "wayland-2"}), "niri Hyprland"},
		// Nothing to tell by.
		{names("", hypr, sw), "Hyprland sway"},
		{names("wayland-2", hypr), "Hyprland"},
		{names("wayland-1"), ""},
	} {
		if c.got != c.want {
			t.Errorf("got %q, want %q", c.got, c.want)
		}
	}
	if d := niriDisplay("/run/niri.wayland-2.123.sock"); d != "wayland-2" {
		t.Errorf("niri display %q", d)
	}
	for _, s := range []string{"", "/run/niri.sock", "/run/niri.x", "/run/other.wayland-2.1.sock"} {
		if d := niriDisplay(s); d != "" {
			t.Errorf("%q: niri display %q", s, d)
		}
	}
	if d := roadbedDisplay("/run/roadbed.wayland-2.123.sock"); d != "wayland-2" {
		t.Errorf("roadbed display %q", d)
	}
	if d := roadbedDisplay("/run/niri.wayland-3.456.sock"); d != "wayland-3" {
		t.Errorf("roadbed compat display %q", d)
	}
	for _, s := range []string{"", "/run/roadbed.sock", "/run/roadbed.x", "/run/other.wayland-2.1.sock"} {
		if d := roadbedDisplay(s); d != "" {
			t.Errorf("%q: roadbed display %q", s, d)
		}
	}
	rb := candidate{name: roadbed, display: "wayland-2"}
	nr := candidate{name: niri, display: "wayland-2"}
	if got := names("wayland-2", rb, nr, hypr); got != "roadbed niri Hyprland" {
		t.Errorf("roadbed ordering = %q", got)
	}
	if got := names("wayland-1", rb, nr, hypr); got != "Hyprland roadbed niri" {
		t.Errorf("wayland-1 ordering = %q", got)
	}

	dir := t.TempDir()
	rbSock := filepath.Join(dir, "roadbed.wayland-2.10.sock")
	nrSock := filepath.Join(dir, "niri.wayland-2.11.sock")
	if err := os.WriteFile(rbSock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nrSock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HYPRLAND_INSTANCE_SIGNATURE", "")
	t.Setenv("SWAYSOCK", "")
	t.Setenv("WAYLAND_DISPLAY", "wayland-2")
	t.Setenv("ROADBED_SOCKET", rbSock)
	t.Setenv("NIRI_SOCKET", nrSock)
	if !expectsPresses() {
		t.Error("expectsPresses() = false for roadbed")
	}
	if cands := candidates(); len(cands) != 2 || cands[0].name != roadbed || cands[1].name != niri {
		t.Fatalf("candidates() = %+v", cands)
	}
	t.Setenv("ROADBED_SOCKET", "")
	if expectsPresses() {
		t.Error("expectsPresses() = true for stock niri")
	}
}

// fake is a Hyprland that answers with reply.
type fake struct {
	t      *testing.T
	sock   string
	events chan net.Conn

	mu  sync.Mutex
	log []string
}

func newFake(t *testing.T, reply func(n int, cmd string) string) *fake {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("Hyprland's sockets are Unix ones")
	}
	// Not t.TempDir: a socket's path has to be short.
	dir, err := os.MkdirTemp("", "hypr")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	// The count of work under way is the whole process's.
	t.Cleanup(func() { settle(wait) })
	f := &fake{t: t, sock: filepath.Join(dir, ".socket.sock"), events: make(chan net.Conn, 8)}
	listen := func(path string, handle func(n int, c net.Conn)) {
		ln, err := net.Listen("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for n := 0; ; n++ {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				handle(n, c)
			}
		}()
	}
	listen(f.sock, func(n int, c net.Conn) {
		defer c.Close()
		buf := make([]byte, 4096)
		m, _ := c.Read(buf)
		if m == 0 {
			return
		}
		r := reply(n, string(buf[:m]))
		f.mu.Lock()
		f.log = append(f.log, string(buf[:m]))
		f.mu.Unlock()
		_, _ = io.WriteString(c, r)
	})
	listen(filepath.Join(dir, ".socket2.sock"), func(_ int, c net.Conn) { f.events <- c })
	return f
}

func okFake(t *testing.T) *fake {
	return newFake(t, func(int, string) string { return "ok" })
}

func (f *fake) watch() (*presses, chan event) {
	ch := make(chan event, 8)
	return watchAt(f.sock, "drawer", func(e event) { ch <- e }), ch
}

func (f *fake) conn() net.Conn {
	f.t.Helper()
	select {
	case c := <-f.events:
		return c
	case <-time.After(wait):
		f.t.Fatal("nothing listens for events")
		return nil
	}
}

// changes are "bind <id>" and "unbind <id>", in the order they came.
func (f *fake) changes() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.log {
		verb, key := "unbind ", `.id=="`
		if strings.Contains(c, "hl.bind") {
			verb, key = "bind ", `{id="`
		}
		_, rest, _ := strings.Cut(c, key)
		id, _, _ := strings.Cut(rest, `"`)
		out = append(out, verb+id)
	}
	return out
}

func (f *fake) until(n int) []string {
	f.t.Helper()
	for end := time.Now().Add(wait); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if c := f.changes(); len(c) >= n {
			return c
		}
	}
	f.t.Fatalf("changes %q, want %d", f.changes(), n)
	return nil
}

func next(t *testing.T, ch chan event) event {
	t.Helper()
	select {
	case e := <-ch:
		return e
	case <-time.After(wait):
		t.Fatal("no event")
		return event{}
	}
}

func TestReportsPressesUntilClosed(t *testing.T) {
	f := okFake(t)
	p, ch := f.watch()
	ev := f.conn()
	fmt.Fprint(ev, "workspace>>2\ncustom>>bar-anchor-press drawer 3 4.5\n")
	if e := next(t, ch); e != (event{press: Press{3, 4.5}}) {
		t.Fatalf("got %+v", e)
	}
	if p.lost() {
		t.Fatal("lost")
	}
	p.close()
	if c := f.until(2); c[1] != "un"+c[0] {
		t.Fatalf("changes %q", c)
	}
	// Its own closing is not a loss.
	select {
	case e := <-ch:
		t.Fatalf("got %+v after closing", e)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestSettleWaitsForASlowUnbind(t *testing.T) {
	f := newFake(t, func(int, string) string { time.Sleep(60 * time.Millisecond); return "ok" })
	p, _ := f.watch()
	p.close()
	if !settle(wait) || len(f.changes()) != 2 {
		t.Fatalf("changes %q", f.changes())
	}
}

func TestSettleGivesUp(t *testing.T) {
	done := busy()
	defer done()
	if settle(50 * time.Millisecond) {
		t.Fatal("settled with work under way")
	}
}

func TestAReloadBindsAgain(t *testing.T) {
	f := okFake(t)
	p, _ := f.watch()
	defer p.close()
	fmt.Fprint(f.conn(), "configreloaded>>\n")
	if c := f.until(2); c[0] != c[1] || !strings.HasPrefix(c[0], "bind ") {
		t.Fatalf("changes %q", c)
	}
}

func TestAReloadThatRefusesTheBindsIsALoss(t *testing.T) {
	made := false
	f := newFake(t, func(_ int, c string) string {
		again := strings.Contains(c, "hl.bind") && made
		made = true
		if again {
			return "error"
		}
		return "ok"
	})
	p, ch := f.watch()
	fmt.Fprint(f.conn(), "configreloaded>>\n")
	if e := next(t, ch); !e.lost || !p.lost() {
		t.Fatalf("got %+v", e)
	}
	if c := f.changes(); !strings.HasPrefix(c[len(c)-1], "unbind ") {
		t.Fatalf("changes %q", c)
	}
}

func TestTheEventSocketClosingIsALoss(t *testing.T) {
	f := okFake(t)
	p, ch := f.watch()
	f.conn().Close()
	if e := next(t, ch); !e.lost || !p.lost() {
		t.Fatalf("got %+v", e)
	}
}

func TestACompositorWithoutEvalReportsNothing(t *testing.T) {
	f := newFake(t, func(int, string) string { return "unknown request" })
	if p, _ := f.watch(); p != nil {
		t.Fatal("watching")
	}
	// Whatever part of it ran is taken back.
	if c := f.changes(); !strings.HasPrefix(c[len(c)-1], "unbind ") {
		t.Fatalf("changes %q", c)
	}
}

func TestACompositorWithoutSubmapUniversalStillReports(t *testing.T) {
	f := newFake(t, func(_ int, c string) string {
		if strings.Contains(c, "submap_universal") {
			return "error: unknown option"
		}
		return "ok"
	})
	p, _ := f.watch()
	if p == nil {
		t.Fatal("not watching")
	}
	p.close()
}

func TestABindThatTookTooLongIsTakenBack(t *testing.T) {
	f := newFake(t, func(int, string) string { time.Sleep(timeout + 100*time.Millisecond); return "ok" })
	if p, _ := f.watch(); p != nil {
		t.Fatal("watching")
	}
	if c := f.until(2); c[1] != "un"+c[0] {
		t.Fatalf("changes %q", c)
	}
}

func TestAReloadReadAfterClosingDoesNotBind(t *testing.T) {
	f := okFake(t)
	hold, saw := make(chan struct{}), make(chan struct{}, 8)
	p := watchAt(f.sock, "drawer", func(event) { saw <- struct{}{}; <-hold })
	// The reload is buffered while the press is being handled.
	fmt.Fprint(f.conn(), "custom>>bar-anchor-press drawer 1 1\nconfigreloaded>>\n")
	<-saw
	p.close()
	f.until(2)
	// It opens again meanwhile.
	p2, _ := f.watch()
	defer p2.close()
	close(hold)
	time.Sleep(100 * time.Millisecond)
	if c := f.changes(); len(c) != 3 || c[0] == c[2] {
		t.Fatalf("changes %q", c)
	}
}

func TestParseLayers(t *testing.T) {
	all, err := parseLayers([]byte(`{"DP-1":{"levels":{"0":[],"2":[{"address":"0x1","x":1,"y":2,"w":30,"h":4,"namespace":"waybar","pid":7}]}}}`))
	want := []layer{{X: 1, Y: 2, W: 30, H: 4, Namespace: "waybar", PID: 7, level: "2"}}
	if err != nil || !reflect.DeepEqual(all, want) {
		t.Fatalf("got %+v %v", all, err)
	}
	if _, err := parseLayers([]byte("unknown request")); err == nil {
		t.Fatal("read no layers without an error")
	}
}

type fakeRoadbed struct {
	t      *testing.T
	sock   string
	events chan net.Conn
}

func newFakeRoadbed(t *testing.T, reply func(req string) string) *fakeRoadbed {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("Roadbed sockets are Unix ones")
	}
	dir, err := os.MkdirTemp("", "roadbed")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	t.Cleanup(func() { settle(wait) })
	sock := filepath.Join(dir, "roadbed.wayland-1.99.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	f := &fakeRoadbed{t: t, sock: sock, events: make(chan net.Conn, 8)}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				r := bufio.NewReader(conn)
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						conn.Close()
						return
					}
					var req string
					if json.Unmarshal([]byte(strings.TrimSpace(line)), &req) != nil {
						req = strings.TrimSpace(line)
					}
					if req == "EventStream" {
						_, _ = io.WriteString(conn, `{"Ok":"Handled"}`+"\n")
						f.events <- conn
						return
					}
					_, _ = io.WriteString(conn, reply(req)+"\n")
				}
			}(c)
		}
	}()
	return f
}

func (f *fakeRoadbed) conn() net.Conn {
	f.t.Helper()
	select {
	case c := <-f.events:
		return c
	case <-time.After(wait):
		f.t.Fatal("nothing listens for Roadbed events")
		return nil
	}
}

func TestRoadbedReportsPressesUntilClosed(t *testing.T) {
	f := newFakeRoadbed(t, func(string) string { return `{"Err":"unused"}` })
	ch := make(chan event, 8)
	p := watchRoadbedAt(f.sock, func(e event) { ch <- e })
	if p == nil {
		t.Fatal("watchRoadbedAt returned nil")
	}
	ev := f.conn()
	t.Cleanup(func() { ev.Close() })
	fmt.Fprint(ev, "{\"WorkspacesChanged\":{\"workspaces\":[]}}\n")
	fmt.Fprint(ev, "{\"RoadbedPointerPress\":{\"x\":2600.5,\"y\":120.25,\"button\":272}}\n")
	if e := next(t, ch); e != (event{press: Press{2600.5, 120.25}, roadbed: true}) {
		t.Fatalf("got %+v", e)
	}
	if p.lost() {
		t.Fatal("lost")
	}
	p.close()
	if !settle(time.Millisecond) {
		t.Fatal("roadbed close left bind work running")
	}
	select {
	case e := <-ch:
		t.Fatalf("got %+v after closing", e)
	case <-time.After(100 * time.Millisecond):
	}

	p2 := watchRoadbedAt(f.sock, func(e event) { ch <- e })
	if p2 == nil {
		t.Fatal("second watchRoadbedAt returned nil")
	}
	f.conn().Close()
	if e := next(t, ch); !e.lost || !e.roadbed || !p2.lost() {
		t.Fatalf("disconnect event = %+v, lost=%v", e, p2.lost())
	}
}

func TestParseRoadbedLayers(t *testing.T) {
	raw := []byte(`{"Ok":{"RoadbedLayers":[
		{"namespace":"wp","output":"DP-3","layer":"background","x":0,"y":0,"width":2560,"height":1440,"pid":null},
		{"namespace":"dock","output":"DP-3","layer":"bottom","x":0,"y":1400,"width":2560,"height":40,"pid":2},
		{"namespace":"gantry","output":"DP-2","layer":"top","x":2560,"y":1396,"width":2560,"height":38,"pid":3},
		{"namespace":"broker-board","output":"DP-2","layer":"overlay","x":2560,"y":0,"width":2560,"height":1396,"pid":4}
	]}}`)
	got, err := parseRoadbedLayers(raw)
	want := []layer{
		{X: 0, Y: 0, W: 2560, H: 1440, Namespace: "wp", PID: 0, level: "0"},
		{X: 0, Y: 1400, W: 2560, H: 40, Namespace: "dock", PID: 2, level: "1"},
		{X: 2560, Y: 1396, W: 2560, H: 38, Namespace: "gantry", PID: 3, level: "2"},
		{X: 2560, Y: 0, W: 2560, H: 1396, Namespace: "broker-board", PID: 4, level: "3"},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v err=%v", got, err)
	}
	for _, bad := range []string{
		`{"Err":"unknown request"}`,
		`{"Ok":{"Version":"0.1.0"}}`,
		`not json`,
	} {
		if _, err := parseRoadbedLayers([]byte(bad)); err == nil {
			t.Errorf("parseRoadbedLayers accepted %s", bad)
		}
	}
}
