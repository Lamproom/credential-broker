package board

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Lamproom/credential-broker/internal/audit"
	"github.com/Lamproom/credential-broker/internal/vault"
)

func TestParseDuration(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"30d": 30 * 24 * time.Hour, "1d12h": 36 * time.Hour, "90m": 90 * time.Minute, "5m": 5 * time.Minute,
	} {
		got, err := ParseDuration(in)
		if err != nil || got != want {
			t.Errorf("ParseDuration(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "d", "xd", "3 days"} {
		if _, err := ParseDuration(bad); err == nil {
			t.Errorf("ParseDuration(%q) succeeded", bad)
		}
	}
}

func TestLoadConfig(t *testing.T) {
	dir := t.TempDir()
	c, err := LoadConfig(filepath.Join(dir, "missing.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Bar.Glyphs != "nerd" || c.Lock.OnScreenLock != "keep" || c.Vault.StaleAfter.D() != 14*24*time.Hour {
		t.Fatalf("defaults: %+v", c)
	}
	if got := strings.Join(c.Lock.Lockers, " "); got != "layover-lock hyprlock swaylock gtklock waylock i3lock slock" {
		t.Fatalf("default lockers: %s", got)
	}

	file := filepath.Join(dir, "board.toml")
	os.WriteFile(file, []byte(`
[lock]
on_screen_lock = "revoke"
night_after = "01:00"

[[bundle]]
name = "cloudflare"
secrets = ["CLOUDFLARE_*"]
for = "2h"
key = "c"

# no longer read, but an older file with it still loads
[theme]
from = "waybar"
waybar_css = "~/.config/waybar/style.css"
`), 0o600)
	c, err = LoadConfig(file)
	if err != nil {
		t.Fatal(err)
	}
	if c.Lock.OnScreenLock != "revoke" || c.Bundle[0].For.D() != 2*time.Hour {
		t.Fatalf("got %+v", c)
	}
	got := c.Bundle[0].Members([]string{"CLOUDFLARE_API_TOKEN", "JIRA_API_TOKEN", "CLOUDFLARE_ACCOUNT_ID"})
	if strings.Join(got, ",") != "CLOUDFLARE_API_TOKEN,CLOUDFLARE_ACCOUNT_ID" {
		t.Fatalf("members %v", got)
	}

	for _, bad := range []string{
		"[bar]\nglyphs = \"emoji\"",
		"[lock]\non_screen_lock = \"maybe\"",
		"[lock]\nnight_after = \"25:99\"",
		"[[bundle]]\nname = \"x\"\nsecrets = [\"A\"]\nkey = \"r\"",
		"[nope]\nx = 1",
	} {
		os.WriteFile(file, []byte(bad), 0o600)
		if _, err := LoadConfig(file); err == nil {
			t.Errorf("LoadConfig accepted %q", bad)
		}
	}
}

const monitors = `[
 {"name":"DP-3","x":0,"y":0,"width":2560,"height":1440,"scale":1.0,"transform":0,"reserved":[0,0,0,24],"focused":false},
 {"name":"DP-2","x":2560,"y":0,"width":2560,"height":1440,"scale":1.0,"transform":0,"reserved":[0,0,0,24],"focused":true}
]`

func TestComputeAnchor(t *testing.T) {
	layers := `{"DP-2":{"levels":{"2":[{"x":2560,"y":1416,"w":2560,"h":24,"namespace":"waybar"}]}}}`
	a, err := ComputeAnchor([]byte(`{"x":4870,"y":1428}`), []byte(monitors), []byte(layers), "waybar", false)
	if err != nil {
		t.Fatal(err)
	}
	if a.Monitor != "DP-2" || a.Edge != "bottom" || a.X != 2310 || a.Reserved[3] != 24 {
		t.Fatalf("got %+v", a)
	}
	left := `{"DP-3":{"levels":{"2":[{"x":0,"y":0,"w":40,"h":1440,"namespace":"waybar"}]}}}`
	if a, _ := ComputeAnchor([]byte(`{"x":10,"y":700}`), []byte(monitors), []byte(left), "waybar", false); a.Edge != "left" {
		t.Fatalf("left bar read as %s", a.Edge)
	}
	top := `[{"name":"eDP-1","x":0,"y":0,"width":2880,"height":1800,"scale":2.0,"reserved":[0,32,0,0]}]`
	a, _ = ComputeAnchor([]byte(`{"x":700,"y":5}`), []byte(top), []byte(`{}`), "waybar", false)
	if a.Width != 1440 || a.Edge != "top" {
		t.Fatalf("scaled top bar: %+v", a)
	}
	a, _ = ComputeAnchor(nil, []byte(monitors), nil, "waybar", true)
	if a.Monitor != "DP-2" || !a.Center {
		t.Fatalf("center: %+v", a)
	}
	gantryLayers := `{"DP-3":{"levels":{"2":[{"x":0,"y":0,"w":2560,"h":40,"namespace":"gantry"}]}}}`
	a, err = ComputeAnchor([]byte(`{"x":100,"y":10}`), []byte(monitors), []byte(gantryLayers), "waybar", false)
	if err != nil || a.Edge != "top" {
		t.Fatalf("gantry namespace match: %+v err=%v", a, err)
	}
}

func TestHandoffAndNiriAnchor(t *testing.T) {
	raw := `{"monitor":"DP-3","edge":"bottom","x":1891.0,"y":1415.0,"width":2560.0,"height":1440.0,"reserved":[0,0,0,44],"center":false,"inset":6.0}`
	a, ok := parseHandoffEnv(raw, false)
	if !ok || a.Monitor != "DP-3" || a.Edge != "bottom" || a.X != 1891 || a.Inset != 6 {
		t.Fatalf("parseHandoffEnv: %+v ok=%v", a, ok)
	}
	a, ok = parseHandoffEnv(raw, true)
	if !ok || !a.Center || a.Inset != 6 {
		t.Fatalf("parseHandoffEnv center: %+v ok=%v", a, ok)
	}
	if _, ok := parseHandoffEnv("not json", false); ok {
		t.Fatal("parseHandoffEnv accepted invalid json")
	}
	if _, ok := parseHandoffEnv("{}", false); ok {
		t.Fatal("parseHandoffEnv accepted empty object")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "bar-click.json")
	now := time.UnixMilli(10000)
	os.WriteFile(path, []byte(`{"ts_ms":9500,"bar":"gantry","anchor":`+raw+`}`), 0o600)
	if got, ok := readHandoffFile(path, now, handoffTTL, false); !ok || got.X != 1891 || got.Inset != 6 {
		t.Fatalf("fresh file: %+v ok=%v", got, ok)
	}
	if got, ok := readHandoffFile(path, now, handoffTTL, true); !ok || !got.Center {
		t.Fatalf("fresh file center: %+v ok=%v", got, ok)
	}
	os.WriteFile(path, []byte(`{"ts_ms":8000,"bar":"gantry","anchor":`+raw+`}`), 0o600)
	if _, ok := readHandoffFile(path, now, handoffTTL, false); ok {
		t.Fatal("stale file accepted")
	}
	os.WriteFile(path, []byte(`{"ts_ms":12000,"bar":"gantry","anchor":`+raw+`}`), 0o600)
	if _, ok := readHandoffFile(path, now, handoffTTL, false); ok {
		t.Fatal("far-future file accepted")
	}

	na, err := ComputeNiriAnchor([]byte(`{"Ok":{"FocusedOutput":{"name":"DP-3","logical":{"width":2560,"height":1440}}}}`), false)
	if err != nil || na.Monitor != "DP-3" || !na.Center || na.Width != 2560 || na.Height != 1440 || na.X != 1280 || na.Y != 720 {
		t.Fatalf("ComputeNiriAnchor: %+v err=%v", na, err)
	}
	for _, bad := range []string{
		`{"Err":"bad request"}`,
		`{"Ok":{"FocusedOutput":null}}`,
		`{"Ok":{"FocusedOutput":{"name":"DP-3","logical":null}}}`,
	} {
		if _, err := ComputeNiriAnchor([]byte(bad), false); err == nil {
			t.Errorf("ComputeNiriAnchor accepted %s", bad)
		}
	}

	t.Setenv("BAR_ANCHOR_JSON", raw)
	t.Setenv("BAR_ANCHOR_RUNTIME_DIR", dir)
	t.Setenv("ROADBED_SOCKET", "")
	t.Setenv("NIRI_SOCKET", filepath.Join(dir, "missing.sock"))
	t.Setenv("HYPRLAND_INSTANCE_SIGNATURE", "")
	if got, ok := ResolveAnchor("waybar", false); !ok || got.Center || got.X != 1891 || got.Inset != 6 {
		t.Fatalf("ResolveAnchor handoff: %+v ok=%v", got, ok)
	}
	if got, ok := ResolveAnchor("waybar", true); !ok || !got.Center {
		t.Fatalf("ResolveAnchor center: %+v ok=%v", got, ok)
	}
}

func startFakeIPCServer(t *testing.T, prefix, sockName string, handle func(req string) string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("IPC sockets are Unix sockets")
	}
	dir, err := os.MkdirTemp("", prefix)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, sockName)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					var req string
					if json.Unmarshal([]byte(strings.TrimSpace(line)), &req) != nil {
						req = strings.TrimSpace(line)
					}
					resp := handle(req)
					var compact bytes.Buffer
					if json.Compact(&compact, []byte(resp)) == nil {
						resp = compact.String()
					}
					_, _ = io.WriteString(c, resp+"\n")
				}
			}(conn)
		}
	}()
	return sock
}

func TestRoadbedSocketPreference(t *testing.T) {
	for in, want := range map[string]string{
		"/run/user/1000/roadbed.wayland-1.42.sock": "wayland-1",
		"/run/user/1000/niri.wayland-2.99.sock":    "wayland-2",
		"/run/user/1000/roadbed.sock":              "",
		"/run/user/1000/roadbed.x":                 "",
		"/run/user/1000/other.wayland-1.42.sock":   "",
		"":                                         "",
	} {
		if got := niriLikeDisplay(in); got != want {
			t.Errorf("niriLikeDisplay(%q) = %q, want %q", in, got, want)
		}
	}

	rb := anchorCandidate{kind: "roadbed", sock: "/run/roadbed.wayland-1.10.sock", display: "wayland-1"}
	nr := anchorCandidate{kind: "niri", sock: "/run/niri.wayland-1.11.sock", display: "wayland-1"}
	hy := anchorCandidate{kind: "hyprland", sock: "/run/hypr/.socket.sock", display: "wayland-2"}
	orderedKinds := func(ours string, all ...anchorCandidate) string {
		var out []string
		for _, c := range orderAnchorCandidates(ours, all) {
			out = append(out, c.kind)
		}
		return strings.Join(out, " ")
	}
	if got := orderedKinds("wayland-1", rb, nr, hy); got != "roadbed niri hyprland" {
		t.Fatalf("same display order = %q", got)
	}
	if got := orderedKinds("/run/user/1000/wayland-2", rb, nr, hy); got != "hyprland roadbed niri" {
		t.Fatalf("wayland-2 order = %q", got)
	}
	nrOther := anchorCandidate{kind: "niri", sock: "/run/niri.wayland-2.12.sock", display: "wayland-2"}
	if got := orderedKinds("wayland-2", rb, nrOther); got != "niri roadbed" {
		t.Fatalf("niri display tie-break = %q", got)
	}

	dir := t.TempDir()
	rbSock := filepath.Join(dir, "roadbed.wayland-1.10.sock")
	nrSock := filepath.Join(dir, "niri.wayland-1.11.sock")
	if err := os.WriteFile(rbSock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nrSock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WAYLAND_DISPLAY", "wayland-1")
	t.Setenv("ROADBED_SOCKET", rbSock)
	t.Setenv("NIRI_SOCKET", nrSock)
	t.Setenv("HYPRLAND_INSTANCE_SIGNATURE", "")
	if got := roadbedSocket(); got != rbSock {
		t.Fatalf("roadbedSocket() = %q, want %q", got, rbSock)
	}
	cands := anchorCandidates()
	if len(cands) != 2 || cands[0].kind != "roadbed" || cands[0].sock != rbSock || cands[1].kind != "niri" {
		t.Fatalf("anchorCandidates() = %+v", cands)
	}
	t.Setenv("ROADBED_SOCKET", filepath.Join(dir, "missing.sock"))
	if got := roadbedSocket(); got != "" {
		t.Fatalf("missing roadbedSocket() = %q", got)
	}
}

func TestRoadbedAnchor(t *testing.T) {
	outputs := `{"Ok":{"Outputs":{
		"DP-3":{"name":"DP-3","logical":{"x":0,"y":0,"width":2560,"height":1440}},
		"DP-2":{"name":"DP-2","logical":{"x":2560,"y":0,"width":2560,"height":1440}}
	}}}`
	infoV2 := `{"Ok":{"RoadbedInfo":{"version":"0.2.0","locked":false,"honors_activation":true,"cursor_x":4870.0,"cursor_y":1428.0}}}`
	layersBottom := `{"Ok":{"RoadbedLayers":[
		{"namespace":"gantry","output":"DP-3","layer":"top","x":0,"y":1396,"width":2560,"height":38,"pid":101},
		{"namespace":"gantry","output":"DP-2","layer":"top","x":2560,"y":1396,"width":2560,"height":38,"pid":101}
	]}}`

	a, err := ComputeRoadbedAnchor([]byte(infoV2), []byte(outputs), []byte(layersBottom), "waybar", false)
	if err != nil {
		t.Fatal(err)
	}
	if a.Monitor != "DP-2" || a.Edge != "bottom" || a.X != 2310 || a.Y != 1428 || a.Width != 2560 || a.Height != 1440 || a.Reserved != ([4]float64{0, 0, 0, 44}) || a.Center {
		t.Fatalf("DP-2 bottom floating gantry anchor: %+v", a)
	}

	layersFlush := `{"Ok":{"RoadbedLayers":[{"namespace":"gantry","output":"DP-2","layer":"top","x":2560,"y":1416,"width":2560,"height":24,"pid":null}]}}`
	a, err = ComputeRoadbedAnchor([]byte(infoV2), []byte(outputs), []byte(layersFlush), "gantry", false)
	if err != nil || a.Edge != "bottom" || a.Reserved != ([4]float64{0, 0, 0, 24}) {
		t.Fatalf("DP-2 bottom flush: %+v err=%v", a, err)
	}

	layersTop := `{"Ok":{"RoadbedLayers":[{"namespace":"gantry","output":"DP-2","layer":"top","x":2560,"y":4,"width":2560,"height":32,"pid":101}]}}`
	a, err = ComputeRoadbedAnchor([]byte(infoV2), []byte(outputs), []byte(layersTop), "waybar", false)
	if err != nil || a.Edge != "top" || a.Reserved != ([4]float64{0, 36, 0, 0}) {
		t.Fatalf("DP-2 top: %+v err=%v", a, err)
	}

	layersLeft := `{"Ok":{"RoadbedLayers":[{"namespace":"gantry","output":"DP-2","layer":"top","x":2560,"y":0,"width":40,"height":1440,"pid":101}]}}`
	a, err = ComputeRoadbedAnchor([]byte(infoV2), []byte(outputs), []byte(layersLeft), "waybar", false)
	if err != nil || a.Edge != "left" || a.Reserved != ([4]float64{40, 0, 0, 0}) {
		t.Fatalf("DP-2 left: %+v err=%v", a, err)
	}

	layersRight := `{"Ok":{"RoadbedLayers":[{"namespace":"gantry","output":"DP-2","layer":"top","x":5080,"y":0,"width":40,"height":1440,"pid":101}]}}`
	a, err = ComputeRoadbedAnchor([]byte(infoV2), []byte(outputs), []byte(layersRight), "waybar", false)
	if err != nil || a.Edge != "right" || a.Reserved != ([4]float64{0, 0, 40, 0}) {
		t.Fatalf("DP-2 right: %+v err=%v", a, err)
	}

	a, err = ComputeRoadbedAnchor([]byte(infoV2), []byte(outputs), []byte(layersBottom), "waybar", true)
	if err != nil || a.Monitor != "DP-2" || !a.Center || a.X != 1280 || a.Y != 720 {
		t.Fatalf("DP-2 center: %+v err=%v", a, err)
	}

	infoV1 := `{"Ok":{"RoadbedInfo":{"version":"0.1.0"}}}`
	if _, err := ComputeRoadbedAnchor([]byte(infoV1), []byte(outputs), []byte(layersBottom), "waybar", false); err == nil {
		t.Fatal("ComputeRoadbedAnchor accepted v0.1.0 RoadbedInfo without cursor coordinates")
	}
	if _, err := ComputeRoadbedAnchor([]byte(infoV2), []byte(outputs), []byte(`{"Err":"unknown request"}`), "waybar", false); err == nil {
		t.Fatal("ComputeRoadbedAnchor accepted RoadbedLayers error")
	}

	t.Setenv("BAR_ANCHOR_JSON", "")
	t.Setenv("BAR_ANCHOR_RUNTIME_DIR", t.TempDir())
	t.Setenv("HYPRLAND_INSTANCE_SIGNATURE", "")
	t.Setenv("WAYLAND_DISPLAY", "wayland-1")

	rbV2Sock := startFakeIPCServer(t, "rbv2", "roadbed.wayland-1.100.sock", func(req string) string {
		switch req {
		case "RoadbedInfo":
			return infoV2
		case "RoadbedLayers":
			return layersBottom
		case "Outputs":
			return outputs
		case "FocusedOutput":
			return `{"Ok":{"FocusedOutput":{"name":"DP-3","logical":{"width":2560,"height":1440}}}}`
		default:
			return `{"Err":"unexpected"}`
		}
	})
	stockNiriSock := startFakeIPCServer(t, "niri", "niri.wayland-1.200.sock", func(req string) string {
		if req == "FocusedOutput" {
			return `{"Ok":{"FocusedOutput":{"name":"DP-3","logical":{"width":2560,"height":1440}}}}`
		}
		return `{"Err":"unexpected"}`
	})

	if got, ok := roadbedAnchor(rbV2Sock, false); !ok || got.Monitor != "DP-2" || got.Edge != "bottom" || got.X != 2310 || got.Center {
		t.Fatalf("roadbedAnchor v0.2.0: %+v ok=%v", got, ok)
	}
	t.Setenv("ROADBED_SOCKET", rbV2Sock)
	t.Setenv("NIRI_SOCKET", stockNiriSock)
	if got, ok := ResolveAnchor("waybar", false); !ok || got.Monitor != "DP-2" || got.X != 2310 || got.Center {
		t.Fatalf("ResolveAnchor preferred roadbed: %+v ok=%v", got, ok)
	}

	rbV1Sock := startFakeIPCServer(t, "rbv1", "roadbed.wayland-1.101.sock", func(req string) string {
		switch req {
		case "RoadbedInfo":
			return infoV1
		case "RoadbedLayers":
			return layersBottom
		case "Outputs":
			return outputs
		case "FocusedOutput":
			return `{"Ok":{"FocusedOutput":{"name":"DP-3","logical":{"width":2560,"height":1440}}}}`
		default:
			return `{"Err":"unexpected"}`
		}
	})
	if got, ok := roadbedAnchor(rbV1Sock, false); !ok || got.Monitor != "DP-3" || !got.Center {
		t.Fatalf("roadbedAnchor v0.1.0 fallback: %+v ok=%v", got, ok)
	}

	rbNoLayersSock := startFakeIPCServer(t, "rbnol", "roadbed.wayland-1.102.sock", func(req string) string {
		switch req {
		case "RoadbedInfo":
			return infoV2
		case "RoadbedLayers":
			return `{"Err":"unknown request"}`
		case "Outputs":
			return outputs
		case "FocusedOutput":
			return `{"Ok":{"FocusedOutput":{"name":"DP-3","logical":{"width":2560,"height":1440}}}}`
		default:
			return `{"Err":"unexpected"}`
		}
	})
	if got, ok := roadbedAnchor(rbNoLayersSock, false); !ok || got.Monitor != "DP-3" || !got.Center {
		t.Fatalf("roadbedAnchor missing RoadbedLayers fallback: %+v ok=%v", got, ok)
	}

	t.Setenv("ROADBED_SOCKET", "")
	t.Setenv("NIRI_SOCKET", stockNiriSock)
	if got, ok := ResolveAnchor("waybar", false); !ok || got.Monitor != "DP-3" || !got.Center {
		t.Fatalf("ResolveAnchor stock niri: %+v ok=%v", got, ok)
	}
}

func TestDrawerFont(t *testing.T) {
	css := `
/* every drawer */
@define-color ba_accent #88c0d0;
window.drawer { font-family: "Iosevka Term", monospace; }
window.drawer label { font-family: serif; }
.panel, window.drawer { font-family: "PragmataPro Liga", monospace; }
window.drawerish { font-family: cursive; }
`
	if got := DrawerFont(css); got != `"PragmataPro Liga", monospace` {
		t.Fatalf("got %q", got)
	}
	if got := DrawerFont("window.drawer { color: red; }"); got != "" {
		t.Fatalf("no font: got %q", got)
	}

	dir := t.TempDir()
	t.Setenv("BAR_ANCHOR_STATE_DIR", filepath.Join(dir, "state"))
	drawers, user := filepath.Join(dir, "style.css"), filepath.Join(dir, "board.css")
	if th := LoadTheme(drawers, user); th.Font != "" || th.CSS != "" || th.Light || len(th.Vars) != 0 {
		t.Fatalf("missing files: %+v", th)
	}
	os.WriteFile(drawers, []byte(css), 0o600)
	os.WriteFile(user, []byte("#panel { width: 500px; }"), 0o600)
	if th := LoadTheme(drawers, user); th.Font != `"PragmataPro Liga", monospace` || th.CSS != "#panel { width: 500px; }" {
		t.Fatalf("got %+v", th)
	}
	pal := filepath.Join(dir, "theme.json")
	os.WriteFile(pal, []byte(`{"theme":"paper","light":true,"colors":{"panel_rgba":"rgba(247, 243, 234, 0.98)","tile_hover":"#e2dac8","burn":"#933f18","scrim_subtle":"rgba(27, 24, 20, 0.14)","scrim_strong":"rgba(27, 24, 20, 0.28)"},"drawer":{"scale":"comfort","scale_factor":1.15,"auto_width":false,"scrim":"subtle","panel_alpha":0.96}}`), 0o600)
	th := LoadThemeWithPalette(drawers, user, pal)
	if !th.Light || th.Vars["--panel"] != "rgba(247, 243, 234, 0.98)" || th.Vars["--tile-hover"] != "#e2dac8" || th.Vars["--burn"] != "#933f18" || th.Vars["--scrim-strong"] != "rgba(27, 24, 20, 0.28)" {
		t.Fatalf("palette theme: %+v", th)
	}
	if th.Drawer == nil || th.Drawer.Scale != "comfort" || th.Drawer.ScaleFactor != 1.15 || th.Drawer.AutoWidth || th.Drawer.Scrim != "subtle" || th.Drawer.PanelAlpha != 0.96 {
		t.Fatalf("drawer config: %+v", th.Drawer)
	}
	os.WriteFile(pal, []byte(`{"theme":"nord","drawer":{}}`), 0o600)
	def := LoadDrawer(pal)
	if def == nil || def.Scale != "default" || def.ScaleFactor != 1.0 || !def.AutoWidth || def.Scrim != "strong" || def.PanelAlpha != 1.0 {
		t.Fatalf("drawer defaults: %+v", def)
	}
}

func TestDrawersCSS(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", "")
	if got := DrawersCSS("/home/u"); got != filepath.Join("/home/u", ".config", "bar-anchor", "style.css") {
		t.Fatalf("got %q", got)
	}
	cfg := filepath.Join(t.TempDir(), "cfg")
	t.Setenv("XDG_CONFIG_HOME", cfg)
	if got := DrawersCSS("/home/u"); got != filepath.Join(cfg, "bar-anchor", "style.css") {
		t.Fatalf("got %q", got)
	}
}

func TestAsks(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "asks")
	now := time.Now()
	WriteAsk(dir, Ask{Names: []string{"A"}, PID: 10, Opened: now, Deadline: now.Add(time.Minute)})
	WriteAsk(dir, Ask{Names: []string{"B"}, PID: 11, Opened: now, Deadline: now.Add(-time.Hour)})
	WriteAsk(dir, Ask{Names: []string{"C"}, PID: 12, Opened: now, Deadline: now.Add(time.Minute)})
	got := ReadAsks(dir, now, func(pid int) bool { return pid != 12 })
	if len(got) != 1 || got[0].Names[0] != "A" {
		t.Fatalf("got %+v", got)
	}
	if _, err := os.Stat(AskFile(dir, 11)); !os.IsNotExist(err) {
		t.Fatal("expired ask left behind")
	}
	// The approver outlives a killed requester, and can still grant.
	WriteAsk(dir, Ask{Names: []string{"D"}, PID: 12, Approver: 13, Opened: now, Deadline: now.Add(time.Minute)})
	if got := ReadAsks(dir, now, func(pid int) bool { return pid == 13 }); len(got) != 1 || got[0].Names[0] != "D" {
		t.Fatalf("request of a gone requester: %+v", got)
	}
	RemoveAsk(dir, 12)
	WriteAsk(dir, Ask{Names: []string{"A"}, PID: 10, Opened: now, Deadline: now.Add(time.Minute)})
	RemoveAsk(dir, 10)
	if len(ReadAsks(dir, now, nil)) != 0 {
		t.Fatal("removed ask still read")
	}
}

func entry(ts time.Time, action audit.Action, ok bool, names ...string) audit.Entry {
	return audit.Entry{TS: ts, Action: action, OK: ok, Names: names, Ancestry: []string{"broker", "zsh", "claude", "t3code"}, Cwd: "/home/u/proj"}
}

func TestBuild(t *testing.T) {
	now := time.Date(2026, 11, 10, 15, 0, 0, 0, time.UTC)
	created := now.Add(-20 * 24 * time.Hour)
	secrets := []vault.Secret{
		{Name: "JIRA_API_TOKEN", Tier: vault.Private, Description: "Jira", Created: created, Updated: created},
		{Name: "SONARR_API_KEY", Tier: vault.Private, Description: "Sonarr", Created: created, Updated: created},
		{Name: "RADARR_API_KEY", Tier: vault.Private, Description: "Radarr", Created: created, Updated: created},
		{Name: "FIGMA_TOKEN", Tier: vault.Private, Description: "Figma", Created: created, Updated: created},
		{Name: "SENTRY_AUTH_TOKEN", Tier: vault.Private, Created: created, Updated: created},
		{Name: "KEYSTORE_PASSWORD", Tier: vault.Public, Description: "pw", Created: created, Updated: created},
	}
	req := entry(now.Add(-40*time.Minute), audit.Request, true, "JIRA_API_TOKEN")
	req.For, req.Reason, req.Via = "1h", "QA pass", "desktop"
	bundle := entry(now.Add(-2*time.Hour), audit.Request, true, "RADARR_API_KEY", "SONARR_API_KEY")
	bundle.For = "9h"
	bundle.Ancestry = []string{"broker", "broker", "systemd"}
	miss := entry(now.Add(-3*time.Hour), audit.Request, false, "FIGMA_TOKEN")
	miss.Error, miss.For, miss.Reason = "request_timeout", "1h", "export frames"
	miss2 := miss
	miss2.TS = now.Add(-150 * time.Minute)
	answered := entry(now.Add(-5*time.Hour), audit.Request, false, "SENTRY_AUTH_TOKEN")
	answered.Error, answered.For = "request_timeout", "1h"
	answeredLater := entry(now.Add(-4*time.Hour), audit.Request, true, "SENTRY_AUTH_TOKEN")
	answeredLater.For = "1h"
	failed := entry(now.Add(-9*time.Minute), audit.Exec, true, "JIRA_API_TOKEN")
	failed.PID, failed.Cmd = 77, "jira"
	status := 1
	failedExit := entry(now.Add(-9*time.Minute+time.Second), audit.Exit, true, "JIRA_API_TOKEN")
	failedExit.PID, failedExit.Status, failedExit.Took = 77, &status, "1s"
	log := []audit.Entry{
		answered, answeredLater, miss, bundle, miss2, req,
		entry(now.Add(-30*time.Minute), audit.Exec, true, "JIRA_API_TOKEN"),
		entry(now.Add(-20*time.Minute), audit.Exec, true, "JIRA_API_TOKEN"),
		failed, failedExit,
		entry(now.Add(-6*time.Minute), audit.Exec, true, "SONARR_API_KEY"),
	}
	cfg := &Config{Bundle: []Bundle{{Name: "homelab", Secrets: []string{"*ARR_API_KEY"}, Key: "h"}}}
	cfg.Defaults()
	in := Input{
		Now: now, Home: "/home/u", Secrets: secrets, Log: log, Config: cfg,
		Grants: []GrantIn{
			{Name: "JIRA_API_TOKEN", Expires: now.Add(20 * time.Minute)},
			{Name: "SONARR_API_KEY", Expires: now.Add(7 * time.Hour)},
			{Name: "RADARR_API_KEY", Expires: now.Add(7 * time.Hour)},
		},
	}
	s := Build(in)

	if len(s.Grants) != 2 {
		t.Fatalf("grants: %+v", s.Grants)
	}
	g := s.Grants[0]
	if g.Names[0] != "JIRA_API_TOKEN" || g.Who != "claude" || g.Reason != "QA pass" || g.Runs != 3 || g.Total != 3600 || g.Cwd != "~/proj" {
		t.Fatalf("jira row: %+v", g)
	}
	if b := s.Grants[1]; b.Bundle != "homelab" || b.Who != "Signal Box" || len(b.Names) != 2 {
		t.Fatalf("bundle row: %+v", b)
	}
	if len(s.Missed) != 1 || s.Missed[0].Names[0] != "FIGMA_TOKEN" || s.Missed[0].Retries != 1 {
		t.Fatalf("missed: %+v", s.Missed)
	}
	if s.Lamp.Level != "missed" || s.Lamp.Count != 3 {
		t.Fatalf("lamp: %+v", s.Lamp)
	}

	in.Dismissed = Dismissed{s.Missed[0].Key: true}
	s = Build(in)
	if len(s.Missed) != 0 || s.Lamp.Level != "live" {
		t.Fatalf("after dismiss: %+v %+v", s.Missed, s.Lamp)
	}
	if !strings.Contains(s.Lamp.Tooltip, "3 secrets live in 2 grants") || !strings.Contains(s.Lamp.Tooltip, "JIRA_API_TOKEN ends in 20m") {
		t.Fatalf("tooltip %q", s.Lamp.Tooltip)
	}

	// Ending: under five minutes left and used in the last ten.
	in.Grants[0].Expires = now.Add(3 * time.Minute)
	if s = Build(in); s.Lamp.Level != "ending" {
		t.Fatalf("want ending, got %+v", s.Lamp)
	}
	in.Asks = []Ask{{Names: []string{"FIGMA_TOKEN"}, Ancestry: []string{"broker", "claude"}, Deadline: now.Add(90 * time.Second)}}
	if s = Build(in); s.Lamp.Level != "asking" || !strings.Contains(s.Lamp.Tooltip, "claude is asking for FIGMA_TOKEN · 1:30 left") {
		t.Fatalf("asking: %+v", s.Lamp)
	}

	var run *Episode
	for i, e := range s.Register.Episodes {
		if e.Kind == "run" && e.Names[0] == "JIRA_API_TOKEN" {
			run = &s.Register.Episodes[i]
		}
	}
	if run == nil || run.Runs != 3 || run.Failed != 1 || run.Why != "jira exit 1" {
		t.Fatalf("run episode: %+v", run)
	}

	flags := map[string]string{}
	for _, r := range s.Vault.Rows {
		for _, f := range r.Flags {
			flags[r.Name] += f.Text + ";"
		}
	}
	if !strings.Contains(flags["FIGMA_TOKEN"], "never used") || !strings.Contains(flags["SENTRY_AUTH_TOKEN"], "no description") ||
		!strings.Contains(flags["KEYSTORE_PASSWORD"], "public, but named like a secret") || flags["JIRA_API_TOKEN"] != "" {
		t.Fatalf("flags: %v", flags)
	}

	in.Grants, in.Asks, in.Dismissed = nil, nil, Dismissed{"x": true}
	in.Log = nil
	in.Locked = &Locked{At: now.Add(-time.Hour), Names: []string{"A", "B"}}
	if s = Build(in); s.Lamp.Level != "locked" {
		t.Fatalf("locked: %+v", s.Lamp)
	}
}

// An alarm bundle turns the lamp red while most of it is live, over a
// missed ask, and counts only private secrets: the public one in the vault
// would otherwise keep a "*" bundle from ever being live.
func TestOpenLamp(t *testing.T) {
	now := time.Date(2026, 12, 16, 15, 0, 0, 0, time.UTC)
	secrets := []vault.Secret{
		{Name: "A", Tier: vault.Private}, {Name: "B", Tier: vault.Private},
		{Name: "C", Tier: vault.Private}, {Name: "PUB", Tier: vault.Public},
	}
	all := entry(now.Add(-20*time.Minute), audit.Request, true, "A", "B", "C")
	all.For = "1h"
	miss := entry(now.Add(-time.Hour), audit.Request, false, "Z")
	miss.Error, miss.For = "request_timeout", "1h"
	cfg := &Config{Bundle: []Bundle{{Name: "open", Secrets: []string{"*"}, Alarm: true}}}
	cfg.Defaults()
	in := Input{
		Now: now, Secrets: secrets, Log: []audit.Entry{miss, all}, Config: cfg,
		Grants: []GrantIn{
			{Name: "A", Expires: now.Add(40 * time.Minute)},
			{Name: "B", Expires: now.Add(40 * time.Minute)},
			{Name: "C", Expires: now.Add(40 * time.Minute)},
		},
	}
	s := Build(in)
	if len(s.Bundles) != 1 || !s.Bundles[0].Live || len(s.Bundles[0].Names) != 3 || s.Grants[0].Bundle != "open" {
		t.Fatalf("bundle: %+v grants %+v", s.Bundles, s.Grants)
	}
	if s.Lamp.Level != "open" || !strings.Contains(s.Lamp.Tooltip, "closes in 40m") || s.Lamp.Frac < 0.66 || s.Lamp.Frac > 0.67 {
		t.Fatalf("lamp: %+v", s.Lamp)
	}
	if out := Bar(s.Lamp, cfg); out.Class != "open" || out.Text != nerdOpen+" 3" || out.Percentage != 67 {
		t.Fatalf("bar: %+v", out)
	}

	// A secret added since: three of four is still open.
	in.Secrets = append(in.Secrets, vault.Secret{Name: "D", Tier: vault.Private})
	if s = Build(in); s.Lamp.Level != "open" {
		t.Fatalf("mostly live: %+v", s.Lamp)
	}
	// Half is an ordinary grant.
	in.Grants = in.Grants[:2]
	if s = Build(in); s.Lamp.Level == "open" {
		t.Fatalf("two of four: %+v", s.Lamp)
	}
	// Without the flag the same grant is just live.
	in.Grants = []GrantIn{{Name: "A", Expires: now.Add(time.Hour)}, {Name: "B", Expires: now.Add(time.Hour)}, {Name: "C", Expires: now.Add(time.Hour)}}
	cfg.Bundle[0].Alarm = false
	if s = Build(in); s.Lamp.Level != "missed" {
		t.Fatalf("no alarm: %+v", s.Lamp)
	}
}

func TestNight(t *testing.T) {
	c := &Config{Lock: LockConfig{NightAfter: "23:30"}}
	c.Defaults()
	at := func(h, m int) time.Time { return time.Date(2026, 1, 1, h, m, 0, 0, time.Local) }
	for _, tc := range []struct {
		t    time.Time
		want bool
	}{{at(23, 45), true}, {at(3, 0), true}, {at(6, 0), false}, {at(12, 0), false}} {
		if got := night(c, tc.t); got != tc.want {
			t.Errorf("night at %s = %v", tc.t.Format("15:04"), got)
		}
	}
}

func TestBar(t *testing.T) {
	c := &Config{}
	c.Defaults()
	out := Bar(Lamp{Level: "live", Count: 7, Frac: 0.5}, c)
	if out.Text != nerdSlices[3]+" 7" || out.Class != "live" || out.Percentage != 50 {
		t.Fatalf("live: %+v", out)
	}
	if out := Bar(Lamp{Level: "quiet"}, c); out.Text != nerdQuiet {
		t.Fatalf("quiet: %+v", out)
	}
	c.Bar.Glyphs = "unicode"
	if out := Bar(Lamp{Level: "asking", Count: 2}, c); out.Text != "◉" || out.Class != "asking" {
		t.Fatalf("asking: %+v", out)
	}
}

func TestWho(t *testing.T) {
	for _, tc := range []struct {
		chain  []string
		action audit.Action
		want   string
	}{
		{[]string{"broker", "bash", "zsh", "claude", "t3code"}, audit.Request, "claude"},
		{[]string{"broker", "broker", "systemd"}, audit.Request, "Signal Box"},
		{[]string{"broker", "zsh", "alacritty"}, audit.Grant, "you"},
		{[]string{"broker", "make", "bash"}, audit.Exec, "make"},
	} {
		if got := Who(tc.chain, tc.action); got != tc.want {
			t.Errorf("Who(%v) = %q, want %q", tc.chain, got, tc.want)
		}
	}
}

// A sandbox that shares the runtime directory cannot point asks somewhere
// else to have the host write or remove files there.
func TestAsksLinkedElsewhere(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on windows")
	}
	run, victim := t.TempDir(), t.TempDir()
	for _, f := range []string{"config.json", "77.json"} {
		if err := os.WriteFile(filepath.Join(victim, f), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(victim, 0o755); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(run, "asks")
	if err := os.Symlink(victim, dir); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if got := ReadAsks(dir, now, nil); len(got) != 0 {
		t.Fatalf("read %+v through a link", got)
	}
	if WriteAsk(dir, Ask{Names: []string{"A"}, PID: 10, Deadline: now}) == nil {
		t.Error("wrote through a link")
	}
	RemoveAsk(dir, 77)
	entries, _ := os.ReadDir(victim)
	if fi, _ := os.Stat(victim); len(entries) != 2 || fi.Mode().Perm() != 0o755 {
		t.Fatalf("%d files left, mode %v", len(entries), fi.Mode())
	}
}

// Files that are not open requests are left alone.
func TestAsksOtherFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "asks")
	now := time.Now()
	if err := WriteAsk(dir, Ask{Names: []string{"A"}, PID: 10, Deadline: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"package.json", "12.json"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("not an ask"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if got := ReadAsks(dir, now, nil); len(got) != 1 {
		t.Fatalf("read %+v", got)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 3 {
		t.Fatalf("%d files left, want 3", len(entries))
	}
}

func TestBuildLampMatchesBuild(t *testing.T) {
	now := time.Date(2026, 12, 16, 15, 0, 0, 0, time.UTC)
	secrets := []vault.Secret{
		{Name: "A", Tier: vault.Private},
		{Name: "B", Tier: vault.Private},
		{Name: "C", Tier: vault.Private},
		{Name: "PUB", Tier: vault.Public},
	}
	grantA := entry(now.Add(-57*time.Minute), audit.Request, true, "A")
	grantA.For = "1h"
	execA := entry(now.Add(-3*time.Minute), audit.Exec, true, "A")
	grantAll := entry(now.Add(-20*time.Minute), audit.Request, true, "A", "B", "C")
	grantAll.For = "1h"
	miss1 := entry(now.Add(-2*time.Hour), audit.Request, false, "Z")
	miss1.Error, miss1.For = "request_timeout", "1h"
	miss2 := entry(now.Add(-1*time.Hour), audit.Request, false, "Z")
	miss2.Error, miss2.For = "request_timeout", "1h"
	cfg := &Config{Bundle: []Bundle{{Name: "open", Secrets: []string{"*"}, Alarm: true}}}
	cfg.Defaults()

	cases := []struct {
		name string
		in   Input
	}{
		{
			name: "quiet",
			in:   Input{Now: now, Secrets: secrets, Config: cfg},
		},
		{
			name: "locked",
			in:   Input{Now: now, Secrets: secrets, Config: cfg, Locked: &Locked{At: now.Add(-10 * time.Minute), Names: []string{"A"}}},
		},
		{
			name: "missed",
			in:   Input{Now: now, Secrets: secrets, Config: cfg, Log: []audit.Entry{miss1, miss2}},
		},
		{
			name: "live",
			in: Input{
				Now: now, Secrets: secrets, Config: cfg, Log: []audit.Entry{grantA},
				Grants: []GrantIn{{Name: "A", Expires: now.Add(30 * time.Minute)}},
			},
		},
		{
			name: "ending-in-use",
			in: Input{
				Now: now, Secrets: secrets, Config: cfg, Log: []audit.Entry{grantA, execA},
				Grants: []GrantIn{{Name: "A", Expires: now.Add(3 * time.Minute)}},
			},
		},
		{
			name: "ending-idle",
			in: Input{
				Now: now, Secrets: secrets, Config: cfg, Log: []audit.Entry{grantA},
				Grants: []GrantIn{{Name: "A", Expires: now.Add(3 * time.Minute)}},
			},
		},
		{
			name: "alarm-open",
			in: Input{
				Now: now, Secrets: secrets, Config: cfg, Log: []audit.Entry{miss1, grantAll},
				Grants: []GrantIn{
					{Name: "A", Expires: now.Add(40 * time.Minute)},
					{Name: "B", Expires: now.Add(40 * time.Minute)},
					{Name: "C", Expires: now.Add(40 * time.Minute)},
				},
			},
		},
		{
			name: "alarm-changed-ignored",
			in: Input{
				Now: now, Secrets: secrets, Config: cfg, Log: []audit.Entry{grantAll},
				Grants: []GrantIn{
					{Name: "A", Expires: now.Add(40 * time.Minute)},
					{Name: "B", Expires: now.Add(40 * time.Minute), Changed: true},
					{Name: "C", Expires: now.Add(40 * time.Minute), Changed: true},
				},
			},
		},
		{
			name: "asking",
			in: Input{
				Now: now, Secrets: secrets, Config: cfg,
				Grants: []GrantIn{{Name: "A", Expires: now.Add(20 * time.Minute)}},
				Asks:   []Ask{{Names: []string{"Z"}, Ancestry: []string{"broker", "claude"}, Deadline: now.Add(45 * time.Second)}},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			full := Build(tc.in).Lamp
			lite := BuildLamp(tc.in)
			if lite != full {
				t.Fatalf("BuildLamp = %+v, Build.Lamp = %+v", lite, full)
			}
		})
	}
}

func TestOlderLastUsedAndMissedReverseScan(t *testing.T) {
	now := time.Date(2026, 12, 16, 15, 0, 0, 0, time.UTC)
	created := now.Add(-60 * 24 * time.Hour)
	lastOld := now.Add(-40 * 24 * time.Hour)
	secrets := []vault.Secret{
		{Name: "OLD_USED", Tier: vault.Private, Description: "used 40d ago", Created: created, Updated: created},
		{Name: "RECENT_USED", Tier: vault.Private, Description: "used 2d ago", Created: created, Updated: created},
	}
	missOld := entry(now.Add(-25*time.Hour), audit.Request, false, "X")
	missOld.Error, missOld.For, missOld.Reason = "request_timeout", "1h", "too old"
	miss1 := entry(now.Add(-3*time.Hour), audit.Request, false, "X")
	miss1.Error, miss1.For, miss1.Reason = "request_timeout", "1h", "first"
	miss2 := entry(now.Add(-1*time.Hour), audit.Request, false, "X")
	miss2.Error, miss2.For, miss2.Reason = "request_timeout", "30m", "latest"
	oldExec := entry(lastOld, audit.Exec, true, "OLD_USED")
	recentExec := entry(now.Add(-2*24*time.Hour), audit.Exec, true, "RECENT_USED")

	cfg := &Config{}
	cfg.Defaults()
	withFull := Build(Input{
		Now: now, Secrets: secrets, Config: cfg,
		Log: []audit.Entry{oldExec, recentExec, missOld, miss1, miss2},
	})
	withPruned := Build(Input{
		Now: now, Secrets: secrets, Config: cfg,
		Log:           []audit.Entry{recentExec, missOld, miss1, miss2},
		OlderLastUsed: map[string]time.Time{"OLD_USED": lastOld},
	})
	if len(withPruned.Missed) != 1 || withPruned.Missed[0].Retries != 1 || withPruned.Missed[0].Reason != "latest" || withPruned.Missed[0].For != "30m" {
		t.Fatalf("missed = %+v", withPruned.Missed)
	}
	for i := range withFull.Vault.Rows {
		a, b := withFull.Vault.Rows[i], withPruned.Vault.Rows[i]
		if a.Name != b.Name || a.Runs != b.Runs || (a.LastUsed == nil) != (b.LastUsed == nil) || (a.LastUsed != nil && !a.LastUsed.Equal(*b.LastUsed)) {
			t.Fatalf("vault row %d mismatch: full=%+v pruned=%+v", i, a, b)
		}
	}
}

func TestDrawerAlpha(t *testing.T) {
	for css, want := range map[string]float64{
		"window.drawer.scrim .panel { background: alpha(@ba_menu, 0.85); }": 0.85,
		"window.drawer > .panel { background-color: alpha(@ba_menu, .9); }": 0.9,
		"window.drawer .panel { background: #123456; }":                     0,
		"window.drawer .panel .row { background: alpha(@ba_menu, 0.7); }":   0,
		"window.other .panel { background: alpha(@ba_menu, 0.7); }":         0,
		"window.drawer .panel { background: alpha(@ba_menu, 0.01); }":       0,
	} {
		if got, ok := DrawerAlpha(css); ok != (want != 0) || ok && got != want {
			t.Errorf("%s: got %v, %v", css, got, ok)
		}
	}
}
