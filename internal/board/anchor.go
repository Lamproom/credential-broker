package board

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	handoffEnvAnchor   = "BAR_ANCHOR_JSON"
	handoffTTL         = 1500 * time.Millisecond
	gantryBarNamespace = "gantry"
)

// Anchor is where the panel opens from: the monitor and bar edge of the
// click, and the click in monitor coordinates.
type Anchor struct {
	Monitor  string     `json:"monitor,omitempty"`
	Edge     string     `json:"edge"`
	X        float64    `json:"x"`
	Y        float64    `json:"y"`
	Width    float64    `json:"width"`
	Height   float64    `json:"height"`
	Reserved [4]float64 `json:"reserved"`
	Center   bool       `json:"center"`
	Inset    float64    `json:"inset,omitempty"`
}

type clickRecord struct {
	TsMs   uint64 `json:"ts_ms"`
	Bar    string `json:"bar"`
	Anchor Anchor `json:"anchor"`
}

func parseHandoffEnv(raw string, center bool) (Anchor, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return Anchor{}, false
	}
	var a Anchor
	if err := json.Unmarshal([]byte(trimmed), &a); err != nil {
		return Anchor{}, false
	}
	if a.Edge == "" && a.Monitor == "" && a.Width <= 0 {
		return Anchor{}, false
	}
	if center {
		a.Center = true
	}
	return a, true
}

func handoffClickPath() string {
	if dir := strings.TrimSpace(os.Getenv("BAR_ANCHOR_RUNTIME_DIR")); dir != "" {
		return filepath.Join(dir, "bar-click.json")
	}
	if rt := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR")); rt != "" {
		return filepath.Join(rt, "bar-anchor", "bar-click.json")
	}
	return ""
}

func readHandoffFile(path string, now time.Time, ttl time.Duration, center bool) (Anchor, bool) {
	if path == "" {
		return Anchor{}, false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return Anchor{}, false
	}
	var rec clickRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return Anchor{}, false
	}
	nowMs := uint64(now.UnixMilli())
	ttlMs := uint64(ttl.Milliseconds())
	if (nowMs > rec.TsMs && nowMs-rec.TsMs > ttlMs) || (rec.TsMs > nowMs && rec.TsMs-nowMs > ttlMs) {
		return Anchor{}, false
	}
	if center {
		rec.Anchor.Center = true
	}
	return rec.Anchor, true
}

func handoffAnchor(center bool) (Anchor, bool) {
	if a, ok := parseHandoffEnv(os.Getenv(handoffEnvAnchor), center); ok {
		return a, true
	}
	return readHandoffFile(handoffClickPath(), time.Now(), handoffTTL, center)
}

func roadbedSocket() string {
	sock := strings.TrimSpace(os.Getenv("ROADBED_SOCKET"))
	if sock == "" {
		return ""
	}
	if _, err := os.Stat(sock); err != nil {
		return ""
	}
	return sock
}

func niriSocket() string {
	sock := strings.TrimSpace(os.Getenv("NIRI_SOCKET"))
	if sock == "" {
		return ""
	}
	if _, err := os.Stat(sock); err != nil {
		return ""
	}
	return sock
}

func waylandDisplayName(v string) string {
	v = strings.TrimSpace(v)
	if i := strings.LastIndexByte(v, '/'); i >= 0 {
		v = v[i+1:]
	}
	return v
}

func niriLikeDisplay(sock string) string {
	base := filepath.Base(sock)
	rest, ok := strings.CutPrefix(base, "roadbed.")
	if !ok {
		rest, ok = strings.CutPrefix(base, "niri.")
	}
	if !ok {
		return ""
	}
	rest, ok = strings.CutSuffix(rest, ".sock")
	if !ok {
		return ""
	}
	i := strings.LastIndexByte(rest, '.')
	if i < 0 {
		return ""
	}
	return rest[:i]
}

func hyprDisplay(sock string) string {
	b, _ := os.ReadFile(filepath.Join(filepath.Dir(sock), "hyprland.lock"))
	lines := strings.Split(string(b), "\n")
	if len(lines) < 2 {
		return ""
	}
	return strings.TrimSpace(lines[1])
}

type anchorCandidate struct {
	kind      string
	sock      string
	display   string
	elsewhere bool
}

func orderAnchorCandidates(ours string, all []anchorCandidate) []anchorCandidate {
	ours = waylandDisplayName(ours)
	out := make([]anchorCandidate, len(all))
	copy(out, all)
	for i := range out {
		out[i].elsewhere = ours != "" && out[i].display != "" && out[i].display != ours
	}
	sort.SliceStable(out, func(i, j int) bool { return !out[i].elsewhere && out[j].elsewhere })
	return out
}

func anchorCandidates() []anchorCandidate {
	var all []anchorCandidate
	if s := roadbedSocket(); s != "" {
		all = append(all, anchorCandidate{kind: "roadbed", sock: s, display: niriLikeDisplay(s)})
	}
	if s := niriSocket(); s != "" {
		all = append(all, anchorCandidate{kind: "niri", sock: s, display: niriLikeDisplay(s)})
	}
	if s := hyprSocket(); s != "" {
		all = append(all, anchorCandidate{kind: "hyprland", sock: s, display: hyprDisplay(s)})
	}
	return orderAnchorCandidates(os.Getenv("WAYLAND_DISPLAY"), all)
}

func hasIPCErr(raw json.RawMessage) bool {
	trimmed := strings.TrimSpace(string(raw))
	return trimmed != "" && trimmed != "null"
}

func matchesBarLayer(layerNS, ns string) bool {
	if layerNS == ns {
		return true
	}
	return (ns == "" || ns == "waybar") && layerNS == gantryBarNamespace
}

func clampFloat(v, lo, hi float64) float64 {
	if v < lo {
		v = lo
	}
	if v > hi {
		v = hi
	}
	return v
}

func niriQuery(sock, req string) ([]byte, error) {
	conn, err := net.DialTimeout("unix", sock, 500*time.Millisecond)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(800 * time.Millisecond))
	if _, err := conn.Write([]byte(`"` + req + "\"\n")); err != nil {
		return nil, err
	}
	b, err := bufio.NewReader(io.LimitReader(conn, 1<<20)).ReadBytes('\n')
	if err == io.EOF && len(b) > 0 {
		return b, nil
	}
	return b, err
}

// ComputeNiriAnchor builds a centered anchor on the focused Niri output.
// Niri IPC does not expose cursor coordinates; click-anchored launches come
// through the bar-anchor handoff instead.
func ComputeNiriAnchor(focusedJSON []byte, center bool) (Anchor, error) {
	var reply struct {
		Ok *struct {
			FocusedOutput *struct {
				Name    string `json:"name"`
				Logical *struct {
					Width  float64 `json:"width"`
					Height float64 `json:"height"`
				} `json:"logical"`
			} `json:"FocusedOutput"`
		} `json:"Ok"`
		Err json.RawMessage `json:"Err"`
	}
	if err := json.Unmarshal(focusedJSON, &reply); err != nil {
		return Anchor{}, err
	}
	if len(reply.Err) > 0 {
		return Anchor{}, errors.New("niri: " + string(reply.Err))
	}
	if reply.Ok == nil || reply.Ok.FocusedOutput == nil {
		return Anchor{}, errors.New("no focused output")
	}
	out := reply.Ok.FocusedOutput
	if out.Logical == nil {
		return Anchor{}, errors.New(out.Name + " is off")
	}
	w, h := out.Logical.Width, out.Logical.Height
	_ = center
	return Anchor{
		Monitor: out.Name,
		Edge:    "bottom",
		X:       w / 2,
		Y:       h / 2,
		Width:   w,
		Height:  h,
		Center:  true,
	}, nil
}

type roadbedLayer struct {
	Namespace string  `json:"namespace"`
	Output    string  `json:"output"`
	Layer     string  `json:"layer"`
	X         float64 `json:"x"`
	Y         float64 `json:"y"`
	Width     float64 `json:"width"`
	Height    float64 `json:"height"`
	PID       *int    `json:"pid"`
}

// ComputeRoadbedAnchor computes an anchor from Roadbed v0.2.0 RoadbedInfo,
// Outputs, and RoadbedLayers IPC replies. Missing cursor coordinates (v0.1.0)
// or a missing/error RoadbedLayers payload returns an error so callers fall
// back cleanly to FocusedOutput.
func ComputeRoadbedAnchor(infoJSON, outputsJSON, layersJSON []byte, ns string, center bool) (Anchor, error) {
	var infoReply struct {
		Ok *struct {
			RoadbedInfo *struct {
				Locked           *bool    `json:"locked"`
				HonorsActivation *bool    `json:"honors_activation"`
				CursorX          *float64 `json:"cursor_x"`
				CursorY          *float64 `json:"cursor_y"`
			} `json:"RoadbedInfo"`
		} `json:"Ok"`
		Err json.RawMessage `json:"Err"`
	}
	if err := json.Unmarshal(infoJSON, &infoReply); err != nil {
		return Anchor{}, err
	}
	if hasIPCErr(infoReply.Err) {
		return Anchor{}, errors.New("roadbed info: " + string(infoReply.Err))
	}
	if infoReply.Ok == nil || infoReply.Ok.RoadbedInfo == nil {
		return Anchor{}, errors.New("missing RoadbedInfo")
	}
	info := infoReply.Ok.RoadbedInfo
	if info.CursorX == nil || info.CursorY == nil {
		return Anchor{}, errors.New("roadbed v0.1.0 missing cursor coordinates")
	}

	var layersReply struct {
		Ok *struct {
			RoadbedLayers *[]roadbedLayer `json:"RoadbedLayers"`
		} `json:"Ok"`
		Err json.RawMessage `json:"Err"`
	}
	if err := json.Unmarshal(layersJSON, &layersReply); err != nil {
		return Anchor{}, err
	}
	if hasIPCErr(layersReply.Err) {
		return Anchor{}, errors.New("roadbed layers: " + string(layersReply.Err))
	}
	if layersReply.Ok == nil || layersReply.Ok.RoadbedLayers == nil {
		return Anchor{}, errors.New("missing RoadbedLayers")
	}

	var outReply struct {
		Ok *struct {
			Outputs map[string]struct {
				Name    string `json:"name"`
				Logical *struct {
					X      float64 `json:"x"`
					Y      float64 `json:"y"`
					Width  float64 `json:"width"`
					Height float64 `json:"height"`
				} `json:"logical"`
			} `json:"Outputs"`
		} `json:"Ok"`
		Err json.RawMessage `json:"Err"`
	}
	if err := json.Unmarshal(outputsJSON, &outReply); err != nil {
		return Anchor{}, err
	}
	if hasIPCErr(outReply.Err) {
		return Anchor{}, errors.New("roadbed outputs: " + string(outReply.Err))
	}
	if outReply.Ok == nil || outReply.Ok.Outputs == nil {
		return Anchor{}, errors.New("missing Outputs")
	}

	keys := make([]string, 0, len(outReply.Ok.Outputs))
	for k := range outReply.Ok.Outputs {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	cursorX, cursorY := *info.CursorX, *info.CursorY
	var (
		matchedName string
		ox, oy      float64
		w, h        float64
		found       bool
	)
	for _, k := range keys {
		out := outReply.Ok.Outputs[k]
		if out.Logical == nil {
			continue
		}
		lw, lh := out.Logical.Width, out.Logical.Height
		if lw <= 0 || lh <= 0 {
			continue
		}
		if cursorX >= out.Logical.X && cursorX < out.Logical.X+lw &&
			cursorY >= out.Logical.Y && cursorY < out.Logical.Y+lh {
			matchedName = out.Name
			if matchedName == "" {
				matchedName = k
			}
			ox, oy, w, h = out.Logical.X, out.Logical.Y, lw, lh
			found = true
			break
		}
	}
	if !found {
		return Anchor{}, errors.New("cursor outside all outputs")
	}

	cx, cy := w/2, h/2
	if !center {
		cx, cy = cursorX-ox, cursorY-oy
	}

	edge := ""
	var reserved [4]float64
	for _, l := range *layersReply.Ok.RoadbedLayers {
		if l.Width <= 0 || l.Height <= 0 || !matchesBarLayer(l.Namespace, ns) {
			continue
		}
		if l.Output != "" {
			if l.Output != matchedName {
				continue
			}
		} else {
			midX, midY := l.X+l.Width/2, l.Y+l.Height/2
			if !(midX >= ox && midX < ox+w && midY >= oy && midY < oy+h) {
				continue
			}
		}
		bx, by := l.X-ox, l.Y-oy
		switch {
		case l.Width >= l.Height && by+l.Height/2 < h/2:
			edge = "top"
			reserved = [4]float64{0, clampFloat(by+l.Height, l.Height, h), 0, 0}
		case l.Width >= l.Height:
			edge = "bottom"
			reserved = [4]float64{0, 0, 0, clampFloat(h-by, l.Height, h)}
		case bx+l.Width/2 < w/2:
			edge = "left"
			reserved = [4]float64{clampFloat(bx+l.Width, l.Width, w), 0, 0, 0}
		default:
			edge = "right"
			reserved = [4]float64{0, 0, clampFloat(w-bx, l.Width, w), 0}
		}
	}
	if edge == "" {
		edge = "bottom"
	}
	return Anchor{
		Monitor:  matchedName,
		Edge:     edge,
		X:        cx,
		Y:        cy,
		Width:    w,
		Height:   h,
		Reserved: reserved,
		Center:   center,
	}, nil
}

func roadbedAnchor(sock string, center bool) (Anchor, bool) {
	return roadbedAnchorFor(sock, gantryBarNamespace, center)
}

func roadbedAnchorFor(sock, ns string, center bool) (Anchor, bool) {
	if sock == "" {
		return Anchor{}, false
	}
	info, errInfo := niriQuery(sock, "RoadbedInfo")
	layers, errLayers := niriQuery(sock, "RoadbedLayers")
	outputs, errOutputs := niriQuery(sock, "Outputs")
	if errInfo == nil && errLayers == nil && errOutputs == nil {
		if a, err := ComputeRoadbedAnchor(info, outputs, layers, ns, center); err == nil {
			return a, true
		}
	}
	return niriAnchor(sock, center)
}

func niriAnchor(sock string, center bool) (Anchor, bool) {
	if sock == "" {
		return Anchor{}, false
	}
	focused, err := niriQuery(sock, "FocusedOutput")
	if err != nil {
		return Anchor{}, false
	}
	a, err := ComputeNiriAnchor(focused, center)
	return a, err == nil
}

// NiriAnchor queries Niri's IPC socket for the focused output.
func NiriAnchor(center bool) (Anchor, bool) {
	return niriAnchor(niriSocket(), center)
}

// ResolveAnchor returns the anchor for opening Signal Box: bar-anchor click
// handoff when not centered, then Roadbed (with cursor and bar layer lookup),
// Niri focused output, or Hyprland ordered by WAYLAND_DISPLAY. When center is
// requested and no compositor answers, it returns a bare centered anchor so
// any previously cached icon anchor is overridden.
func ResolveAnchor(ns string, center bool) (Anchor, bool) {
	if !center {
		if a, ok := handoffAnchor(false); ok {
			return a, true
		}
	}
	failedRoadbed := map[string]bool{}
	for _, c := range anchorCandidates() {
		switch c.kind {
		case "roadbed":
			if a, ok := roadbedAnchorFor(c.sock, ns, center); ok {
				return a, true
			}
			failedRoadbed[c.sock] = true
		case "niri":
			if failedRoadbed[c.sock] {
				continue
			}
			if a, ok := niriAnchor(c.sock, center); ok {
				return a, true
			}
		case "hyprland":
			if a, ok := hyprAnchorAt(c.sock, ns, center); ok {
				return a, true
			}
		}
	}
	if center {
		return Anchor{Center: true}, true
	}
	return Anchor{}, false
}

// hyprSocket is Hyprland's request socket, or "" outside Hyprland.
func hyprSocket() string {
	sig := os.Getenv("HYPRLAND_INSTANCE_SIGNATURE")
	if sig == "" {
		return ""
	}
	var candidates []string
	if rt := os.Getenv("XDG_RUNTIME_DIR"); rt != "" {
		candidates = append(candidates, filepath.Join(rt, "hypr", sig, ".socket.sock"))
	}
	candidates = append(candidates, filepath.Join("/tmp/hypr", sig, ".socket.sock"))
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return ""
}

// hyprQuery sends one request to Hyprland's socket and returns the reply.
func hyprQuery(sock, cmd string) ([]byte, error) {
	conn, err := net.DialTimeout("unix", sock, 500*time.Millisecond)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(800 * time.Millisecond))
	if _, err := conn.Write([]byte(cmd)); err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(conn, 4<<20))
}

func hyprAnchorAt(sock, ns string, center bool) (Anchor, bool) {
	if sock == "" {
		return Anchor{}, false
	}
	monitors, err := hyprQuery(sock, "j/monitors")
	if err != nil {
		return Anchor{}, false
	}
	var cursor, layers []byte
	if !center {
		cursor, _ = hyprQuery(sock, "j/cursorpos")
	}
	layers, _ = hyprQuery(sock, "j/layers")
	a, err := ComputeAnchor(cursor, monitors, layers, ns, center)
	return a, err == nil
}

// HyprAnchor asks Hyprland where the cursor and the bar (layer namespace
// ns) are. ok is false outside Hyprland. With center, the anchor only
// names the monitor and the panel opens in its middle.
func HyprAnchor(ns string, center bool) (Anchor, bool) {
	return hyprAnchorAt(hyprSocket(), ns, center)
}

type hyprMonitor struct {
	Name      string    `json:"name"`
	X         float64   `json:"x"`
	Y         float64   `json:"y"`
	Width     float64   `json:"width"`
	Height    float64   `json:"height"`
	Scale     float64   `json:"scale"`
	Transform int       `json:"transform"`
	Reserved  []float64 `json:"reserved"`
	Focused   bool      `json:"focused"`
}

// logical is the monitor's size in layout pixels.
func (m hyprMonitor) logical() (float64, float64) {
	s := m.Scale
	if s <= 0 {
		s = 1
	}
	w, h := m.Width/s, m.Height/s
	if m.Transform%2 == 1 {
		return h, w
	}
	return w, h
}

func (m hyprMonitor) contains(x, y float64) bool {
	w, h := m.logical()
	return x >= m.X && x < m.X+w && y >= m.Y && y < m.Y+h
}

type hyprLayer struct {
	X, Y, W, H float64
	Namespace  string `json:"namespace"`
}

// ComputeAnchor works the anchor out of raw Hyprland replies: the monitor
// under the cursor, the click in its coordinates, and the bar's edge from
// its layer surface (or, with no bar found, the edge with the most
// reserved space).
func ComputeAnchor(cursorJSON, monitorsJSON, layersJSON []byte, ns string, center bool) (Anchor, error) {
	var monitors []hyprMonitor
	if err := json.Unmarshal(monitorsJSON, &monitors); err != nil {
		return Anchor{}, err
	}
	if len(monitors) == 0 {
		return Anchor{}, errors.New("no monitors")
	}
	var cursor *struct{ X, Y float64 }
	if len(cursorJSON) > 0 {
		var c struct{ X, Y float64 }
		if json.Unmarshal(cursorJSON, &c) == nil {
			cursor = &c
		}
	}
	mon := -1
	if cursor != nil {
		for i, m := range monitors {
			if m.contains(cursor.X, cursor.Y) {
				mon = i
				break
			}
		}
	}
	if mon < 0 {
		for i, m := range monitors {
			if m.Focused {
				mon = i
				break
			}
		}
	}
	if mon < 0 {
		mon = 0
	}
	m := monitors[mon]
	w, h := m.logical()
	var reserved [4]float64
	for i := 0; i < 4 && i < len(m.Reserved); i++ {
		reserved[i] = m.Reserved[i]
	}
	cx, cy := w/2, h/2
	if cursor != nil && !center {
		cx, cy = cursor.X-m.X, cursor.Y-m.Y
	}

	var layers map[string]struct {
		Levels map[string][]hyprLayer `json:"levels"`
	}
	_ = json.Unmarshal(layersJSON, &layers)
	edge := ""
	if ml, ok := layers[m.Name]; ok {
		for _, level := range ml.Levels {
			for _, l := range level {
				if l.Namespace != ns && !(ns == "waybar" && l.Namespace == gantryBarNamespace) {
					continue
				}
				bx, by := l.X-m.X, l.Y-m.Y
				switch {
				case l.W >= l.H && by+l.H/2 < h/2:
					edge = "top"
				case l.W >= l.H:
					edge = "bottom"
				case bx+l.W/2 < w/2:
					edge = "left"
				default:
					edge = "right"
				}
			}
		}
	}
	if edge == "" {
		edge = "bottom"
		best := 0.0
		for i, side := range []string{"left", "top", "right", "bottom"} {
			if reserved[i] > best {
				best, edge = reserved[i], side
			}
		}
	}
	return Anchor{
		Monitor: m.Name, Edge: edge, X: cx, Y: cy, Width: w, Height: h,
		Reserved: reserved, Center: center,
	}, nil
}
