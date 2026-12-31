package outside

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// timeout is how long a compositor gets to answer, connecting included.
const timeout = 800 * time.Millisecond

// maxReply bounds a reply. A layers reply is a few kilobytes.
const maxReply = 16 << 20

const (
	hyprland = "Hyprland"
	roadbed  = "roadbed"
	niri     = "niri"
	sway     = "sway"
)

// candidate is a compositor with a socket here.
type candidate struct {
	name, socket string
	// display is the Wayland display it serves, "" when it does not say.
	display string
	// elsewhere: that display is not the one this process is on.
	elsewhere bool
}

// activeCandidate returns the first candidate whose IPC socket answers.
func activeCandidate() (candidate, bool) {
	for _, c := range candidates() {
		if conn, err := net.DialTimeout("unix", c.socket, timeout); err == nil {
			conn.Close()
			return c, true
		}
	}
	return candidate{}, false
}

// compositor is the compositor whose IPC answers here, or "".
//
// A compositor started inside another inherits the outer one's variables,
// so one that serves a different WAYLAND_DISPLAY than ours only counts when
// no other answers.
func compositor() string {
	if c, ok := activeCandidate(); ok {
		return c.name
	}
	return ""
}

// expectedCandidate returns the likeliest compositor candidate without dialing it.
func expectedCandidate() (candidate, bool) {
	all := candidates()
	if len(all) == 0 {
		return candidate{}, false
	}
	return all[0], true
}

// expectsHyprland says whether this session looks like Hyprland's, without
// asking it.
func expectsHyprland() bool {
	c, ok := expectedCandidate()
	return ok && c.name == hyprland
}

// expectsPresses says whether this session looks like a compositor that
// supports native click-through outside dismissal (Hyprland or Roadbed).
func expectsPresses() bool {
	c, ok := expectedCandidate()
	return ok && (c.name == hyprland || c.name == roadbed)
}

// candidates are the compositors with a socket here, the likeliest first.
func candidates() []candidate {
	var all []candidate
	if s := hyprSocket(); s != "" {
		all = append(all, candidate{name: hyprland, socket: s, display: hyprDisplay(s)})
	}
	if s := strings.TrimSpace(os.Getenv("ROADBED_SOCKET")); exists(s) {
		all = append(all, candidate{name: roadbed, socket: s, display: roadbedDisplay(s)})
	}
	if s := strings.TrimSpace(os.Getenv("NIRI_SOCKET")); exists(s) {
		all = append(all, candidate{name: niri, socket: s, display: niriDisplay(s)})
	}
	if s := strings.TrimSpace(os.Getenv("SWAYSOCK")); exists(s) {
		all = append(all, candidate{name: sway, socket: s})
	}
	return order(os.Getenv("WAYLAND_DISPLAY"), all)
}

func exists(path string) bool {
	if path == "" {
		return false
	}
	_, err := os.Stat(path)
	return err == nil
}

func order(ours string, all []candidate) []candidate {
	// It may be a path.
	ours = ours[strings.LastIndexByte(ours, '/')+1:]
	for i := range all {
		all[i].elsewhere = ours != "" && all[i].display != "" && all[i].display != ours
	}
	sort.SliceStable(all, func(i, j int) bool { return !all[i].elsewhere && all[j].elsewhere })
	return all
}

// hyprSocket is Hyprland's request socket, or "" outside Hyprland.
func hyprSocket() string {
	sig := os.Getenv("HYPRLAND_INSTANCE_SIGNATURE")
	if sig == "" {
		return ""
	}
	var dirs []string
	if rt := os.Getenv("XDG_RUNTIME_DIR"); rt != "" {
		dirs = append(dirs, rt)
	}
	for _, d := range append(dirs, "/tmp") {
		if s := filepath.Join(d, "hypr", sig, ".socket.sock"); exists(s) {
			return s
		}
	}
	return ""
}

// hyprDisplay is the Wayland display the Hyprland at sock serves: the
// second line of the lock file next to it.
func hyprDisplay(sock string) string {
	b, _ := os.ReadFile(filepath.Join(filepath.Dir(sock), "hyprland.lock"))
	lines := strings.Split(string(b), "\n")
	if len(lines) < 2 {
		return ""
	}
	return strings.TrimSpace(lines[1])
}

// roadbedDisplay reads the display out of roadbed.<display>.<pid>.sock, or
// niri.<display>.<pid>.sock in compatibility mode.
func roadbedDisplay(sock string) string {
	if name, ok := strings.CutPrefix(filepath.Base(sock), "roadbed."); ok {
		if name, ok = strings.CutSuffix(name, ".sock"); ok {
			if i := strings.LastIndexByte(name, '.'); i >= 0 {
				return name[:i]
			}
		}
		return ""
	}
	return niriDisplay(sock)
}

// niriDisplay reads the display out of niri.<display>.<pid>.sock.
func niriDisplay(sock string) string {
	name, ok := strings.CutPrefix(filepath.Base(sock), "niri.")
	if !ok {
		return ""
	}
	if name, ok = strings.CutSuffix(name, ".sock"); !ok {
		return ""
	}
	i := strings.LastIndexByte(name, '.')
	if i < 0 {
		return ""
	}
	return name[:i]
}

func hasIPCErr(raw json.RawMessage) bool {
	trimmed := strings.TrimSpace(string(raw))
	return trimmed != "" && trimmed != "null"
}

// roadbedQuery sends one line-framed JSON request to Roadbed and reads a
// single reply line. Roadbed keeps IPC connections open for subsequent
// requests, so do not read to EOF.
func roadbedQuery(sock, req string) ([]byte, error) {
	until := time.Now().Add(timeout)
	conn, err := net.DialTimeout("unix", sock, timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(until)
	if _, err := io.WriteString(conn, `"`+req+"\"\n"); err != nil {
		return nil, err
	}
	b, err := bufio.NewReader(io.LimitReader(conn, maxReply)).ReadBytes('\n')
	if err == io.EOF && len(b) > 0 {
		return b, nil
	}
	return b, err
}

func roadbedLayerLevel(l string) string {
	switch strings.ToLower(l) {
	case "background":
		return "0"
	case "bottom":
		return "1"
	case "top":
		return "2"
	case "overlay":
		return "3"
	default:
		return ""
	}
}

func parseRoadbedLayers(b []byte) ([]layer, error) {
	var reply struct {
		Ok *struct {
			RoadbedLayers *[]struct {
				Namespace string  `json:"namespace"`
				Output    string  `json:"output"`
				Layer     string  `json:"layer"`
				X         float64 `json:"x"`
				Y         float64 `json:"y"`
				Width     float64 `json:"width"`
				Height    float64 `json:"height"`
				PID       *int    `json:"pid"`
			} `json:"RoadbedLayers"`
		} `json:"Ok"`
		Err json.RawMessage `json:"Err"`
	}
	if err := json.Unmarshal(b, &reply); err != nil {
		return nil, err
	}
	if hasIPCErr(reply.Err) {
		return nil, errors.New("roadbed layers: " + string(reply.Err))
	}
	if reply.Ok == nil || reply.Ok.RoadbedLayers == nil {
		return nil, errors.New("missing RoadbedLayers")
	}
	all := make([]layer, 0, len(*reply.Ok.RoadbedLayers))
	for _, rl := range *reply.Ok.RoadbedLayers {
		pid := 0
		if rl.PID != nil {
			pid = *rl.PID
		}
		all = append(all, layer{
			X:         rl.X,
			Y:         rl.Y,
			W:         rl.Width,
			H:         rl.Height,
			Namespace: rl.Namespace,
			PID:       pid,
			level:     roadbedLayerLevel(rl.Layer),
		})
	}
	return all, nil
}

func roadbedLayersAt(sock string) ([]layer, error) {
	b, err := roadbedQuery(sock, "RoadbedLayers")
	if err != nil {
		return nil, err
	}
	return parseRoadbedLayers(b)
}

func parseRoadbedWindows(b []byte) ([]client, error) {
	var reply struct {
		Ok *struct {
			RoadbedWindowRects *[]struct {
				WindowID uint64  `json:"window_id"`
				AppID    string  `json:"app_id"`
				Title    string  `json:"title"`
				X        float64 `json:"x"`
				Y        float64 `json:"y"`
				Width    float64 `json:"width"`
				Height   float64 `json:"height"`
			} `json:"RoadbedWindowRects"`
		} `json:"Ok"`
		Err json.RawMessage `json:"Err"`
	}
	if err := json.Unmarshal(b, &reply); err != nil {
		return nil, err
	}
	if hasIPCErr(reply.Err) {
		return nil, errors.New("roadbed window rects: " + string(reply.Err))
	}
	if reply.Ok == nil || reply.Ok.RoadbedWindowRects == nil {
		return nil, errors.New("missing RoadbedWindowRects")
	}
	clients := make([]client, 0, len(*reply.Ok.RoadbedWindowRects))
	for _, w := range *reply.Ok.RoadbedWindowRects {
		clients = append(clients, client{
			Address:      strconv.FormatUint(w.WindowID, 10),
			Mapped:       true,
			At:           [2]float64{w.X, w.Y},
			Size:         [2]float64{w.Width, w.Height},
			Class:        w.AppID,
			InitialClass: w.AppID,
			Title:        w.Title,
			InitialTitle: w.Title,
		})
	}
	return clients, nil
}

func parseRoadbedFocusedID(b []byte) (string, bool) {
	var reply struct {
		Ok *struct {
			FocusedWindow *struct {
				ID uint64 `json:"id"`
			} `json:"FocusedWindow"`
		} `json:"Ok"`
		Err json.RawMessage `json:"Err"`
	}
	if err := json.Unmarshal(b, &reply); err != nil || hasIPCErr(reply.Err) || reply.Ok == nil || reply.Ok.FocusedWindow == nil {
		return "", false
	}
	return strconv.FormatUint(reply.Ok.FocusedWindow.ID, 10), true
}

// query sends Hyprland one request and returns the reply, in one deadline
// over the whole exchange.
func query(sock, request string) ([]byte, error) {
	until := time.Now().Add(timeout)
	conn, err := net.DialTimeout("unix", sock, timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(until)
	if _, err := io.WriteString(conn, request); err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(conn, maxReply))
}

// layer is one layer-shell surface, in layout coordinates.
type layer struct {
	X         float64 `json:"x"`
	Y         float64 `json:"y"`
	W         float64 `json:"w"`
	H         float64 `json:"h"`
	Namespace string  `json:"namespace"`
	PID       int     `json:"pid"`
	// level is "0" (background) to "3" (overlay).
	level string
}

func (l layer) contains(x, y float64) bool {
	return Rect{l.X, l.Y, l.W, l.H}.contains(x, y)
}

func parseLayers(b []byte) ([]layer, error) {
	var monitors map[string]struct {
		Levels map[string][]layer `json:"levels"`
	}
	if err := json.Unmarshal(b, &monitors); err != nil {
		return nil, err
	}
	var all []layer
	for _, m := range monitors {
		for level, ls := range m.Levels {
			for _, l := range ls {
				l.level = level
				all = append(all, l)
			}
		}
	}
	return all, nil
}

// client is one window, in layout coordinates.
type client struct {
	Address      string     `json:"address"`
	Mapped       bool       `json:"mapped"`
	At           [2]float64 `json:"at"`
	Size         [2]float64 `json:"size"`
	Class        string     `json:"class"`
	InitialClass string     `json:"initialClass"`
	Title        string     `json:"title"`
	InitialTitle string     `json:"initialTitle"`
}

func (c client) contains(p Press) bool {
	return Rect{c.At[0], c.At[1], c.Size[0], c.Size[1]}.contains(p.X, p.Y)
}

// request says whether this is broker's request window (broker-dialog).
func (c client) request() bool {
	const class, title = "broker", "broker request"
	return c.Class == class || c.InitialClass == class || c.Title == title || c.InitialTitle == title
}
