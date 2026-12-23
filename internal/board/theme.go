package board

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Theme is what the panel takes from outside its own look, which is the
// drawers' shared one (bar-anchor's palette and look.css, built into
// ui.html). Empty fields keep the panel's defaults.
type Theme struct {
	// Font is the font family every drawer uses, from bar-anchor's
	// style.css.
	Font string `json:"font,omitempty"`
	// Vars are CSS custom property overrides (--panel, --fg, etc.) read from
	// $XDG_STATE_HOME/lamproom/theme.json.
	Vars map[string]string `json:"vars,omitempty"`
	// Light is true for light themes (such as Paper) so shadows soften.
	Light bool `json:"light,omitempty"`
	// Drawer carries suite-wide scale, auto-width, scrim, and opacity settings
	// from bar-anchor's config.toml via theme.json.
	Drawer *DrawerConfig `json:"drawer,omitempty"`
	// CSS is the user's own stylesheet, applied last.
	CSS string `json:"css,omitempty"`
}

// DrawerConfig mirrors the suite-wide drawer settings embedded in theme.json.
type DrawerConfig struct {
	Scale       string  `json:"scale,omitempty"`
	ScaleFactor float64 `json:"scale_factor,omitempty"`
	AutoWidth   bool    `json:"auto_width"`
	Scrim       string  `json:"scrim,omitempty"`
	PanelAlpha  float64 `json:"panel_alpha,omitempty"`
}

var (
	cssComment = regexp.MustCompile(`(?s)/\*.*?\*/`)
	cssRule    = regexp.MustCompile(`(?s)([^{}]+)\{([^{}]*)\}`)
)

// DrawerFont reads the font family a bar-anchor style.css gives every
// drawer: the last font-family on a rule for window.drawer itself (not
// something inside it), as GTK would apply it.
func DrawerFont(css string) string {
	css = cssComment.ReplaceAllString(css, "")
	font := ""
	for _, m := range cssRule.FindAllStringSubmatch(css, -1) {
		// A rule's selector starts after any statement before it
		// (@define-color ...;, @import ...;).
		sel := m[1]
		if i := strings.LastIndexByte(sel, ';'); i >= 0 {
			sel = sel[i+1:]
		}
		drawer := false
		for _, s := range strings.Split(sel, ",") {
			if strings.TrimSpace(s) == "window.drawer" {
				drawer = true
			}
		}
		if f := declarations(m[2])["font-family"]; drawer && f != "" {
			font = f
		}
	}
	return font
}

func declarations(body string) map[string]string {
	out := map[string]string{}
	for _, d := range strings.Split(body, ";") {
		k, v, ok := strings.Cut(d, ":")
		if !ok {
			continue
		}
		out[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
	}
	return out
}

// DrawersCSS is bar-anchor's stylesheet for every drawer,
// ~/.config/bar-anchor/style.css.
func DrawersCSS(home string) string {
	dir := os.Getenv("XDG_CONFIG_HOME")
	if dir == "" || !filepath.IsAbs(dir) {
		dir = filepath.Join(home, ".config")
	}
	return filepath.Join(dir, "bar-anchor", "style.css")
}

// LamproomThemePath returns $XDG_STATE_HOME/lamproom/theme.json (or
// ~/.local/state/lamproom/theme.json), honoring BAR_ANCHOR_STATE_DIR.
func LamproomThemePath(home string) string {
	if ov := os.Getenv("BAR_ANCHOR_STATE_DIR"); ov != "" && filepath.IsAbs(ov) {
		return filepath.Join(ov, "theme.json")
	}
	dir := os.Getenv("XDG_STATE_HOME")
	if dir == "" || !filepath.IsAbs(dir) {
		dir = filepath.Join(home, ".local", "state")
	}
	return filepath.Join(dir, "lamproom", "theme.json")
}

type rawDrawerConfig struct {
	Scale       string   `json:"scale"`
	ScaleFactor *float64 `json:"scale_factor"`
	AutoWidth   *bool    `json:"auto_width"`
	Scrim       string   `json:"scrim"`
	PanelAlpha  *float64 `json:"panel_alpha"`
}

type lamproomThemeDoc struct {
	Theme  string            `json:"theme"`
	Light  bool              `json:"light"`
	Colors map[string]string `json:"colors"`
	Drawer *rawDrawerConfig  `json:"drawer"`
}

// LoadPalette reads CSS custom property overrides from a Lamproom theme.json.
func LoadPalette(path string) (vars map[string]string, light bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	var doc lamproomThemeDoc
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, false
	}
	if len(doc.Colors) == 0 {
		return nil, doc.Light
	}
	keys := map[string]string{
		"panel_rgba": "--panel",
		"border":     "--border",
		"tile":       "--tile",
		"tile_hover": "--tile-hover",
		"menu":       "--menu",
		"well":       "--well",
		"track":      "--track",
		"fg":         "--fg",
		"bright":     "--bright",
		"dim":        "--dim",
		"ink":        "--ink",
		"accent":     "--accent",
		"go":         "--go",
		"caution":    "--caution",
		"burn":       "--burn",
		"stop":       "--stop",
		"frost":      "--frost",
		"violet":       "--violet",
		"idle":         "--idle",
		"hint":         "--hint",
		"scrim_subtle": "--scrim-subtle",
		"scrim_strong": "--scrim-strong",
	}
	out := make(map[string]string, len(keys))
	for src, dst := range keys {
		if v := strings.TrimSpace(doc.Colors[src]); v != "" {
			out[dst] = v
		}
	}
	if _, ok := out["--panel"]; !ok {
		if v := strings.TrimSpace(doc.Colors["panel"]); v != "" {
			out["--panel"] = v
		}
	}
	if len(out) == 0 {
		return nil, doc.Light
	}
	return out, doc.Light
}

// LoadDrawer reads suite-wide drawer config from a Lamproom theme.json.
// Returns nil when the file is missing, invalid, or omits the drawer block.
func LoadDrawer(path string) *DrawerConfig {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var doc lamproomThemeDoc
	if err := json.Unmarshal(b, &doc); err != nil || doc.Drawer == nil {
		return nil
	}
	raw := doc.Drawer
	cfg := &DrawerConfig{
		Scale:       strings.TrimSpace(raw.Scale),
		ScaleFactor: 1.0,
		AutoWidth:   true,
		Scrim:       strings.TrimSpace(raw.Scrim),
		PanelAlpha:  1.0,
	}
	if cfg.Scale == "" {
		cfg.Scale = "default"
	}
	if raw.ScaleFactor != nil && *raw.ScaleFactor >= 0.8 && *raw.ScaleFactor <= 1.6 {
		cfg.ScaleFactor = *raw.ScaleFactor
	}
	if raw.AutoWidth != nil {
		cfg.AutoWidth = *raw.AutoWidth
	}
	switch cfg.Scrim {
	case "off", "subtle", "strong":
	default:
		cfg.Scrim = "strong"
	}
	if raw.PanelAlpha != nil && *raw.PanelAlpha >= 0.5 && *raw.PanelAlpha <= 1.0 {
		cfg.PanelAlpha = *raw.PanelAlpha
	}
	return cfg
}

// LoadTheme builds the panel's theme: the drawers' font from drawersCSS,
// active palette tokens from Lamproom's theme.json, and the user's own
// userCSS on top.
func LoadTheme(drawersCSS, userCSS string) Theme {
	home, _ := os.UserHomeDir()
	return LoadThemeWithPalette(drawersCSS, userCSS, LamproomThemePath(home))
}

// LoadThemeWithPalette is like LoadTheme with an explicit theme.json path.
func LoadThemeWithPalette(drawersCSS, userCSS, paletteJSON string) Theme {
	var t Theme
	if b, err := os.ReadFile(drawersCSS); err == nil {
		t.Font = DrawerFont(string(b))
	}
	if paletteJSON != "" {
		t.Vars, t.Light = LoadPalette(paletteJSON)
		t.Drawer = LoadDrawer(paletteJSON)
	}
	if b, err := os.ReadFile(userCSS); err == nil {
		t.CSS = string(b)
	}
	return t
}
