package board

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Theme is what the panel takes from outside its own look, which is the
// drawers' shared one (bar-anchor's palette and look.css, built into
// ui.html). Empty fields keep the panel's defaults.
type Theme struct {
	// Name is the active Lamproom theme slug (nord, paper, etc.).
	Name string `json:"name,omitempty"`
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
	return drawerDeclaration(css, "font-family", func(sel string) bool { return sel == "window.drawer" })
}

// cssAlpha is a color of the palette made see-through: alpha(@ba_menu, 0.85).
var cssAlpha = regexp.MustCompile(`^alpha\(\s*@\w+\s*,\s*([0-9.]+)\s*\)$`)

// DrawerAlpha reads how solid a bar-anchor style.css makes every drawer's
// panel, from the last background it gives window.drawer's .panel. ok is
// false when it sets none, or one that is not a see-through palette color.
func DrawerAlpha(css string) (alpha float64, ok bool) {
	panel := func(sel string) bool {
		parts := strings.Fields(strings.ReplaceAll(sel, ">", " "))
		return len(parts) == 2 && strings.HasPrefix(parts[0]+".", "window.drawer.") && parts[1] == ".panel"
	}
	bg := drawerDeclaration(css, "background-color", panel)
	if b := drawerDeclaration(css, "background", panel); b != "" {
		bg = b
	}
	m := cssAlpha.FindStringSubmatch(bg)
	if m == nil {
		return 0, false
	}
	a, err := strconv.ParseFloat(m[1], 64)
	return a, err == nil && a >= 0.5 && a <= 1
}

// drawerDeclaration is the last value css gives property on a rule with a
// selector that matches.
func drawerDeclaration(css, property string, matches func(sel string) bool) string {
	css = cssComment.ReplaceAllString(css, "")
	value := ""
	for _, m := range cssRule.FindAllStringSubmatch(css, -1) {
		// A rule's selector starts after any statement before it
		// (@define-color ...;, @import ...;).
		sel := m[1]
		if i := strings.LastIndexByte(sel, ';'); i >= 0 {
			sel = sel[i+1:]
		}
		drawer := false
		for _, s := range strings.Split(sel, ",") {
			if matches(strings.TrimSpace(s)) {
				drawer = true
			}
		}
		if v := declarations(m[2])[property]; drawer && v != "" {
			value = v
		}
	}
	return value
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

// SuiteConfig is bar-anchor's settings for every drawer,
// ~/.config/bar-anchor/config.toml.
func SuiteConfig(home string) string {
	return filepath.Join(filepath.Dir(DrawersCSS(home)), "config.toml")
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
	vars, light, _ = loadPaletteWithName(path)
	return vars, light
}

func loadPaletteWithName(path string) (vars map[string]string, light bool, name string) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, false, ""
	}
	var doc lamproomThemeDoc
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, false, ""
	}
	if len(doc.Colors) == 0 {
		return nil, doc.Light, strings.TrimSpace(doc.Theme)
	}
	keys := map[string]string{
		"panel_rgba":   "--panel",
		"rail":         "--rail",
		"border":       "--border",
		"tile":         "--tile",
		"tile_hover":   "--tile-hover",
		"menu":         "--menu",
		"well":         "--well",
		"track":        "--track",
		"fg":           "--fg",
		"bright":       "--bright",
		"dim":          "--dim",
		"ink":          "--ink",
		"accent":       "--accent",
		"go":           "--go",
		"caution":      "--caution",
		"burn":         "--burn",
		"stop":         "--stop",
		"frost":        "--frost",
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
		return nil, doc.Light, strings.TrimSpace(doc.Theme)
	}
	return out, doc.Light, strings.TrimSpace(doc.Theme)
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
	css, _ := os.ReadFile(drawersCSS)
	t.Font = DrawerFont(string(css))
	if paletteJSON != "" {
		t.Vars, t.Light, t.Name = loadPaletteWithName(paletteJSON)
		t.Drawer = LoadDrawer(paletteJSON)
	}
	// The stylesheet goes on top of the config, as it does for GTK.
	if a, ok := DrawerAlpha(string(css)); ok {
		if t.Drawer == nil {
			t.Drawer = &DrawerConfig{Scale: "default", ScaleFactor: 1, AutoWidth: true, Scrim: "strong"}
		}
		t.Drawer.PanelAlpha = a
	}
	if b, err := os.ReadFile(userCSS); err == nil {
		t.CSS = string(b)
	}
	return t
}
