package board

import (
	"os"
	"path/filepath"

	"github.com/BurntSushi/toml"

	"github.com/Lamproom/credential-broker/internal/zone"
)

// BrowserRouteSummary describes one domain-to-Chrome-profile routing rule.
type BrowserRouteSummary struct {
	Zone     string   `json:"zone"`
	Profile  string   `json:"profile"`
	Patterns []string `json:"patterns"`
}

// BrowserRoutingStatus summarizes Lamproom defaults.toml [browser_routing].
type BrowserRoutingStatus struct {
	Configured     bool                  `json:"configured"`
	DefaultProfile string                `json:"default_profile,omitempty"`
	Rules          []BrowserRouteSummary `json:"rules,omitempty"`
}

// HygieneStatus carries non-secret workstation firewall and routing checks.
type HygieneStatus struct {
	Git     zone.GitHygiene      `json:"git"`
	Browser BrowserRoutingStatus `json:"browser"`
}

// FenceStatus summarizes sandbox availability and runtime toggle state.
type FenceStatus struct {
	Enabled     bool   `json:"enabled"`
	Source      string `json:"source,omitempty"`
	Backend     string `json:"backend,omitempty"`
	Bwrap       bool   `json:"bwrap"`
	Landlock    bool   `json:"landlock"`
	LandlockABI int    `json:"landlock_abi,omitempty"`
}

// LoadBrowserRouting reads [browser_routing] from ~/.config/lamproom/defaults.toml.
func LoadBrowserRouting(home string) BrowserRoutingStatus {
	var out BrowserRoutingStatus
	if home == "" {
		return out
	}
	cfgDir := os.Getenv("XDG_CONFIG_HOME")
	if cfgDir == "" || !filepath.IsAbs(cfgDir) {
		cfgDir = filepath.Join(home, ".config")
	}
	data, err := os.ReadFile(filepath.Join(cfgDir, "lamproom", "defaults.toml"))
	if err != nil {
		return out
	}
	var doc struct {
		BrowserRouting struct {
			DefaultProfile string `toml:"default_profile"`
			Rules          []struct {
				Zone     string   `toml:"zone"`
				Profile  string   `toml:"profile"`
				Patterns []string `toml:"patterns"`
			} `toml:"rules"`
		} `toml:"browser_routing"`
	}
	if _, err := toml.Decode(string(data), &doc); err != nil {
		return out
	}
	if len(doc.BrowserRouting.Rules) == 0 && doc.BrowserRouting.DefaultProfile == "" {
		return out
	}
	out.Configured = true
	out.DefaultProfile = doc.BrowserRouting.DefaultProfile
	for _, r := range doc.BrowserRouting.Rules {
		out.Rules = append(out.Rules, BrowserRouteSummary{
			Zone:     r.Zone,
			Profile:  r.Profile,
			Patterns: r.Patterns,
		})
	}
	return out
}
