package board

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Lamproom/credential-broker/internal/audit"
	"github.com/Lamproom/credential-broker/internal/vault"
	"github.com/Lamproom/credential-broker/internal/zone"
)

// Input is everything a Snapshot is worked out from. The caller gathers
// it; building is pure, so it can be tested with made up logs.
type Input struct {
	Now    time.Time
	Host   string
	Home   string
	Zone   string
	Device string
	// Secrets are the vault's secrets (names, tiers, descriptions).
	Secrets []vault.Secret
	// Grants are the grants still in place: live ones, and changed ones
	// exec refuses because the secret changed since.
	Grants []GrantIn
	// Log is the audit log, oldest first.
	Log []audit.Entry
	// OlderLastUsed holds the last successful exec time per secret for
	// entries pruned before Log.
	OlderLastUsed map[string]time.Time
	Asks          []Ask
	Dismissed     Dismissed
	Locked        *Locked
	Config        *Config
	// Zones is the loaded work/personal trust-zone policy (optional).
	Zones *zone.Policy
	// Fence is the active sandbox capability and runtime toggle status.
	Fence FenceStatus
	// Hygiene holds git firewall and browser profile routing checks.
	Hygiene HygieneStatus
	// Alive reports whether a broker pid is still running, for runs the
	// log has no exit for yet. Nil treats them all as finished.
	Alive func(pid int) bool
}

// GrantIn is one grant in place.
type GrantIn struct {
	Name    string
	Expires time.Time
	Changed bool
}

// NoVaultTooltip is shown by the bar lamp and drawer before broker init runs.
const NoVaultTooltip = "No vault set up yet\nRun broker init --identity FILE to create one"

// Snapshot is what the lamp and the panel show.
type Snapshot struct {
	Now      time.Time   `json:"now"`
	Host     string      `json:"host"`
	Zone     string      `json:"zone"`
	Device   string      `json:"device,omitempty"`
	NoVault  bool        `json:"no_vault,omitempty"`
	Lamp     Lamp        `json:"lamp"`
	Grants   []GrantRow  `json:"grants"`
	Asks     []AskRow    `json:"asks"`
	Missed   []MissedRow `json:"missed"`
	Today    Today       `json:"today"`
	Register Register      `json:"register"`
	Vault    VaultView     `json:"vault"`
	Bundles  []BundleRow   `json:"bundles"`
	Blocked  []BlockedRow  `json:"blocked"`
	Zones    ZoneView      `json:"zones"`
	Fence    FenceStatus   `json:"fence"`
	Hygiene  HygieneStatus `json:"hygiene"`
}

// BlockedRow is an undismissed zone_blocked or fence_blocked event in the last 24h.
type BlockedRow struct {
	Key          string    `json:"key"`
	TS           time.Time `json:"ts"`
	Kind         string    `json:"kind"` // zone_blocked or fence_blocked
	Names        []string  `json:"names,omitempty"`
	Who          string    `json:"who"`
	Chain        []string  `json:"chain,omitempty"`
	Cwd          string    `json:"cwd,omitempty"`
	Cmd          string    `json:"cmd,omitempty"`
	ContextZone  string    `json:"context_zone,omitempty"`
	SecretZone   string    `json:"secret_zone,omitempty"`
	FenceBackend string    `json:"fence_backend,omitempty"`
	FenceRoot    string    `json:"fence_root,omitempty"`
	Reason       string    `json:"reason,omitempty"`
}

// ZoneView holds the work vs personal zone matrix for Tier 5 Open Mode.
type ZoneView struct {
	Mode          string        `json:"mode"`
	Exists        bool          `json:"exists"`
	Source        string        `json:"source,omitempty"`
	Work          ZoneSummary   `json:"work"`
	Personal      ZoneSummary   `json:"personal"`
	SharedCount   int           `json:"shared_count"`
	UntaggedCount int           `json:"untagged_count"`
	Matrix        ZoneMatrix    `json:"matrix"`
	Policy        *zone.Policy  `json:"policy,omitempty"`
	SharedNames   []string      `json:"shared_names"`
	UntaggedNames []string      `json:"untagged_names"`
}

type ZoneSummary struct {
	GitEmail      string   `json:"git_email,omitempty"`
	ChromeProfile string   `json:"chrome_profile,omitempty"`
	GitRemotes    []string `json:"git_remotes,omitempty"`
	Paths         []string `json:"paths,omitempty"`
	TotalSecrets  int      `json:"total_secrets"`
	LiveSecrets   int      `json:"live_secrets"`
	SecretNames   []string `json:"secret_names"`
}

type ZoneMatrix struct {
	WorkToWork         int `json:"work_to_work"`
	WorkToPersonal     int `json:"work_to_personal"`
	PersonalToWork     int `json:"personal_to_work"`
	PersonalToPersonal int `json:"personal_to_personal"`
}

// BuildNoVault returns a calm empty snapshot for a machine before broker init.
func BuildNoVault(host string, cfg *Config, now time.Time) Snapshot {
	if cfg == nil {
		cfg = &Config{}
		cfg.Defaults()
	}
	return Snapshot{
		Now:     now,
		Host:    host,
		NoVault: true,
		Lamp: Lamp{
			Level:   "quiet",
			Tooltip: NoVaultTooltip,
		},
		Grants:   []GrantRow{},
		Asks:     []AskRow{},
		Missed:   []MissedRow{},
		Bundles:  []BundleRow{},
		Blocked:  []BlockedRow{},
		Zones:    ZoneView{Mode: zone.ModeOff, Work: ZoneSummary{SecretNames: []string{}}, Personal: ZoneSummary{SecretNames: []string{}}, SharedNames: []string{}, UntaggedNames: []string{}},
		Register: Register{Strip: []StripMark{}, Episodes: []Episode{}},
		Vault:    VaultView{Rows: []VaultRow{}},
	}
}

// Lamp is the bar icon's state. Level is one of quiet, live, ending,
// night, open, asking, missed, locked.
type Lamp struct {
	Level   string  `json:"level"`
	Count   int     `json:"count"`
	Frac    float64 `json:"frac"`
	Tooltip string  `json:"tooltip"`
}

type GrantRow struct {
	ID       string     `json:"id"`
	Names    []string   `json:"names"`
	Bundle   string     `json:"bundle,omitempty"`
	Granted  time.Time  `json:"granted"`
	Expires  time.Time  `json:"expires"`
	Total    int64      `json:"total"`
	Who      string     `json:"who"`
	Cwd      string     `json:"cwd,omitempty"`
	Reason   string     `json:"reason,omitempty"`
	Via      string     `json:"via,omitempty"`
	Runs     int        `json:"runs"`
	LastUsed *time.Time `json:"last_used,omitempty"`
	Spark    []int      `json:"spark"`
	Changed  bool       `json:"changed,omitempty"`
	Zone     string     `json:"zone,omitempty"`
}

type AskRow struct {
	Names    []string  `json:"names"`
	For      string    `json:"for"`
	Reason   string    `json:"reason,omitempty"`
	Who      string    `json:"who"`
	Chain    string    `json:"chain"`
	Cwd      string    `json:"cwd,omitempty"`
	Cmd      string    `json:"cmd,omitempty"`
	Deadline time.Time `json:"deadline"`
	Queued   bool      `json:"queued,omitempty"`
	Extend   bool      `json:"extend,omitempty"`
}

type MissedRow struct {
	Key     string    `json:"key"`
	TS      time.Time `json:"ts"`
	Names   []string  `json:"names"`
	For     string    `json:"for"`
	Reason  string    `json:"reason,omitempty"`
	Who     string    `json:"who"`
	Cwd     string    `json:"cwd,omitempty"`
	Retries int       `json:"retries"`
}

type Today struct {
	Answered int `json:"answered"`
	Missed   int `json:"missed"`
	Runs     int `json:"runs"`
}

type Register struct {
	Strip    []StripMark `json:"strip"`
	Episodes []Episode   `json:"episodes"`
}

// StripMark is one tick on the 24 hour strip: T is Unix seconds.
type StripMark struct {
	T int64  `json:"t"`
	K string `json:"k"`
}

// Episode is a run of related log lines read as one: the runs one agent
// made with the same secrets in the same directory, or a single grant,
// miss, denial or revoke. Kind is run, grant, missed, denied, revoke,
// lock, or change.
type Episode struct {
	Start        time.Time `json:"start"`
	End          time.Time `json:"end"`
	Kind         string    `json:"kind"`
	Names        []string  `json:"names"`
	Who          string    `json:"who,omitempty"`
	Chain        []string  `json:"chain,omitempty"`
	Cwd          string    `json:"cwd,omitempty"`
	Cmd          string    `json:"cmd,omitempty"`
	Runs         int       `json:"runs,omitempty"`
	Failed       int       `json:"failed,omitempty"`
	Why          string    `json:"why,omitempty"`
	Detail       string    `json:"detail,omitempty"`
	Live         bool      `json:"live,omitempty"`
	ContextZone  string    `json:"context_zone,omitempty"`
	SecretZone   string    `json:"secret_zone,omitempty"`
	Fence        bool      `json:"fence,omitempty"`
	FenceBackend string    `json:"fence_backend,omitempty"`
	FenceRoot    string    `json:"fence_root,omitempty"`
}

type VaultView struct {
	Total   int        `json:"total"`
	Private int        `json:"private"`
	Public  int        `json:"public"`
	Flagged int        `json:"flagged"`
	Stale   int        `json:"stale"`
	Rows    []VaultRow `json:"rows"`
}

type VaultRow struct {
	Name        string     `json:"name"`
	Tier        string     `json:"tier"`
	Zone        string     `json:"zone,omitempty"`
	Description string     `json:"description,omitempty"`
	Runs        int        `json:"runs"`
	LastUsed    *time.Time `json:"last_used,omitempty"`
	Spark       []int      `json:"spark"`
	Live        *time.Time `json:"live,omitempty"`
	Flags       []Flag     `json:"flags,omitempty"`
}

// Flag is a note on a secret: Level is info, warn, or bad.
type Flag struct {
	Level string `json:"level"`
	Text  string `json:"text"`
}

type BundleRow struct {
	Name  string   `json:"name"`
	Names []string `json:"names"`
	For   int64    `json:"for"`
	Key   string   `json:"key,omitempty"`
	Live  bool     `json:"live"`
	Alarm bool     `json:"alarm,omitempty"`
}

// knownAgents are the process names read as "who" in a process chain.
var knownAgents = []string{"claude", "codex", "opencode", "gemini", "cursor-agent", "cursor", "aider", "goose", "amp", "crush", "copilot", "t3code"}

// Who names the requester in a process chain as people know it: the
// first agent in it, "you" for a human command, or "Signal Box" for one
// the panel ran.
func Who(ancestry []string, action audit.Action) string {
	chain := ancestry
	if len(chain) > 0 && chain[0] == "broker" {
		chain = chain[1:]
	}
	if len(chain) > 0 && chain[0] == "broker" {
		return "Signal Box"
	}
	for _, a := range chain {
		for _, k := range knownAgents {
			if a == k {
				return a
			}
		}
	}
	if action == audit.Grant || action == audit.Revoke || action == audit.Set || action == audit.Rm {
		return "you"
	}
	if len(chain) > 0 {
		return chain[0]
	}
	return "unknown"
}

// Short replaces home with ~ at the start of p.
func Short(p, home string) string {
	if home != "" && (p == home || strings.HasPrefix(p, home+"/")) {
		return "~" + p[len(home):]
	}
	return p
}

func chain(ancestry []string) string {
	a := ancestry
	if len(a) > 0 && a[0] == "broker" {
		a = a[1:]
	}
	if len(a) > 4 {
		a = a[:4]
	}
	return strings.Join(a, " < ")
}

func covers(e audit.Entry, name string) bool { return slices.Contains(e.Names, name) }

func granting(e audit.Entry) bool {
	return e.OK && (e.Action == audit.Grant || e.Action == audit.Request) && e.For != "" && len(e.Names) > 0
}

// Build works out the snapshot.
func Build(in Input) Snapshot {
	cfg := in.Config
	if cfg == nil {
		cfg = &Config{}
		cfg.Defaults()
		in.Config = cfg
	}
	now := in.Now
	s := Snapshot{Now: now, Host: in.Host, Zone: in.Zone, Device: in.Device}
	// Bundles count only private secrets: public ones are never granted,
	// so a bundle that matched one (CLOUDFLARE_*, or *) would never be live.
	names := make([]string, 0, len(in.Secrets))
	for _, sec := range in.Secrets {
		if sec.Tier == vault.Private {
			names = append(names, sec.Name)
		}
	}
	s.Grants = grantRows(in, names, false)
	s.Asks = askRows(in)
	s.Missed = missedRows(in)
	s.Blocked = blockedRows(in)
	s.Register, s.Today = register(in)
	s.Vault = vaultView(in)
	s.Zones = buildZoneView(in, s.Grants)
	s.Fence = in.Fence
	s.Hygiene = in.Hygiene
	for _, b := range cfg.Bundle {
		members := b.Members(names)
		if len(members) == 0 {
			continue
		}
		live := true
		for _, m := range members {
			if !liveIn(s.Grants, m) {
				live = false
			}
		}
		s.Bundles = append(s.Bundles, BundleRow{Name: b.Name, Names: members, For: int64(b.For.D() / time.Second), Key: b.Key, Live: live, Alarm: b.Alarm})
	}
	s.Lamp = lamp(in, s)
	// Empty lists, not null, for the page.
	if s.Grants == nil {
		s.Grants = []GrantRow{}
	}
	if s.Asks == nil {
		s.Asks = []AskRow{}
	}
	if s.Missed == nil {
		s.Missed = []MissedRow{}
	}
	if s.Bundles == nil {
		s.Bundles = []BundleRow{}
	}
	if s.Blocked == nil {
		s.Blocked = []BlockedRow{}
	}
	if s.Zones.Work.SecretNames == nil {
		s.Zones.Work.SecretNames = []string{}
	}
	if s.Zones.Personal.SecretNames == nil {
		s.Zones.Personal.SecretNames = []string{}
	}
	if s.Zones.SharedNames == nil {
		s.Zones.SharedNames = []string{}
	}
	if s.Zones.UntaggedNames == nil {
		s.Zones.UntaggedNames = []string{}
	}
	if s.Register.Strip == nil {
		s.Register.Strip = []StripMark{}
	}
	if s.Register.Episodes == nil {
		s.Register.Episodes = []Episode{}
	}
	if s.Vault.Rows == nil {
		s.Vault.Rows = []VaultRow{}
	}
	return s
}

func liveIn(rows []GrantRow, name string) bool {
	for _, r := range rows {
		if !r.Changed && slices.Contains(r.Names, name) {
			return true
		}
	}
	return false
}

// BuildLamp works out only the bar lamp, skipping register, vault view,
// and non-alarm bundles. Its result matches Build(in).Lamp.
func BuildLamp(in Input) Lamp {
	cfg := in.Config
	if cfg == nil {
		cfg = &Config{}
		cfg.Defaults()
		in.Config = cfg
	}
	s := Snapshot{Now: in.Now, Host: in.Host, Zone: in.Zone, Device: in.Device}
	s.Grants = grantRows(in, nil, true)
	s.Asks = askRows(in)
	s.Missed = missedRows(in)
	s.Blocked = blockedRows(in)
	hasLive := false
	for _, g := range s.Grants {
		if !g.Changed {
			hasLive = true
			break
		}
	}
	if hasLive {
		var names []string
		for _, b := range cfg.Bundle {
			if !b.Alarm {
				continue
			}
			if names == nil {
				names = make([]string, 0, len(in.Secrets))
				for _, sec := range in.Secrets {
					if sec.Tier == vault.Private {
						names = append(names, sec.Name)
					}
				}
			}
			members := b.Members(names)
			if len(members) == 0 {
				continue
			}
			s.Bundles = append(s.Bundles, BundleRow{Name: b.Name, Names: members, Alarm: true})
		}
	}
	return lamp(in, s)
}

func grantRows(in Input, vaultNames []string, lampOnly bool) []GrantRow {
	type group struct {
		src   int
		names []string
		in    []GrantIn
	}
	groups := map[string]*group{}
	var order []string
	for _, g := range in.Grants {
		src := -1
		for i := len(in.Log) - 1; i >= 0; i-- {
			if e := in.Log[i]; granting(e) && covers(e, g.Name) && !e.TS.After(in.Now) {
				src = i
				break
			}
		}
		key := g.Name
		if src >= 0 {
			key = fmt.Sprintf("%d", src)
		}
		if g.Changed {
			key += ":changed"
		}
		gr, ok := groups[key]
		if !ok {
			gr = &group{src: src}
			groups[key] = gr
			order = append(order, key)
		}
		gr.names = append(gr.names, g.Name)
		gr.in = append(gr.in, g)
	}
	var rows []GrantRow
	for _, key := range order {
		gr := groups[key]
		sort.Strings(gr.names)
		r := GrantRow{ID: key, Names: gr.names, Who: "unknown", Changed: gr.in[0].Changed}
		for _, g := range gr.in {
			if r.Expires.IsZero() || (!g.Expires.IsZero() && g.Expires.Before(r.Expires)) {
				r.Expires = g.Expires
			}
		}
		if gr.src >= 0 {
			e := in.Log[gr.src]
			r.Granted = e.TS
			if !lampOnly {
				r.Who = Who(e.Ancestry, e.Action)
				r.Cwd = Short(e.Cwd, in.Home)
				r.Reason = e.Reason
				r.Via = e.Via
				r.ID = e.TS.Format(time.RFC3339Nano)
			}
			if ttl, err := time.ParseDuration(e.For); err == nil {
				r.Total = int64(ttl / time.Second)
			}
		} else {
			r.Granted = in.Now
			r.Total = int64(r.Expires.Sub(in.Now) / time.Second)
		}
		if r.Total <= 0 {
			r.Total = 1
		}
		if !lampOnly && in.Zones != nil {
			r.Zone = grantZone(in, r.Names)
		}
		start := 0
		if gr.src >= 0 {
			start = gr.src + 1
		}
		if lampOnly {
			for i := len(in.Log) - 1; i >= start; i-- {
				e := in.Log[i]
				if e.TS.Before(r.Granted) {
					break
				}
				if e.Action != audit.Exec || !e.OK {
					continue
				}
				hit := false
				for _, n := range r.Names {
					if covers(e, n) {
						hit = true
						break
					}
				}
				if hit {
					t := e.TS
					r.LastUsed = &t
					break
				}
			}
		} else {
			r.Spark = make([]int, 12)
			// Buckets move once a minute, not with every snapshot: a panel is
			// redrawn when what it shows changed.
			span := in.Now.Truncate(time.Minute).Add(time.Minute).Sub(r.Granted)
			for _, e := range in.Log[start:] {
				if e.Action != audit.Exec || !e.OK || e.TS.Before(r.Granted) {
					continue
				}
				hit := false
				for _, n := range r.Names {
					if covers(e, n) {
						hit = true
						break
					}
				}
				if !hit {
					continue
				}
				r.Runs++
				t := e.TS
				r.LastUsed = &t
				if span > 0 {
					b := int(float64(e.TS.Sub(r.Granted)) / float64(span) * 12)
					r.Spark[min(max(b, 0), 11)]++
				}
			}
			if cfgBundle := bundleOf(in.Config, vaultNames, r.Names); cfgBundle != "" {
				r.Bundle = cfgBundle
			}
		}
		rows = append(rows, r)
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].Changed != rows[j].Changed {
			return !rows[i].Changed
		}
		return rows[i].Expires.Before(rows[j].Expires)
	})
	return rows
}

func grantZone(in Input, names []string) string {
	var hasWork, hasPers, hasShared bool
	byName := map[string]vault.Secret{}
	for _, s := range in.Secrets {
		byName[s.Name] = s
	}
	for _, n := range names {
		s, ok := byName[n]
		if !ok {
			s = vault.Secret{Name: n}
		}
		z, _ := in.Zones.SecretZone(s)
		switch z {
		case zone.Work:
			hasWork = true
		case zone.Personal:
			hasPers = true
		case zone.Shared:
			hasShared = true
		}
	}
	switch {
	case hasWork && hasPers:
		return "mixed"
	case hasWork:
		return zone.Work
	case hasPers:
		return zone.Personal
	case hasShared:
		return zone.Shared
	default:
		return ""
	}
}

func blockedRows(in Input) []BlockedRow {
	cutoff := in.Now.Add(-24 * time.Hour)
	var out []BlockedRow
	for i := len(in.Log) - 1; i >= 0; i-- {
		e := in.Log[i]
		if e.TS.Before(cutoff) {
			break
		}
		if e.Error != "zone_blocked" && e.Error != "fence_blocked" {
			continue
		}
		key := "blk:" + e.TS.UTC().Format(time.RFC3339Nano) + ":" + e.Error
		if in.Dismissed[key] {
			continue
		}
		out = append(out, BlockedRow{
			Key:          key,
			TS:           e.TS,
			Kind:         e.Error,
			Names:        e.Names,
			Who:          Who(e.Ancestry, e.Action),
			Chain:        e.Ancestry,
			Cwd:          Short(e.Cwd, in.Home),
			Cmd:          e.Cmd,
			ContextZone:  e.ContextZone,
			SecretZone:   e.Zone,
			FenceBackend: e.FenceBackend,
			FenceRoot:    Short(e.FenceRoot, in.Home),
			Reason:       e.Reason,
		})
	}
	return out
}

func buildZoneView(in Input, grants []GrantRow) ZoneView {
	zv := ZoneView{
		Mode:          zone.ModeOff,
		Work:          ZoneSummary{SecretNames: []string{}},
		Personal:      ZoneSummary{SecretNames: []string{}},
		SharedNames:   []string{},
		UntaggedNames: []string{},
	}
	if in.Zones != nil {
		zv.Mode = in.Zones.Mode
		zv.Exists = in.Zones.Exists
		zv.Source = in.Zones.Source
		zv.Policy = in.Zones
		if w, ok := in.Zones.Context[zone.Work]; ok {
			zv.Work.GitEmail = w.GitEmail
			zv.Work.ChromeProfile = w.ChromeProfile
			zv.Work.GitRemotes = w.GitRemotes
			zv.Work.Paths = w.Paths
		}
		if p, ok := in.Zones.Context[zone.Personal]; ok {
			zv.Personal.GitEmail = p.GitEmail
			zv.Personal.ChromeProfile = p.ChromeProfile
			zv.Personal.GitRemotes = p.GitRemotes
			zv.Personal.Paths = p.Paths
		}
	}
	live := map[string]bool{}
	for _, g := range grants {
		if !g.Changed {
			for _, n := range g.Names {
				live[n] = true
			}
		}
	}
	for _, s := range in.Secrets {
		z, _ := in.Zones.SecretZone(s)
		switch z {
		case zone.Work:
			zv.Work.TotalSecrets++
			zv.Work.SecretNames = append(zv.Work.SecretNames, s.Name)
			if live[s.Name] {
				zv.Work.LiveSecrets++
			}
		case zone.Personal:
			zv.Personal.TotalSecrets++
			zv.Personal.SecretNames = append(zv.Personal.SecretNames, s.Name)
			if live[s.Name] {
				zv.Personal.LiveSecrets++
			}
		case zone.Shared:
			zv.SharedCount++
			zv.SharedNames = append(zv.SharedNames, s.Name)
		default:
			zv.UntaggedCount++
			zv.UntaggedNames = append(zv.UntaggedNames, s.Name)
		}
	}
	since := in.Now.Add(-24 * time.Hour)
	for _, e := range in.Log {
		if e.TS.Before(since) || (e.Action != audit.Exec && e.Action != audit.Request) {
			continue
		}
		switch {
		case e.ContextZone == zone.Work && e.Zone == zone.Work && e.OK:
			zv.Matrix.WorkToWork++
		case e.ContextZone == zone.Work && (e.Zone == zone.Personal || e.Zone == "mixed") && e.Error == "zone_blocked":
			zv.Matrix.WorkToPersonal++
		case e.ContextZone == zone.Personal && (e.Zone == zone.Work || e.Zone == "mixed") && e.Error == "zone_blocked":
			zv.Matrix.PersonalToWork++
		case e.ContextZone == zone.Personal && e.Zone == zone.Personal && e.OK:
			zv.Matrix.PersonalToPersonal++
		}
	}
	return zv
}

func bundleOf(cfg *Config, vaultNames, names []string) string {
	if cfg == nil {
		return ""
	}
	for _, b := range cfg.Bundle {
		m := b.Members(vaultNames)
		if len(m) == len(names) && len(m) > 1 {
			sorted := slices.Clone(m)
			sort.Strings(sorted)
			if slices.Equal(sorted, names) {
				return b.Name
			}
		}
	}
	return ""
}

func askRows(in Input) []AskRow {
	var out []AskRow
	for _, a := range in.Asks {
		out = append(out, AskRow{
			Names: a.Names, For: a.For, Reason: a.Reason,
			Who: Who(a.Ancestry, audit.Request), Chain: chain(a.Ancestry),
			Cwd: Short(a.Cwd, in.Home), Cmd: a.Cmd, Deadline: a.Deadline,
			Queued: a.Queued, Extend: a.Extend,
		})
	}
	return out
}

func missedRows(in Input) []MissedRow {
	keep := in.Config.Asks.KeepMissed.D()
	if keep <= 0 {
		keep = 24 * time.Hour
	}
	cutoff := in.Now.Add(-keep)
	// The latest timeout for each set of names, with how many came before.
	type miss struct {
		idx     int
		retries int
	}
	byNames := map[string]*miss{}
	var keys []string
	for i := len(in.Log) - 1; i >= 0; i-- {
		e := in.Log[i]
		if e.TS.Before(cutoff) {
			break
		}
		if e.Action != audit.Request || e.Error != "request_timeout" || len(e.Names) == 0 {
			continue
		}
		k := strings.Join(e.Names, ",")
		if m, ok := byNames[k]; ok {
			m.retries++
			continue
		}
		byNames[k] = &miss{idx: i}
		keys = append(keys, k)
	}
	var out []MissedRow
	for _, k := range keys {
		m := byNames[k]
		e := in.Log[m.idx]
		key := e.TS.UTC().Format(time.RFC3339Nano)
		if in.Dismissed[key] {
			continue
		}
		// Answered since: every name was granted after the timeout.
		answered := true
		for _, n := range e.Names {
			got := false
			for _, later := range in.Log[m.idx+1:] {
				if granting(later) && covers(later, n) {
					got = true
					break
				}
			}
			if !got {
				answered = false
				break
			}
		}
		if answered {
			continue
		}
		out = append(out, MissedRow{
			Key: key, TS: e.TS, Names: e.Names, For: e.For, Reason: e.Reason,
			Who: Who(e.Ancestry, e.Action), Cwd: Short(e.Cwd, in.Home), Retries: m.retries,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TS.After(out[j].TS) })
	return out
}

// episodeGap is how far apart two runs may be and still read as one
// episode.
const episodeGap = 20 * time.Minute

func register(in Input) (Register, Today) {
	var reg Register
	var today Today
	since := in.Now.Add(-24 * time.Hour)
	midnight := time.Date(in.Now.Year(), in.Now.Month(), in.Now.Day(), 0, 0, 0, 0, in.Now.Location())

	// Each in-window exec's exit, by index into in.Log.
	exitOf := map[int]int{}
	open := map[int]int{}
	for i, e := range in.Log {
		if e.TS.Before(since) {
			continue
		}
		switch {
		case e.Action == audit.Exec && e.OK:
			open[e.PID] = i
		case e.Action == audit.Exit:
			if j, ok := open[e.PID]; ok {
				exitOf[j] = i
				delete(open, e.PID)
			}
		}
	}

	type runKey struct{ names, cwd, who string }
	current := map[runKey]*Episode{}
	var eps []*Episode
	for i, e := range in.Log {
		if e.TS.Before(since) {
			continue
		}
		local := e.TS.In(in.Now.Location())
		who := Who(e.Ancestry, e.Action)
		switch {
		case e.Error == "zone_blocked" || e.Error == "fence_blocked":
			reg.Strip = append(reg.Strip, StripMark{e.TS.Unix(), "blocked"})
			eps = append(eps, &Episode{
				Start: e.TS, End: e.TS, Kind: "blocked", Names: e.Names,
				Who: who, Chain: e.Ancestry, Cwd: Short(e.Cwd, in.Home), Cmd: e.Cmd,
				Why: e.Error, ContextZone: e.ContextZone, SecretZone: e.Zone,
				Fence: e.Fence, FenceBackend: e.FenceBackend, FenceRoot: Short(e.FenceRoot, in.Home),
				Detail: e.Reason,
			})
		case e.Action == audit.Fence:
			reg.Strip = append(reg.Strip, StripMark{e.TS.Unix(), "fence"})
			ep := &Episode{
				Start: e.TS, End: e.TS, Kind: "fence", Who: who, Chain: e.Ancestry,
				Cwd: Short(e.Cwd, in.Home), Cmd: e.Cmd, ContextZone: e.ContextZone,
				Fence: true, FenceBackend: e.FenceBackend, FenceRoot: Short(e.FenceRoot, in.Home),
			}
			if e.OK {
				ep.Runs = 1
			} else {
				ep.Failed = 1
				ep.Why = e.Error
			}
			eps = append(eps, ep)
		case e.Action == audit.Exec:
			if e.OK {
				reg.Strip = append(reg.Strip, StripMark{e.TS.Unix(), "run"})
				if !local.Before(midnight) {
					today.Runs++
				}
			}
			k := runKey{strings.Join(e.Names, ","), e.Cwd, who}
			ep := current[k]
			if ep == nil || e.TS.Sub(ep.End) > episodeGap {
				ep = &Episode{
					Start: e.TS, End: e.TS, Kind: "run", Names: e.Names, Who: who, Chain: e.Ancestry,
					Cwd: Short(e.Cwd, in.Home), Cmd: e.Cmd, ContextZone: e.ContextZone, SecretZone: e.Zone,
					Fence: e.Fence, FenceBackend: e.FenceBackend, FenceRoot: Short(e.FenceRoot, in.Home),
				}
				current[k] = ep
				eps = append(eps, ep)
			}
			ep.End = e.TS
			if e.OK {
				ep.Runs++
				if xi, ok := exitOf[i]; ok {
					x := in.Log[xi]
					if x.Status != nil && *x.Status != 0 {
						ep.Failed++
						ep.Why = fmt.Sprintf("%s exit %d", e.Cmd, *x.Status)
					}
					if d, err := time.ParseDuration(x.Took); err == nil && x.TS.After(ep.End) {
						ep.End = e.TS.Add(d)
					}
				} else if in.Alive != nil && in.Alive(e.PID) {
					ep.Live = true
				}
			} else {
				ep.Failed++
				ep.Why = e.Error
			}
		case granting(e):
			reg.Strip = append(reg.Strip, StripMark{e.TS.Unix(), "grant"})
			if e.Action == audit.Request && !local.Before(midnight) {
				today.Answered++
			}
			d := "for " + e.For
			if e.Via != "" {
				d += " via " + e.Via
			}
			eps = append(eps, &Episode{Start: e.TS, End: e.TS, Kind: "grant", Names: e.Names, Who: who, Cwd: Short(e.Cwd, in.Home), Detail: d, Why: e.Reason})
		case e.Action == audit.Request && e.Error == "request_timeout":
			reg.Strip = append(reg.Strip, StripMark{e.TS.Unix(), "missed"})
			if !local.Before(midnight) {
				today.Missed++
			}
			eps = append(eps, &Episode{Start: e.TS, End: e.TS, Kind: "missed", Names: e.Names, Who: who, Cwd: Short(e.Cwd, in.Home), Why: e.Reason})
		case e.Action == audit.Request && e.Error == "denied":
			reg.Strip = append(reg.Strip, StripMark{e.TS.Unix(), "denied"})
			eps = append(eps, &Episode{Start: e.TS, End: e.TS, Kind: "denied", Names: e.Names, Who: who, Cwd: Short(e.Cwd, in.Home), Why: e.Reason})
		case e.Action == audit.Revoke && e.OK && len(e.Names) > 0:
			reg.Strip = append(reg.Strip, StripMark{e.TS.Unix(), "revoke"})
			eps = append(eps, &Episode{Start: e.TS, End: e.TS, Kind: "revoke", Names: e.Names, Who: who})
		case (e.Action == audit.Set || e.Action == audit.Rm || e.Action == audit.Import) && e.OK && len(e.Names) > 0:
			eps = append(eps, &Episode{Start: e.TS, End: e.TS, Kind: "change", Names: e.Names, Who: who, Detail: string(e.Action)})
		}
	}
	if in.Locked != nil && in.Locked.At.After(since) {
		eps = append(eps, &Episode{Start: in.Locked.At, End: in.Locked.At, Kind: "lock", Names: in.Locked.Names})
	}
	sort.SliceStable(eps, func(i, j int) bool { return eps[i].Start.After(eps[j].Start) })
	if len(eps) > 120 {
		eps = eps[:120]
	}
	for _, ep := range eps {
		reg.Episodes = append(reg.Episodes, *ep)
	}
	if n := len(reg.Strip); n > 1500 {
		thin := make([]StripMark, 0, 1500)
		for i, m := range reg.Strip {
			if m.K != "run" || i%((n/1500)+1) == 0 {
				thin = append(thin, m)
			}
		}
		reg.Strip = thin
	}
	return reg, today
}

// secretish matches names that read as a secret, which the public tier
// would print unredacted.
var secretish = regexp.MustCompile(`(^|_)(PASSWORD|PASSWD|PWD|PASS|SECRET|TOKEN|PASSPHRASE|KEYPHRASE|PRIVATE|CREDENTIALS?)(_|$)|_KEY$|^KEY$`)

func vaultView(in Input) VaultView {
	cfg := in.Config
	now := in.Now
	window := 30 * 24 * time.Hour
	from := now.Add(-window)
	sparkFrom := now.Truncate(time.Hour).Add(time.Hour - window)
	type use struct {
		runs      int
		last      time.Time
		spark     []int
		approvals int
		days      map[string]bool
	}
	uses := map[string]*use{}
	get := func(n string) *use {
		u := uses[n]
		if u == nil {
			u = &use{spark: make([]int, 15), days: map[string]bool{}}
			uses[n] = u
		}
		return u
	}
	for n, t := range in.OlderLastUsed {
		u := get(n)
		if t.After(u.last) {
			u.last = t
		}
	}
	for _, e := range in.Log {
		switch {
		case e.Action == audit.Exec && e.OK:
			for _, n := range e.Names {
				u := get(n)
				if e.TS.After(u.last) {
					u.last = e.TS
				}
				if e.TS.After(from) {
					u.runs++
					b := int(float64(e.TS.Sub(sparkFrom)) / float64(window) * 15)
					u.spark[min(max(b, 0), 14)]++
				}
			}
		case granting(e) && e.TS.After(from):
			for _, n := range e.Names {
				u := get(n)
				u.approvals++
				u.days[e.TS.In(now.Location()).Format(time.DateOnly)] = true
			}
		}
	}
	var vaultNames []string
	for _, s := range in.Secrets {
		vaultNames = append(vaultNames, s.Name)
	}
	inBundle := map[string]bool{}
	for _, b := range cfg.Bundle {
		for _, m := range b.Members(vaultNames) {
			inBundle[m] = true
		}
	}
	live := map[string]time.Time{}
	for _, g := range in.Grants {
		if !g.Changed {
			live[g.Name] = g.Expires
		}
	}
	v := VaultView{Total: len(in.Secrets)}
	for _, sec := range in.Secrets {
		u := get(sec.Name)
		var lastPtr *time.Time
		if !u.last.IsZero() {
			t := u.last
			lastPtr = &t
		}
		z, _ := in.Zones.SecretZone(sec)
		row := VaultRow{Name: sec.Name, Tier: string(sec.Tier), Zone: z, Description: sec.Description, Runs: u.runs, LastUsed: lastPtr, Spark: u.spark}
		if sec.Tier == vault.Public {
			v.Public++
		} else {
			v.Private++
		}
		if exp, ok := live[sec.Name]; ok {
			e := exp
			row.Live = &e
		}
		stale := cfg.Vault.StaleAfter.D()
		// Uses within an hour of storing it were the import checking it
		// worked, not an agent needing it.
		var lastReal *time.Time
		if lastPtr != nil && lastPtr.Sub(sec.Created) > time.Hour {
			lastReal = lastPtr
		}
		switch {
		case lastReal == nil && now.Sub(sec.Created) > stale:
			row.Flags = append(row.Flags, Flag{"warn", fmt.Sprintf("never used in %d days since it was stored", days(now.Sub(sec.Created)))})
			v.Stale++
		case lastReal != nil && now.Sub(*lastReal) > stale:
			row.Flags = append(row.Flags, Flag{"warn", fmt.Sprintf("unused for %d days", days(now.Sub(*lastReal)))})
			v.Stale++
		}
		if strings.TrimSpace(sec.Description) == "" {
			row.Flags = append(row.Flags, Flag{"warn", "no description: agents pick secrets by description"})
		}
		if sec.Tier == vault.Public && secretish.MatchString(sec.Name) {
			row.Flags = append(row.Flags, Flag{"bad", "public, but named like a secret: never redacted from output"})
		}
		if !sec.Updated.IsZero() && now.Sub(sec.Updated) > cfg.Vault.RotateAfter.D() {
			row.Flags = append(row.Flags, Flag{"info", fmt.Sprintf("value is %d days old: rotate?", days(now.Sub(sec.Updated)))})
		}
		// Asked for again and again on the same days: a bundle, or a
		// longer grant, would save touches.
		if sec.Tier == vault.Private && !inBundle[sec.Name] && u.approvals >= 15 && float64(u.approvals) >= 2.5*float64(len(u.days)) {
			row.Flags = append(row.Flags, Flag{"info", fmt.Sprintf("approved %d times on %d days: bundle it, or grant it longer?", u.approvals, len(u.days))})
		}
		if len(row.Flags) > 0 {
			v.Flagged++
		}
		v.Rows = append(v.Rows, row)
	}
	sort.SliceStable(v.Rows, func(i, j int) bool {
		a, b := v.Rows[i], v.Rows[j]
		if a.Runs != b.Runs {
			return a.Runs > b.Runs
		}
		return a.Name < b.Name
	})
	return v
}

func days(d time.Duration) int { return int(d / (24 * time.Hour)) }

func lamp(in Input, s Snapshot) Lamp {
	cfg := in.Config
	now := in.Now
	var l Lamp
	var live []GrantRow
	for _, g := range s.Grants {
		if !g.Changed {
			live = append(live, g)
			l.Count += len(g.Names)
		}
	}
	var soon *GrantRow
	for i := range live {
		if soon == nil || live[i].Expires.Before(soon.Expires) {
			soon = &live[i]
		}
	}
	if soon != nil {
		left := soon.Expires.Sub(now)
		l.Frac = max(0.02, min(1, left.Seconds()/float64(soon.Total)))
	}
	open, openGrant := opened(s, live)
	if openGrant != nil {
		left := openGrant.Expires.Sub(now)
		l.Frac = max(0.02, min(1, left.Seconds()/float64(openGrant.Total)))
	}
	liveLine := ""
	if soon != nil {
		liveLine = fmt.Sprintf("%s live in %s · %s ends in %s",
			plural(l.Count, "secret"), plural(len(live), "grant"), soon.Names[0], Human(soon.Expires.Sub(now)))
	}
	switch {
	case len(s.Asks) > 0:
		a := s.Asks[0]
		l.Level = "asking"
		l.Tooltip = fmt.Sprintf("%s is asking for %s · %s left", a.Who, strings.Join(a.Names, ", "), clockLeft(a.Deadline.Sub(now)))
		if len(s.Asks) > 1 {
			l.Tooltip += fmt.Sprintf(" · %d more waiting", len(s.Asks)-1)
		}
	case open != nil:
		l.Level = "open"
		l.Tooltip = fmt.Sprintf("Wide open: the %s bundle is live", open.Name)
		if openGrant != nil {
			l.Tooltip += " · closes in " + Human(openGrant.Expires.Sub(now))
		}
		l.Tooltip += " · revoke to lock"
	case len(s.Blocked) > 0:
		l.Level = "alarm"
		l.Count = len(s.Blocked)
		b := s.Blocked[0]
		l.Tooltip = fmt.Sprintf("%s blocked (%s)", plural(len(s.Blocked), "event"), b.Kind)
		if len(b.Names) > 0 {
			l.Tooltip += ": " + strings.Join(b.Names, ", ")
		}
	case len(s.Missed) > 0:
		l.Level = "missed"
		l.Tooltip = fmt.Sprintf("%s missed · click to grant or dismiss", plural(len(s.Missed), "ask"))
	case len(live) == 0 && in.Locked != nil:
		l.Level = "locked"
		l.Tooltip = fmt.Sprintf("Screen locked at %s · revoked %s", in.Locked.At.In(now.Location()).Format("15:04"), plural(len(in.Locked.Names), "secret"))
	case len(live) == 0:
		l.Level = "quiet"
		l.Tooltip = "Nothing live. Agents will ask."
	case ending(cfg, now, soon):
		l.Level = "ending"
	case night(cfg, now):
		l.Level = "night"
	default:
		l.Level = "live"
	}
	if liveLine != "" {
		switch l.Level {
		case "live":
			l.Tooltip = liveLine
		case "ending":
			l.Tooltip = liveLine
			if soon.LastUsed != nil {
				l.Tooltip += " · used " + Human(now.Sub(*soon.LastUsed)) + " ago"
			}
		case "night":
			l.Tooltip = "Still live after " + cfg.Lock.NightAfter + " · " + liveLine
		default:
			l.Tooltip += "\n" + liveLine
		}
	}
	return l
}

// opened finds a live alarm bundle: one with more than half its members
// live, so a secret added after the bundle was granted, or one granted
// apart from it and ended, doesn't quietly turn the lamp back to normal.
// The grant is the one holding most of its members: when it ends, the
// bundle closes.
func opened(s Snapshot, live []GrantRow) (*BundleRow, *GrantRow) {
	for i, b := range s.Bundles {
		if !b.Alarm {
			continue
		}
		n := 0
		for _, m := range b.Names {
			if liveIn(live, m) {
				n++
			}
		}
		if 2*n <= len(b.Names) {
			continue
		}
		var main *GrantRow
		most := 0
		for j, g := range live {
			c := 0
			for _, m := range g.Names {
				if slices.Contains(b.Names, m) {
					c++
				}
			}
			if c > most {
				main, most = &live[j], c
			}
		}
		return &s.Bundles[i], main
	}
	return nil, nil
}

func ending(cfg *Config, now time.Time, g *GrantRow) bool {
	if g == nil || g.Expires.Sub(now) > cfg.Expiry.WarnBefore.D() {
		return false
	}
	if cfg.Expiry.OnlyIfInUse != nil && *cfg.Expiry.OnlyIfInUse {
		return g.LastUsed != nil && now.Sub(*g.LastUsed) < 10*time.Minute
	}
	return true
}

func night(cfg *Config, now time.Time) bool {
	if cfg.Lock.NightAfter == "" {
		return false
	}
	from, err1 := clock(cfg.Lock.NightAfter)
	until, err2 := clock(cfg.Lock.NightUntil)
	if err1 != nil || err2 != nil {
		return false
	}
	m := now.Hour()*60 + now.Minute()
	if from <= until {
		return m >= from && m < until
	}
	return m >= from || m < until
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// Human formats d as people say it: 42m, 6h10m, 2d.
func Human(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", max(0, int(d.Seconds())))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 24*time.Hour:
		h, m := int(d.Hours()), int(d.Minutes())%60
		if m == 0 {
			return fmt.Sprintf("%dh", h)
		}
		return fmt.Sprintf("%dh%02dm", h, m)
	default:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	}
}

func clockLeft(d time.Duration) string {
	s := max(0, int(d.Seconds()))
	return fmt.Sprintf("%d:%02d", s/60, s%60)
}
