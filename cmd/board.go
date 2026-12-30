package cmd

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/Lamproom/credential-broker/internal/agenterr"
	"github.com/Lamproom/credential-broker/internal/audit"
	"github.com/Lamproom/credential-broker/internal/board"
	"github.com/Lamproom/credential-broker/internal/config"
	"github.com/Lamproom/credential-broker/internal/fence"
	"github.com/Lamproom/credential-broker/internal/paths"
	"github.com/Lamproom/credential-broker/internal/vault"
	"github.com/Lamproom/credential-broker/internal/zone"
)

// boardTabs are the panel's tabs, for --tab.
var boardTabs = []string{"live", "asks", "register", "vault"}

// consoleTabs are the Tier 5 Trust Console tabs, for broker console --tab.
var consoleTabs = []string{"zones", "live", "register", "blocked", "policy"}

func newBarCmd() *cobra.Command {
	var once bool
	c := &cobra.Command{
		Use:   "bar",
		Short: "Print Signal Box's lamp for Gantry or waybar, one JSON line per change",
		Long: "bar is Signal Box's lamp for Gantry and for waybar's custom module: it prints it as\n" +
			"JSON whenever it changes (glyph, live count, class, tooltip) and runs\n" +
			"until the bar stops it. It never sees a secret's value. With\n" +
			"lock.on_screen_lock = \"revoke\" in board.toml it also drops every grant\n" +
			"when the screen locks.",
		GroupID: groupHuman,
		Args:    usageArgs(cobra.NoArgs),
		RunE: func(c *cobra.Command, _ []string) error {
			runtime.GOMAXPROCS(1)
			p, err := paths.Resolve()
			if err != nil {
				return err
			}
			out := c.OutOrStdout()
			enc := json.NewEncoder(out)
			enc.SetEscapeHTML(false)
			var last []byte
			var lastAt time.Time
			watch := lockWatch{locked: screenLocked, revoke: func() error { return lockRevoke(p) }}
			upgraded := binaryReplaced()
			for {
				line, lamp, cfg, err := barLine(p)
				if err != nil {
					line = board.BarOutput{Text: "\U000F0766", Class: "error", Alt: "error", Tooltip: "Signal Box\n" + err.Error()}
				}
				b, _ := json.Marshal(line)
				if !bytes.Equal(b, last) || time.Since(lastAt) > time.Minute {
					if err := enc.Encode(line); err != nil {
						return nil // waybar went away
					}
					last, lastAt = b, time.Now()
				}
				if once {
					return nil
				}
				if cfg != nil {
					watch.cfg = &cfg.Lock
				}
				// What cannot be read may be live.
				watch.step(time.Now(), err != nil || lamp.Count > 0)
				if upgraded() {
					// A new version was installed: become it, on the same
					// stdout, so the bar host sees no gap.
					_ = reexec()
				}
				time.Sleep(time.Second)
			}
		},
	}
	c.Flags().BoolVar(&once, "once", false, "print one line and exit")
	return c
}

// idleLockCheck is how often lockWatch looks at the screen while nothing is
// granted and it was last seen unlocked. Looking walks every process.
const idleLockCheck = 5 * time.Second

// lockWatch revokes every grant on the edge into a locked screen, when
// board.toml asks for that. A grant approved while the screen is locked (on
// a phone) is left alone: the edge has passed.
type lockWatch struct {
	// cfg holds the last settings that could be read: a typo in board.toml
	// must not turn revoking on lock off.
	cfg    *board.LockConfig
	locked func(lockers []string) bool
	revoke func() error

	was  bool
	next time.Time
}

// step looks once. live is whether anything may be granted.
func (w *lockWatch) step(now time.Time, live bool) {
	if w.cfg == nil || w.cfg.OnScreenLock != "revoke" {
		return
	}
	if !live && !w.was && now.Before(w.next) {
		return
	}
	w.next = now.Add(idleLockCheck)
	locked := w.locked(w.cfg.Lockers)
	// A revoke that failed is tried again every second until the screen
	// unlocks.
	if locked && !w.was && live {
		locked = w.revoke() == nil
	}
	w.was = locked
}

// barLine works out the lamp's line for waybar.
func barLine(p paths.Paths) (board.BarOutput, board.Lamp, *board.Config, error) {
	lamp, cfg, err := barLamp(p)
	if err != nil {
		return board.BarOutput{}, board.Lamp{}, cfg, err
	}
	return board.Bar(lamp, cfg), lamp, cfg, nil
}

// boardCfgCache caches board.toml by path, file identity, size, and mtime.
var boardCfgCache struct {
	sync.Mutex
	file   string
	exists bool
	fi     os.FileInfo
	size   int64
	mod    time.Time
	cfg    *board.Config
}

func cachedBoardConfig(file string) (*board.Config, error) {
	fi, err := os.Stat(file)
	if errors.Is(err, os.ErrNotExist) {
		boardCfgCache.Lock()
		if boardCfgCache.file == file && !boardCfgCache.exists && boardCfgCache.cfg != nil {
			cfg := boardCfgCache.cfg
			boardCfgCache.Unlock()
			return cfg, nil
		}
		boardCfgCache.Unlock()
		cfg, err := board.LoadConfig(file)
		if err != nil {
			return nil, err
		}
		boardCfgCache.Lock()
		boardCfgCache.file, boardCfgCache.exists, boardCfgCache.fi, boardCfgCache.size, boardCfgCache.mod, boardCfgCache.cfg = file, false, nil, 0, time.Time{}, cfg
		boardCfgCache.Unlock()
		return cfg, nil
	}
	if err != nil {
		return nil, err
	}
	boardCfgCache.Lock()
	if boardCfgCache.file == file && boardCfgCache.exists && boardCfgCache.fi != nil && os.SameFile(boardCfgCache.fi, fi) && fi.Size() == boardCfgCache.size && fi.ModTime().Equal(boardCfgCache.mod) && boardCfgCache.cfg != nil {
		cfg := boardCfgCache.cfg
		boardCfgCache.Unlock()
		return cfg, nil
	}
	boardCfgCache.Unlock()
	cfg, err := board.LoadConfig(file)
	if err != nil {
		return nil, err
	}
	boardCfgCache.Lock()
	boardCfgCache.file, boardCfgCache.exists, boardCfgCache.fi, boardCfgCache.size, boardCfgCache.mod, boardCfgCache.cfg = file, true, fi, fi.Size(), fi.ModTime(), cfg
	boardCfgCache.Unlock()
	return cfg, nil
}

// vaultCfgCache caches config.json by path, file identity, size, and mtime.
var vaultCfgCache struct {
	sync.Mutex
	file string
	fi   os.FileInfo
	size int64
	mod  time.Time
	cfg  *config.Config
}

func cachedVault(p paths.Paths) (*vault.Vault, error) {
	file := p.ConfigFile()
	fi, err := os.Stat(file)
	if err == nil {
		vaultCfgCache.Lock()
		if vaultCfgCache.file == file && vaultCfgCache.fi != nil && os.SameFile(vaultCfgCache.fi, fi) && fi.Size() == vaultCfgCache.size && fi.ModTime().Equal(vaultCfgCache.mod) && vaultCfgCache.cfg != nil {
			cfg := vaultCfgCache.cfg
			vaultCfgCache.Unlock()
			return vault.New(p, cfg), nil
		}
		vaultCfgCache.Unlock()
	}
	v, err := vault.Open(p)
	if err != nil {
		return nil, err
	}
	if fi != nil {
		vaultCfgCache.Lock()
		vaultCfgCache.file, vaultCfgCache.fi, vaultCfgCache.size, vaultCfgCache.mod, vaultCfgCache.cfg = file, fi, fi.Size(), fi.ModTime(), v.Config()
		vaultCfgCache.Unlock()
	}
	return v, nil
}

// versionCache caches vault.Version results by file identity, size, and mtime.
type cachedVer struct {
	fi  os.FileInfo
	ver string
}

var versionCache struct {
	sync.Mutex
	entries map[string]cachedVer
}

func cachedVersionFunc(v *vault.Vault) func(string) (string, error) {
	return func(name string) (string, error) {
		p, err := v.VersionFile(name)
		if err != nil {
			return "", err
		}
		fi, err := os.Stat(p)
		if err != nil {
			return "", err
		}
		versionCache.Lock()
		if c, ok := versionCache.entries[p]; ok && os.SameFile(c.fi, fi) && c.fi.Size() == fi.Size() && c.fi.ModTime().Equal(fi.ModTime()) {
			versionCache.Unlock()
			return c.ver, nil
		}
		versionCache.Unlock()
		ver, vfi, err := vault.HashVersionFile(p)
		if err != nil {
			return "", err
		}
		versionCache.Lock()
		if versionCache.entries == nil {
			versionCache.entries = map[string]cachedVer{}
		}
		versionCache.entries[p] = cachedVer{fi: vfi, ver: ver}
		versionCache.Unlock()
		return ver, nil
	}
}

func isGrantEntry(e audit.Entry) bool {
	return e.OK && (e.Action == audit.Grant || e.Action == audit.Request) && e.For != "" && len(e.Names) > 0
}

// logCache keeps a windowed tail of the parsed audit log between snapshots
// of the long running bar and panel, seeking to the last complete line on
// append and re-reading on truncation or replacement.
var logCache struct {
	sync.Mutex
	file         string
	fi           os.FileInfo
	size         int64
	mod          time.Time
	offset       int64
	entries      []audit.Entry
	olderLast    map[string]time.Time
	hasOlderLast bool
	pruned       bool
	windowStart  time.Time
	absentGrants map[string]bool
	// missingSince is when a live grant was first seen with no log line. A
	// grant reaches the keyring a moment before its line is written.
	missingSince map[string]time.Time
	// shared marks entries/olderLast as handed out to a caller, so the next
	// mutation copies before writing.
	shared bool
}

func clearLogCache() {
	logCache.Lock()
	logCache.file = ""
	logCache.fi = nil
	logCache.size = 0
	logCache.mod = time.Time{}
	logCache.offset = 0
	logCache.entries = nil
	logCache.olderLast = nil
	logCache.hasOlderLast = false
	logCache.pruned = false
	logCache.windowStart = time.Time{}
	logCache.absentGrants = nil
	logCache.missingSince = nil
	logCache.shared = false
	logCache.Unlock()

	versionCache.Lock()
	versionCache.entries = nil
	versionCache.Unlock()
}

func resetLogCacheLocked() {
	logCache.file = ""
	logCache.fi = nil
	logCache.size = 0
	logCache.mod = time.Time{}
	logCache.offset = 0
	logCache.entries = nil
	logCache.olderLast = nil
	logCache.hasOlderLast = false
	logCache.pruned = false
	logCache.windowStart = time.Time{}
	logCache.absentGrants = nil
	logCache.missingSince = nil
	logCache.shared = false
}

func cachedLog(file string, baseCutoff time.Time, needGrants []string, wantOlderLast bool) ([]audit.Entry, map[string]time.Time, error) {
	logCache.Lock()
	defer logCache.Unlock()
	fi, err := os.Stat(file)
	if errors.Is(err, os.ErrNotExist) {
		resetLogCacheLocked()
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	sameFile := logCache.file == file && logCache.fi != nil && os.SameFile(logCache.fi, fi)
	needFull := !sameFile ||
		fi.Size() < logCache.offset ||
		(wantOlderLast && !logCache.hasOlderLast && logCache.pruned) ||
		(logCache.pruned && baseCutoff.Before(logCache.windowStart)) ||
		hasMissingNeedGrantLocked(needGrants, time.Now())
	if !needFull {
		if fi.Size() != logCache.size || !fi.ModTime().Equal(logCache.mod) {
			reset, err := tailLogLocked(file, fi, wantOlderLast)
			if err != nil {
				return nil, nil, err
			}
			needFull = reset
		}
	}
	if needFull {
		if err := readLogFullLocked(file, baseCutoff, needGrants, wantOlderLast); err != nil {
			return nil, nil, err
		}
	}
	pruneLogLocked(baseCutoff, needGrants, wantOlderLast)
	logCache.shared = true
	return logCache.entries, logCache.olderLast, nil
}

// grantLineWait is how long a live grant may lack its log line before the
// whole log is read for it.
const grantLineWait = 2 * time.Second

// hasMissingNeedGrantLocked says whether a live grant's log line must be
// looked for before the cached window.
func hasMissingNeedGrantLocked(needGrants []string, now time.Time) bool {
	missing := map[string]time.Time{}
	defer func() { logCache.missingSince = missing }()
	overdue := false
	if !logCache.pruned || len(needGrants) == 0 {
		return false
	}
	for _, n := range needGrants {
		if logCache.absentGrants[n] {
			continue
		}
		found := false
		for i := len(logCache.entries) - 1; i >= 0; i-- {
			if e := logCache.entries[i]; isGrantEntry(e) && slices.Contains(e.Names, n) {
				found = true
				break
			}
		}
		if !found {
			since, ok := logCache.missingSince[n]
			if !ok {
				since = now
			}
			missing[n] = since
			if now.Sub(since) >= grantLineWait {
				overdue = true
			}
		}
	}
	return overdue
}

func tailLogLocked(file string, statFI os.FileInfo, wantOlderLast bool) (reset bool, err error) {
	var appended []audit.Entry
	var unabsent []string
	var olderUpdates map[string]time.Time
	newFI, nextOffset, _, err := audit.VisitFrom(file, logCache.offset, func(e audit.Entry) {
		if logCache.pruned && !logCache.windowStart.IsZero() && e.TS.Before(logCache.windowStart) {
			if (wantOlderLast || logCache.hasOlderLast) && e.Action == audit.Exec && e.OK {
				if olderUpdates == nil {
					olderUpdates = map[string]time.Time{}
				}
				for _, n := range e.Names {
					if e.TS.After(olderUpdates[n]) {
						olderUpdates[n] = e.TS
					}
				}
			}
			return
		}
		if isGrantEntry(e) && len(logCache.absentGrants) > 0 {
			for _, n := range e.Names {
				if logCache.absentGrants[n] {
					unabsent = append(unabsent, n)
				}
			}
		}
		appended = append(appended, e)
	})
	if errors.Is(err, audit.ErrTruncated) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if newFI == nil {
		resetLogCacheLocked()
		return false, nil
	}
	if !os.SameFile(statFI, newFI) || newFI.Size() < logCache.offset {
		return true, nil
	}
	if len(appended) > 0 {
		if logCache.shared {
			next := make([]audit.Entry, len(logCache.entries), len(logCache.entries)+len(appended))
			copy(next, logCache.entries)
			logCache.entries = next
			if logCache.olderLast != nil {
				logCache.olderLast = cloneTimeMap(logCache.olderLast)
			}
			logCache.shared = false
		}
		logCache.entries = append(logCache.entries, appended...)
	}
	if len(olderUpdates) > 0 {
		if logCache.shared {
			logCache.olderLast = cloneTimeMap(logCache.olderLast)
			logCache.shared = false
		}
		if logCache.olderLast == nil {
			logCache.olderLast = map[string]time.Time{}
		}
		for n, ts := range olderUpdates {
			if ts.After(logCache.olderLast[n]) {
				logCache.olderLast[n] = ts
			}
		}
	}
	for _, n := range unabsent {
		delete(logCache.absentGrants, n)
	}
	logCache.fi = newFI
	logCache.size = newFI.Size()
	logCache.mod = newFI.ModTime()
	logCache.offset = nextOffset
	return false, nil
}

// readLogFullLocked reads the log afresh: only its end when that holds all
// that is wanted, else the whole of it.
func readLogFullLocked(file string, baseCutoff time.Time, needGrants []string, wantOlderLast bool) error {
	needSet := make(map[string]bool, len(needGrants))
	for _, n := range needGrants {
		needSet[n] = true
	}
	var from int64
	readPass := func(cutoff time.Time, trackGrants bool) (os.FileInfo, int64, []audit.Entry, map[string]time.Time, map[string]time.Time, bool, error) {
		var entries []audit.Entry
		var olderLast map[string]time.Time
		var latestGrant map[string]time.Time
		if wantOlderLast {
			olderLast = map[string]time.Time{}
		}
		if trackGrants && len(needSet) > 0 {
			latestGrant = map[string]time.Time{}
		}
		pruned := from > 0
		fi, nextOffset, _, err := audit.VisitFrom(file, from, func(e audit.Entry) {
			if trackGrants && len(needSet) > 0 && isGrantEntry(e) {
				for _, n := range e.Names {
					if needSet[n] {
						latestGrant[n] = e.TS
					}
				}
			}
			if e.TS.Before(cutoff) {
				pruned = true
				if wantOlderLast && e.Action == audit.Exec && e.OK {
					for _, n := range e.Names {
						if e.TS.After(olderLast[n]) {
							olderLast[n] = e.TS
						}
					}
				}
				return
			}
			entries = append(entries, e)
		})
		return fi, nextOffset, entries, olderLast, latestGrant, pruned, err
	}

	effective := baseCutoff
	if !wantOlderLast {
		var err error
		if from, err = audit.OffsetSince(file, baseCutoff); err != nil {
			return err
		}
	}
	fi, nextOffset, entries, olderLast, latestGrant, pruned, err := readPass(effective, true)
	if errors.Is(err, audit.ErrTruncated) || err == nil && from > 0 && len(latestGrant) < len(needSet) {
		// A grant older than the window: its line is further back.
		from = 0
		fi, nextOffset, entries, olderLast, latestGrant, pruned, err = readPass(effective, true)
	}
	if err != nil {
		return err
	}
	if fi == nil {
		resetLogCacheLocked()
		return nil
	}
	earliest := effective
	for _, n := range needGrants {
		if ts, ok := latestGrant[n]; ok && ts.Before(earliest) {
			earliest = ts
		}
	}
	if earliest.Before(effective) {
		effective = earliest
		fi, nextOffset, entries, olderLast, _, pruned, err = readPass(effective, false)
		if err != nil {
			return err
		}
		if fi == nil {
			resetLogCacheLocked()
			return nil
		}
	}
	var absent map[string]bool
	for _, n := range needGrants {
		if _, ok := latestGrant[n]; !ok {
			if absent == nil {
				absent = map[string]bool{}
			}
			absent[n] = true
		}
	}
	var winStart time.Time
	if pruned {
		winStart = effective
	}
	logCache.file = file
	logCache.fi = fi
	logCache.size = fi.Size()
	logCache.mod = fi.ModTime()
	logCache.offset = nextOffset
	logCache.entries = entries
	logCache.olderLast = olderLast
	logCache.hasOlderLast = wantOlderLast
	logCache.pruned = pruned
	logCache.windowStart = winStart
	logCache.absentGrants = absent
	logCache.shared = false
	return nil
}

func pruneLogLocked(baseCutoff time.Time, needGrants []string, wantOlderLast bool) {
	if len(logCache.entries) == 0 || !logCache.entries[0].TS.Before(baseCutoff) {
		return
	}
	pruneCutoff := baseCutoff
	for _, n := range needGrants {
		for i := len(logCache.entries) - 1; i >= 0; i-- {
			if e := logCache.entries[i]; isGrantEntry(e) && slices.Contains(e.Names, n) {
				if e.TS.Before(pruneCutoff) {
					pruneCutoff = e.TS
				}
				break
			}
		}
	}
	k := 0
	for k < len(logCache.entries) && logCache.entries[k].TS.Before(pruneCutoff) {
		k++
	}
	if k == 0 {
		return
	}
	if wantOlderLast || logCache.hasOlderLast {
		if logCache.shared {
			logCache.olderLast = cloneTimeMap(logCache.olderLast)
		}
		if logCache.olderLast == nil {
			logCache.olderLast = map[string]time.Time{}
		}
		for i := 0; i < k; i++ {
			e := logCache.entries[i]
			if e.Action == audit.Exec && e.OK {
				for _, n := range e.Names {
					if e.TS.After(logCache.olderLast[n]) {
						logCache.olderLast[n] = e.TS
					}
				}
			}
		}
		logCache.hasOlderLast = true
	}
	kept := make([]audit.Entry, len(logCache.entries)-k)
	copy(kept, logCache.entries[k:])
	logCache.entries = kept
	logCache.pruned = true
	logCache.windowStart = pruneCutoff
	logCache.shared = false
}

func cloneTimeMap(src map[string]time.Time) map[string]time.Time {
	if len(src) == 0 {
		return map[string]time.Time{}
	}
	dst := make(map[string]time.Time, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

// gatherGrants reads what is granted. An error is reported rather than
// taken as nothing: the lamp must not look calm over grants it cannot see.
func gatherGrants(v *vault.Vault) ([]board.GrantIn, []string, bool, error) {
	kr, err := userKeyring()
	if err != nil {
		return nil, nil, false, fmt.Errorf("cannot read the grants: %w", err)
	}
	grants, err := kr.List()
	if err != nil {
		return nil, nil, false, fmt.Errorf("cannot read the grants: %w", err)
	}
	ver := cachedVersionFunc(v)
	var out []board.GrantIn
	var names []string
	hasLive := false
	for _, g := range grants {
		st, err := grantStateOf(g, ver)
		if err != nil || (!st.Live && !st.Changed) {
			continue
		}
		gi := board.GrantIn{Name: g.Name, Changed: st.Changed}
		if st.Expires != nil {
			gi.Expires = *st.Expires
		}
		out = append(out, gi)
		names = append(names, g.Name)
		if st.Live {
			hasLive = true
		}
	}
	return out, names, hasLive, nil
}

func hasAlarmBundle(cfg *board.Config) bool {
	for _, b := range cfg.Bundle {
		if b.Alarm {
			return true
		}
	}
	return false
}

func loadLockedState(p paths.Paths, entries []audit.Entry, now time.Time) *board.Locked {
	l, ok := board.LoadLocked(p.BoardLocked())
	if !ok {
		return nil
	}
	// The lock note lasts until something is granted again.
	regranted := false
	for i := len(entries) - 1; i >= 0 && entries[i].TS.After(l.At); i-- {
		if e := entries[i]; e.OK && (e.Action == audit.Grant || e.Action == audit.Request) {
			regranted = true
			break
		}
	}
	if regranted || now.Sub(l.At) > 12*time.Hour {
		board.ClearLocked(p.BoardLocked())
		return nil
	}
	return &l
}

func isNoVault(err error) bool {
	var ae *agenterr.Error
	return errors.As(err, &ae) && ae.Code == agenterr.NoVault
}

func shortHost() string {
	host, _ := os.Hostname()
	if i := strings.IndexByte(host, '.'); i > 0 {
		host = host[:i]
	}
	return host
}

// barLamp gathers only what the waybar lamp needs.
func barLamp(p paths.Paths) (board.Lamp, *board.Config, error) {
	cfg, err := cachedBoardConfig(p.BoardConfig())
	if err != nil {
		return board.Lamp{}, nil, agenterr.New(agenterr.Usage, "%v", err)
	}
	v, err := cachedVault(p)
	if isNoVault(err) {
		return board.Lamp{Level: "quiet", Tooltip: board.NoVaultTooltip}, cfg, nil
	}
	if err != nil {
		return board.Lamp{}, cfg, err
	}
	now := time.Now()
	grants, needGrants, hasLive, err := gatherGrants(v)
	if err != nil {
		return board.Lamp{}, cfg, err
	}
	keepMissed := cfg.Asks.KeepMissed.D()
	if keepMissed <= 0 {
		keepMissed = 24 * time.Hour
	}
	keepWindow := max(keepMissed, 12*time.Hour)
	logEntries, _, err := cachedLog(p.LogFile(), now.Add(-keepWindow), needGrants, false)
	if err != nil {
		return board.Lamp{}, cfg, err
	}
	in := board.Input{
		Now:       now,
		Config:    cfg,
		Grants:    grants,
		Log:       logEntries,
		Asks:      board.ReadAsks(p.AsksDir(), now, brokerAlive),
		Dismissed: board.LoadDismissed(p.BoardDismissed()),
		Locked:    loadLockedState(p, logEntries, now),
	}
	if hasLive && hasAlarmBundle(cfg) {
		names, err := v.PrivateNames()
		if err != nil {
			return board.Lamp{}, cfg, err
		}
		in.Secrets = make([]vault.Secret, len(names))
		for i, n := range names {
			in.Secrets[i] = vault.Secret{Name: n, Tier: vault.Private}
		}
	}
	return board.BuildLamp(in), cfg, nil
}

// boardSnapshot gathers what Signal Box shows.
func boardSnapshot(p paths.Paths) (board.Snapshot, *board.Config, error) {
	cfg, err := cachedBoardConfig(p.BoardConfig())
	if err != nil {
		return board.Snapshot{}, nil, agenterr.New(agenterr.Usage, "%v", err)
	}
	v, err := cachedVault(p)
	if isNoVault(err) {
		return board.BuildNoVault(shortHost(), cfg, time.Now()), cfg, nil
	}
	if err != nil {
		return board.Snapshot{}, cfg, err
	}
	secrets, err := v.List()
	if err != nil {
		return board.Snapshot{}, cfg, err
	}
	now := time.Now()
	in := board.Input{Now: now, Secrets: secrets, Config: cfg, Zone: string(v.Config().Zone()), Alive: brokerAlive}
	in.Host = shortHost()
	in.Home, _ = os.UserHomeDir()
	_, in.Device = approveBy(v.Config())
	var needGrants []string
	if in.Grants, needGrants, _, err = gatherGrants(v); err != nil {
		return board.Snapshot{}, cfg, err
	}
	keepMissed := cfg.Asks.KeepMissed.D()
	if keepMissed <= 0 {
		keepMissed = 24 * time.Hour
	}
	keepWindow := max(keepMissed, 30*24*time.Hour)
	if in.Log, in.OlderLastUsed, err = cachedLog(p.LogFile(), now.Add(-keepWindow), needGrants, true); err != nil {
		return board.Snapshot{}, cfg, err
	}
	in.Asks = board.ReadAsks(p.AsksDir(), now, brokerAlive)
	in.Dismissed = board.LoadDismissed(p.BoardDismissed())
	in.Locked = loadLockedState(p, in.Log, now)
	pol, _ := zone.Load(p.ZonesConfig())
	if pol == nil {
		pol = zone.DefaultPolicy()
	}
	in.Zones = pol
	fcap := fence.Probe()
	_, hasState, _ := fence.LoadState(p.FenceModeFile())
	fsrc := "policy"
	if env := os.Getenv("BROKER_FENCE"); env == "1" || env == "true" {
		fsrc = "env"
	} else if hasState {
		fsrc = "runtime"
	}
	in.Fence = board.FenceStatus{
		Enabled:     fence.EffectiveEnabled(false, false, false, pol, p.FenceModeFile()),
		Source:      fsrc,
		Backend:     pol.Fence.Backend,
		Bwrap:       fcap.Bwrap,
		Landlock:    fcap.Landlock,
		LandlockABI: fcap.LandlockABI,
	}
	in.Hygiene = board.HygieneStatus{
		Git:     zone.InspectGitHygiene(in.Home, filepath.Join(in.Home, "Sites")),
		Browser: board.LoadBrowserRouting(in.Home),
	}
	return board.Build(in), cfg, nil
}

// screenLocked reports whether one of the screen lockers is running.
func screenLocked(lockers []string) bool {
	if runtime.GOOS != "linux" {
		return false
	}
	dirs, err := os.ReadDir("/proc")
	if err != nil {
		return false
	}
	for _, d := range dirs {
		if d.Name()[0] < '0' || d.Name()[0] > '9' {
			continue
		}
		b, err := os.ReadFile(filepath.Join("/proc", d.Name(), "comm"))
		if err != nil {
			continue
		}
		comm := strings.TrimSpace(string(b))
		for _, l := range lockers {
			// The kernel cuts a process's name to 15 bytes.
			if comm == l[:min(len(l), 15)] {
				return true
			}
		}
	}
	return false
}

// lockRevoke drops every grant because the screen locked, and notes what
// it dropped for the lamp, even when some would not go.
func lockRevoke(p paths.Paths) error {
	out, err := runSelf("revoke", "--all")
	var names []string
	for _, l := range strings.Split(string(out), "\n") {
		if n, ok := strings.CutPrefix(l, "revoked "); ok {
			names = append(names, strings.TrimSpace(n))
		}
	}
	if len(names) > 0 {
		_ = board.SaveLocked(p.BoardLocked(), board.Locked{At: time.Now().UTC(), Names: names})
	}
	return err
}

// runSelf runs this broker with args and returns its stdout, so what the
// panel does is logged and checked exactly like the same command typed.
var runSelf = func(args ...string) ([]byte, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(exe, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		var ae struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		if json.Unmarshal([]byte(lastLineString(msg)), &ae) == nil && ae.Error != "" {
			msg = ae.Error
			if ae.Message != "" {
				msg += ": " + ae.Message
			}
		}
		if msg == "" {
			msg = err.Error()
		}
		return out, errors.New(msg)
	}
	return out, nil
}

func lastLineString(s string) string { return string(lastLine([]byte(s))) }

func newBoardCmd() *cobra.Command {
	var tab string
	var center, asJSON, window bool
	c := &cobra.Command{
		Use:   "board [--tab TAB]",
		Short: "Open or close the Signal Box panel from the bar icon",
		Long: "board toggles Signal Box, the panel behind the lamp in your bar: what is\n" +
			"live, the requests open or missed, the day's activity, and the vault's\n" +
			"loose ends. When opened from Gantry or Hyprland it springs out of the icon you clicked;\n" +
			"elsewhere it opens centered. --window opens the Tier 5 Trust Console window.\n" +
			"--json prints what it shows instead, for scripts.\n" +
			"Settings are in board.toml beside config.json.",
		GroupID: groupHuman,
		Args:    usageArgs(cobra.NoArgs),
		RunE: func(c *cobra.Command, _ []string) error {
			p, err := paths.Resolve()
			if err != nil {
				return err
			}
			if asJSON {
				snap, _, err := boardSnapshot(p)
				if err != nil {
					return err
				}
				enc := json.NewEncoder(c.OutOrStdout())
				enc.SetEscapeHTML(false)
				return enc.Encode(snap)
			}
			if window {
				return openConsole(p, tab)
			}
			if tab != "" && !contains(boardTabs, tab) {
				return agenterr.New(agenterr.Usage, "--tab is %q, want one of %s", tab, strings.Join(boardTabs, ", "))
			}
			if runtime.GOOS != "linux" {
				return errors.New("the Signal Box panel runs on Linux with Wayland for now; macOS and Windows are planned. broker board --json works everywhere")
			}
			cfg, err := board.LoadConfig(p.BoardConfig())
			if err != nil {
				return agenterr.New(agenterr.Usage, "%v", err)
			}
			req := boardRequest{Cmd: "toggle", Tab: tab}
			if a, ok := board.ResolveAnchor(cfg.Board.Namespace, center); ok {
				req.Anchor = &a
			}
			_, err = boardCall(p.BoardSocket(), req)
			if err == nil {
				return nil
			}
			// A server that answers, or is only slow to, is running: a
			// second one would fail and empty the log of the first.
			var said *boardReplyError
			if errors.As(err, &said) || errors.Is(err, os.ErrDeadlineExceeded) {
				return err
			}
			if err := startBoardServer(p); err != nil {
				return err
			}
			_, err = boardCall(p.BoardSocket(), req)
			return err
		},
	}
	c.Flags().StringVar(&tab, "tab", "", "open on this tab: "+strings.Join(boardTabs, ", "))
	c.Flags().BoolVar(&center, "center", false, "open in the middle of the screen instead of at the icon")
	c.Flags().BoolVar(&window, "window", false, "open the Tier 5 Trust Console desktop window")
	c.Flags().BoolVar(&asJSON, "json", false, "print what the panel shows as JSON and exit")
	c.AddCommand(newBoardServeCmd())
	return c
}

func newConsoleCmd() *cobra.Command {
	var tab string
	c := &cobra.Command{
		Use:     "console [--tab TAB]",
		Short:   "Open the Signal Box Tier 5 Trust Console desktop window",
		GroupID: groupHuman,
		Args:    usageArgs(cobra.NoArgs),
		RunE: func(_ *cobra.Command, _ []string) error {
			p, err := paths.Resolve()
			if err != nil {
				return err
			}
			return openConsole(p, tab)
		},
	}
	c.Flags().StringVar(&tab, "tab", "", "open on this tab: "+strings.Join(consoleTabs, ", "))
	return c
}

func openConsole(p paths.Paths, tab string) error {
	if tab != "" && !contains(consoleTabs, tab) {
		return agenterr.New(agenterr.Usage, "--tab is %q, want one of %s", tab, strings.Join(consoleTabs, ", "))
	}
	if runtime.GOOS != "linux" {
		return errors.New("the Signal Box Trust Console runs on Linux with Wayland for now")
	}
	req := boardRequest{Cmd: "open_console", Tab: tab}
	_, err := boardCall(p.BoardSocket(), req)
	if err == nil {
		return nil
	}
	var said *boardReplyError
	if errors.As(err, &said) || errors.Is(err, os.ErrDeadlineExceeded) {
		return err
	}
	if err := startBoardServer(p); err != nil {
		return err
	}
	_, err = boardCall(p.BoardSocket(), req)
	return err
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// boardRequest is one line on the panel's socket.
type boardRequest struct {
	Cmd    string        `json:"cmd"`
	Anchor *board.Anchor `json:"anchor,omitempty"`
	Tab    string        `json:"tab,omitempty"`
}

// boardReplyError is the panel's server saying no, as opposed to there
// being no server.
type boardReplyError struct{ msg string }

func (e *boardReplyError) Error() string { return e.msg }

// boardCall sends req to the panel's server and returns its reply.
func boardCall(sock string, req boardRequest) ([]byte, error) {
	conn, err := net.DialTimeout("unix", sock, 300*time.Millisecond)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	b, _ := json.Marshal(req)
	if _, err := conn.Write(append(b, '\n')); err != nil {
		return nil, err
	}
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		return nil, err
	}
	var r struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if json.Unmarshal(line, &r) == nil && !r.OK {
		return line, &boardReplyError{r.Error}
	}
	return line, nil
}

// startBoardServer starts "broker board serve" on its own, outside
// waybar's process tree, and waits for its socket.
func startBoardServer(p paths.Paths) error {
	if err := desktopSession(); err != nil {
		return err
	}
	if _, err := boardWindowPath(); err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if err := paths.MkdirAll(p.State); err != nil {
		return err
	}
	logf, err := os.OpenFile(filepath.Join(p.State, "board.log"), os.O_CREATE|os.O_TRUNC|os.O_APPEND|os.O_WRONLY, paths.FileMode)
	if err != nil {
		return err
	}
	defer logf.Close()
	cmd := exec.Command(exe, "board", "serve")
	cmd.Stdout, cmd.Stderr = logf, logf
	cmd.SysProcAttr = newSession()
	if err := cmd.Start(); err != nil {
		return err
	}
	_ = cmd.Process.Release()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := boardCall(p.BoardSocket(), boardRequest{Cmd: "ping"}); err == nil {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("the Signal Box panel did not start; see %s", filepath.Join(p.State, "board.log"))
}

// boardWindowPath finds broker-board beside broker, else on PATH.
func boardWindowPath() (string, error) {
	if exe, err := os.Executable(); err == nil {
		if p, err := exec.LookPath(filepath.Join(filepath.Dir(exe), "broker-board")); err == nil {
			return p, nil
		}
	}
	p, err := exec.LookPath("broker-board")
	if err != nil {
		return "", errors.New("broker-board is not installed beside broker or on PATH")
	}
	return p, nil
}
