package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Lamproom/credential-broker/internal/board"
	"github.com/Lamproom/credential-broker/internal/fence"
	"github.com/Lamproom/credential-broker/internal/paths"
	"github.com/Lamproom/credential-broker/internal/zone"
)

type doctorCheck struct {
	Name   string `json:"name"`
	Level  string `json:"level"` // ok, warn, fail, info
	Detail string `json:"detail"`
}

type doctorReport struct {
	OK     bool          `json:"ok"`
	Checks []doctorCheck `json:"checks"`
}

func newDoctorCmd() *cobra.Command {
	var asJSON bool
	c := &cobra.Command{
		Use:     "doctor",
		Short:   "Check vault, binaries, keyring, pcscd, and bar integration",
		GroupID: groupHuman,
		Args:    usageArgs(cobra.NoArgs),
		RunE: func(c *cobra.Command, _ []string) error {
			rep := runDoctor()
			if asJSON {
				enc := json.NewEncoder(c.OutOrStdout())
				enc.SetEscapeHTML(false)
				enc.SetIndent("", "  ")
				if err := enc.Encode(rep); err != nil {
					return err
				}
			} else {
				for _, ch := range rep.Checks {
					fmt.Fprintf(c.OutOrStdout(), "%-4s %s: %s\n", ch.Level, ch.Name, ch.Detail)
				}
			}
			if !rep.OK {
				return exitStatus(1)
			}
			return nil
		},
	}
	c.Flags().BoolVar(&asJSON, "json", false, "machine-readable output")
	return c
}

func runDoctor() doctorReport {
	var checks []doctorCheck
	add := func(name, level, detail string) {
		checks = append(checks, doctorCheck{Name: name, Level: level, Detail: detail})
	}

	p, err := paths.Resolve()
	if err != nil {
		add("paths", "fail", err.Error())
		return doctorReport{OK: false, Checks: checks}
	}

	noVault := false
	if v, err := openVault(); isNoVault(err) {
		noVault = true
		add("vault", "info", fmt.Sprintf("no vault yet in %s (run broker init --identity FILE to set up)", p.Data))
	} else if err != nil {
		add("vault", "fail", err.Error())
	} else if secrets, err := v.List(); err != nil {
		add("vault", "fail", err.Error())
	} else {
		pub := 0
		for _, s := range secrets {
			if s.Tier == "public" {
				pub++
			}
		}
		add("vault", "ok", fmt.Sprintf("%s (%d secrets, %d public)", p.Data, len(secrets), pub))
	}

	if _, err := os.Stat(p.ConfigFile()); err == nil {
		add("config", "ok", p.ConfigFile())
	} else if noVault {
		add("config", "info", fmt.Sprintf("%s (created by broker init)", p.ConfigFile()))
	} else {
		add("config", "warn", fmt.Sprintf("missing %s", p.ConfigFile()))
	}

	if _, err := os.Stat(p.BoardConfig()); os.IsNotExist(err) {
		add("board", "info", "no board.toml, Signal Box uses its defaults")
	} else if _, err := board.LoadConfig(p.BoardConfig()); err != nil {
		add("board", "fail", err.Error())
	} else {
		add("board", "ok", p.BoardConfig())
	}

	if pol, err := zone.Load(p.ZonesConfig()); err != nil {
		add("zones", "fail", err.Error())
	} else if !pol.Exists {
		add("zones", "info", fmt.Sprintf("no zones.toml at %s (trust zones off)", p.ZonesConfig()))
	} else {
		w, pers, sh := pol.RuleCounts()
		add("zones", "ok", fmt.Sprintf("mode=%s (%d work, %d personal, %d shared rules)", pol.Mode, w, pers, sh))
	}

	fcap := fence.Probe()
	if !fcap.Supported {
		add("fence", "info", "Linux only")
	} else if fcap.Bwrap || fcap.Landlock {
		parts := []string{}
		if fcap.Bwrap {
			parts = append(parts, "bwrap")
		}
		if fcap.Landlock {
			parts = append(parts, fmt.Sprintf("landlock ABI %d", fcap.LandlockABI))
		}
		add("fence", "ok", strings.Join(parts, ", "))
	} else {
		add("fence", "warn", "neither bwrap nor Landlock available")
	}

	if home, herr := os.UserHomeDir(); herr == nil {
		hy := zone.InspectGitHygiene(home, filepath.Join(home, "Sites"))
		if hy.OK {
			add("git-firewall", "ok", fmt.Sprintf("%d work, %d personal repos clean", hy.WorkRepos, hy.PersonalRepos))
		} else {
			add("git-firewall", "fail", strings.Join(hy.Issues, "; "))
		}
	}

	if _, err := userKeyring(); err != nil {
		add("keyring", "warn", fmt.Sprintf("unavailable: %v", err))
	} else {
		add("keyring", "ok", "accessible")
	}

	for _, bin := range []string{"broker-board", "broker-dialog"} {
		if path, err := findSiblingOrPath(bin); err == nil {
			add(bin, "ok", path)
		} else {
			add(bin, "info", "not found (optional GUI helper)")
		}
	}

	if runtime.GOOS == "linux" {
		if _, err := os.Stat("/run/pcscd/pcscd.comm"); err == nil {
			add("pcscd", "ok", "/run/pcscd/pcscd.comm")
		} else {
			add("pcscd", "info", "socket not active (needed only for YubiKey unlock)")
		}
		if hasRunningProc("gantry-bar") {
			add("bar", "ok", "gantry-bar running")
		} else if hasRunningProc("waybar") {
			add("bar", "ok", "waybar running")
		} else {
			add("bar", "info", "no bar host running")
		}
	}

	ok := true
	for _, ch := range checks {
		if ch.Level == "fail" {
			ok = false
			break
		}
	}
	return doctorReport{OK: ok, Checks: checks}
}

func findSiblingOrPath(name string) (string, error) {
	if exe, err := os.Executable(); err == nil {
		sib := filepath.Join(filepath.Dir(exe), name)
		if info, err := os.Stat(sib); err == nil && !info.IsDir() {
			return sib, nil
		}
	}
	return exec.LookPath(name)
}

func hasRunningProc(target string) bool {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return false
	}
	for _, e := range entries {
		name := e.Name()
		if len(name) == 0 || name[0] < '0' || name[0] > '9' {
			continue
		}
		b, err := os.ReadFile(filepath.Join("/proc", name, "comm"))
		if err != nil {
			continue
		}
		if strings.TrimSpace(string(b)) == target {
			return true
		}
	}
	return false
}
