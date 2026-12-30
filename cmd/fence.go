package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/Lamproom/credential-broker/internal/agenterr"
	"github.com/Lamproom/credential-broker/internal/audit"
	"github.com/Lamproom/credential-broker/internal/fence"
	"github.com/Lamproom/credential-broker/internal/paths"
)

func newFenceCmd() *cobra.Command {
	var backend string
	var extraRO, extraRW []string
	c := &cobra.Command{
		Use:     "fence -- CMD [ARGS...]",
		Short:   "Run CMD inside the Linux sandbox (bwrap or Landlock) without secrets",
		GroupID: groupAgent,
		Args:    fenceArgs,
		RunE: func(c *cobra.Command, args []string) error {
			dash := c.ArgsLenAtDash()
			argv := args[dash:]
			pol, err := loadZonesPolicy()
			if err != nil {
				return err
			}
			cwd, _ := os.Getwd()
			home, _ := os.UserHomeDir()
			plan, err := fence.BuildPlan(fence.Options{
				Cwd:     cwd,
				Home:    home,
				Backend: backend,
				Policy:  pol,
				ExtraRO: extraRO,
				ExtraRW: extraRW,
			})
			e := audit.Entry{
				Action: audit.Fence,
				Cmd:    argv[0],
				Fence:  true,
			}
			if plan != nil {
				e.FenceBackend = plan.Backend
				e.FenceRoot = plan.RepoRoot
			}
			if pol != nil {
				e.ContextZone = pol.ResolveContext(cwd, os.Getpid(), home).Zone
			}
			if err != nil {
				record(c, e, err)
				return err
			}
			record(c, e, nil)
			started := time.Now()
			err = runChild(c, argv, nil, plan)
			recordExit(c, e, err, time.Since(started))
			return err
		},
	}
	c.Flags().StringVar(&backend, "backend", "", "sandbox backend: auto, bwrap, or landlock")
	c.Flags().StringArrayVar(&extraRO, "ro", nil, "extra path to mount read-only inside the sandbox (repeatable)")
	c.Flags().StringArrayVar(&extraRW, "rw", nil, "extra path to mount read-write inside the sandbox (repeatable)")
	c.AddCommand(
		newFenceToggleCmd(true),
		newFenceToggleCmd(false),
		newFenceStatusCmd(),
	)
	return c
}

func fenceArgs(c *cobra.Command, args []string) error {
	dash := c.ArgsLenAtDash()
	if dash == -1 || dash == len(args) {
		return agenterr.New(agenterr.Usage, "usage: broker fence [--backend auto|bwrap|landlock] -- CMD [ARGS...]")
	}
	if dash != 0 {
		return agenterr.New(agenterr.Usage, "usage: broker fence -- CMD [ARGS...]")
	}
	return nil
}

func newFenceToggleCmd(enable bool) *cobra.Command {
	use := "off"
	short := "Disable default sandbox mode for this session"
	if enable {
		use = "on"
		short = "Enable default sandbox mode for this session"
	}
	return &cobra.Command{
		Use:   use,
		Short: short,
		Args:  usageArgs(cobra.NoArgs),
		RunE: func(c *cobra.Command, _ []string) error {
			p, err := paths.Resolve()
			if err != nil {
				return err
			}
			by := "cli"
			st := fence.State{Enabled: enable, Updated: time.Now().UTC(), By: by}
			if err := fence.SaveState(p.FenceModeFile(), st); err != nil {
				return err
			}
			label := "off"
			if enable {
				label = "on"
			}
			fmt.Fprintf(c.OutOrStdout(), "fence default: %s\n", label)
			return nil
		},
	}
}

func newFenceStatusCmd() *cobra.Command {
	var asJSON bool
	c := &cobra.Command{
		Use:   "status",
		Short: "Show sandbox capability and active default mode",
		Args:  usageArgs(cobra.NoArgs),
		RunE: func(c *cobra.Command, _ []string) error {
			p, err := paths.Resolve()
			if err != nil {
				return err
			}
			pol, err := loadZonesPolicy()
			if err != nil {
				return err
			}
			cap := fence.Probe()
			st, hasState, _ := fence.LoadState(p.FenceModeFile())
			enabled := fence.EffectiveEnabled(false, false, false, pol, p.FenceModeFile())
			source := "policy"
			if env := os.Getenv("BROKER_FENCE"); env == "1" || env == "true" {
				source = "env"
			} else if hasState {
				source = "runtime"
			}
			out := struct {
				Enabled    bool             `json:"enabled"`
				Source     string           `json:"source"`
				PolicyDef  bool             `json:"policy_default"`
				Backend    string           `json:"backend"`
				Capability fence.Capability `json:"capability"`
				Updated    *time.Time       `json:"updated,omitempty"`
			}{
				Enabled:    enabled,
				Source:     source,
				PolicyDef:  pol.Fence.Default,
				Backend:    pol.Fence.Backend,
				Capability: cap,
			}
			if hasState {
				t := st.Updated
				out.Updated = &t
			}
			if asJSON {
				enc := json.NewEncoder(c.OutOrStdout())
				enc.SetEscapeHTML(false)
				enc.SetIndent("", "  ")
				return enc.Encode(out)
			}
			mode := "off"
			if enabled {
				mode = "on"
			}
			fmt.Fprintf(c.OutOrStdout(), "fence: %s (source: %s, configured backend: %s)\n", mode, source, pol.Fence.Backend)
			fmt.Fprintf(c.OutOrStdout(), "bwrap: %v", cap.Bwrap)
			if cap.BwrapPath != "" {
				fmt.Fprintf(c.OutOrStdout(), " (%s)", cap.BwrapPath)
			}
			fmt.Fprintln(c.OutOrStdout())
			fmt.Fprintf(c.OutOrStdout(), "landlock: %v", cap.Landlock)
			if cap.LandlockABI > 0 {
				fmt.Fprintf(c.OutOrStdout(), " (ABI %d)", cap.LandlockABI)
			}
			fmt.Fprintln(c.OutOrStdout())
			return nil
		},
	}
	c.Flags().BoolVar(&asJSON, "json", false, "machine-readable output")
	return c
}

func newFenceExecCmd() *cobra.Command {
	return &cobra.Command{
		Use:    "__fence-exec",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			return fence.ApplyLandlockFromFD(3)
		},
	}
}
