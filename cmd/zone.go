package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/Lamproom/credential-broker/internal/agenterr"
	"github.com/Lamproom/credential-broker/internal/audit"
	"github.com/Lamproom/credential-broker/internal/paths"
	"github.com/Lamproom/credential-broker/internal/vault"
	"github.com/Lamproom/credential-broker/internal/zone"
)

func loadZonesPolicy() (*zone.Policy, error) {
	p, err := paths.Resolve()
	if err != nil {
		return nil, err
	}
	pol, err := zone.Load(p.ZonesConfig())
	if err != nil {
		return nil, agenterr.New(agenterr.Usage, "%v", err)
	}
	return pol, nil
}

func checkZonesAccess(v *vault.Vault, names []string, cwd string, pid int, allowCrossZone bool) (zone.CheckResult, *zone.Policy, error) {
	pol, err := loadZonesPolicy()
	if err != nil {
		return zone.CheckResult{}, nil, err
	}
	secrets := make([]vault.Secret, 0, len(names))
	seen := map[string]bool{}
	for _, n := range names {
		if seen[n] {
			continue
		}
		seen[n] = true
		s, gerr := v.Get(n)
		if gerr != nil {
			// Unknown names are reported by resolve/ungranted after this check.
			continue
		}
		secrets = append(secrets, s)
	}
	home, _ := os.UserHomeDir()
	ctx := pol.ResolveContext(cwd, pid, home)
	res := pol.Check(ctx, secrets)
	if res.Enforced && allowCrossZone {
		res.Allowed = true
		res.Enforced = false
	}
	return res, pol, nil
}

func newZoneCmd() *cobra.Command {
	c := &cobra.Command{
		Use:     "zone",
		Short:   "Inspect and manage work vs personal trust zones",
		GroupID: groupHuman,
	}
	c.AddCommand(
		newZoneStatusCmd(),
		newZoneCheckCmd(),
		newZoneSetCmd(),
		newZonePolicyCmd(),
	)
	return c
}

func newZoneStatusCmd() *cobra.Command {
	var asJSON bool
	c := &cobra.Command{
		Use:   "status",
		Short: "Show active zone policy, current directory context, and git firewall hygiene",
		Args:  usageArgs(cobra.NoArgs),
		RunE: func(c *cobra.Command, _ []string) error {
			pol, err := loadZonesPolicy()
			if err != nil {
				return err
			}
			cwd, _ := os.Getwd()
			home, _ := os.UserHomeDir()
			ctx := pol.ResolveContext(cwd, os.Getpid(), home)
			hygiene := zone.InspectGitHygiene(home, filepath.Join(home, "Sites"))
			w, pers, sh := pol.RuleCounts()
			out := struct {
				Mode    string             `json:"mode"`
				Source  string             `json:"source"`
				Exists  bool               `json:"exists"`
				Rules   map[string]int     `json:"rules"`
				Context zone.ContextResult `json:"context"`
				Git     zone.GitHygiene    `json:"git"`
			}{
				Mode:    pol.Mode,
				Source:  pol.Source,
				Exists:  pol.Exists,
				Rules:   map[string]int{"work": w, "personal": pers, "shared": sh},
				Context: ctx,
				Git:     hygiene,
			}
			if asJSON {
				enc := json.NewEncoder(c.OutOrStdout())
				enc.SetEscapeHTML(false)
				enc.SetIndent("", "  ")
				return enc.Encode(out)
			}
			fmt.Fprintf(c.OutOrStdout(), "mode: %s (%s)\n", pol.Mode, pol.Source)
			fmt.Fprintf(c.OutOrStdout(), "rules: %d work, %d personal, %d shared\n", w, pers, sh)
			cz := ctx.Zone
			if cz == "" {
				cz = "neutral"
			}
			fmt.Fprintf(c.OutOrStdout(), "context: %s (%s)\n", cz, ctx.Source)
			if hygiene.OK {
				fmt.Fprintf(c.OutOrStdout(), "git-firewall: ok (%d work repos, %d personal repos)\n", hygiene.WorkRepos, hygiene.PersonalRepos)
			} else {
				fmt.Fprintf(c.OutOrStdout(), "git-firewall: issues found\n")
				for _, issue := range hygiene.Issues {
					fmt.Fprintf(c.OutOrStdout(), "  - %s\n", issue)
				}
			}
			return nil
		},
	}
	c.Flags().BoolVar(&asJSON, "json", false, "machine-readable output")
	return c
}

func newZoneCheckCmd() *cobra.Command {
	var asJSON bool
	c := &cobra.Command{
		Use:   "check [DIR] [NAME...]",
		Short: "Check whether secrets are allowed from DIR",
		Args:  usageArgs(cobra.MinimumNArgs(1)),
		RunE: func(c *cobra.Command, args []string) error {
			pol, err := loadZonesPolicy()
			if err != nil {
				return err
			}
			dir := args[0]
			names := args[1:]
			home, _ := os.UserHomeDir()
			ctx := pol.ResolveContext(dir, 0, home)

			var secrets []vault.Secret
			if len(names) > 0 {
				v, verr := openVault()
				if verr == nil {
					for _, n := range names {
						if s, gerr := v.Get(n); gerr == nil {
							secrets = append(secrets, s)
						} else {
							secrets = append(secrets, vault.Secret{Name: n})
						}
					}
				} else {
					for _, n := range names {
						secrets = append(secrets, vault.Secret{Name: n})
					}
				}
			}
			res := pol.Check(ctx, secrets)
			out := struct {
				Context zone.ContextResult `json:"context"`
				Check   zone.CheckResult   `json:"check"`
			}{Context: ctx, Check: res}
			if asJSON {
				enc := json.NewEncoder(c.OutOrStdout())
				enc.SetEscapeHTML(false)
				enc.SetIndent("", "  ")
				if err := enc.Encode(out); err != nil {
					return err
				}
			} else {
				cz := ctx.Zone
				if cz == "" {
					cz = "neutral"
				}
				fmt.Fprintf(c.OutOrStdout(), "context: %s (%s)\n", cz, ctx.Source)
				if res.Allowed {
					if res.Violation {
						fmt.Fprintf(c.OutOrStdout(), "allowed (audit): %s\n", res.Reason)
					} else {
						fmt.Fprintf(c.OutOrStdout(), "allowed\n")
					}
				} else {
					fmt.Fprintf(c.OutOrStdout(), "blocked (%s): %s\n", res.Kind, res.Reason)
				}
				if len(res.Assigned) > 0 {
					tw := tabwriter.NewWriter(c.OutOrStdout(), 0, 4, 2, ' ', 0)
					for _, a := range res.Assigned {
						z := a.Zone
						if z == "" {
							z = "untagged"
						}
						fmt.Fprintf(tw, "  %s\t%s\t%s\n", a.Name, z, a.Source)
					}
					_ = tw.Flush()
				}
			}
			if !res.Allowed {
				return &agenterr.Error{
					Code:    agenterr.ZoneBlocked,
					Names:   res.Blocked,
					Message: res.Reason,
				}
			}
			return nil
		},
	}
	c.Flags().BoolVar(&asJSON, "json", false, "machine-readable output")
	return c
}

func newZoneSetCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "set NAME <work|personal|shared|clear>",
		Short: "Set or clear a secret's explicit trust zone metadata",
		Args:  usageArgs(cobra.ExactArgs(2)),
		RunE: func(c *cobra.Command, args []string) (err error) {
			name, z := args[0], args[1]
			if z == "clear" {
				z = ""
			}
			e := audit.Entry{Action: audit.Set, Names: []string{name}, Zone: z}
			defer func() { record(c, e, err) }()
			if err := requireTTY(c.InOrStdin(), "broker zone set "+args[0]+" "+args[1]); err != nil {
				return err
			}
			v, err := openVault()
			if err != nil {
				return err
			}
			s, err := v.SetZone(name, z)
			if err != nil {
				return err
			}
			e.Tier = string(s.Tier)
			if s.Zone == "" {
				fmt.Fprintf(c.OutOrStdout(), "cleared zone for %s\n", s.Name)
			} else {
				fmt.Fprintf(c.OutOrStdout(), "set %s zone to %s\n", s.Name, s.Zone)
			}
			return nil
		},
	}
}

func newZonePolicyCmd() *cobra.Command {
	var asJSON bool
	c := &cobra.Command{
		Use:   "policy",
		Short: "Print the loaded zones.toml policy",
		Args:  usageArgs(cobra.NoArgs),
		RunE: func(c *cobra.Command, _ []string) error {
			pol, err := loadZonesPolicy()
			if err != nil {
				return err
			}
			if asJSON {
				enc := json.NewEncoder(c.OutOrStdout())
				enc.SetEscapeHTML(false)
				enc.SetIndent("", "  ")
				return enc.Encode(pol)
			}
			data, err := os.ReadFile(pol.Source)
			if err != nil {
				fmt.Fprintf(c.OutOrStdout(), "no zones.toml at %s (mode: %s)\n", pol.Source, pol.Mode)
				return nil
			}
			_, err = c.OutOrStdout().Write(data)
			return err
		},
	}
	c.Flags().BoolVar(&asJSON, "json", false, "machine-readable output")
	return c
}
