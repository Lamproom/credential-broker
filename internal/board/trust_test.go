package board

import (
	"testing"
	"time"

	"github.com/Lamproom/credential-broker/internal/audit"
	"github.com/Lamproom/credential-broker/internal/vault"
	"github.com/Lamproom/credential-broker/internal/zone"
)

func TestBlockedAlarmAndZoneView(t *testing.T) {
	now := time.Date(2026, 12, 30, 15, 0, 0, 0, time.UTC)
	pol := zone.DefaultPolicy()
	pol.Mode = zone.ModeEnforce
	pol.Secrets.Work = []string{"JIRA_*"}
	pol.Secrets.Personal = []string{"NAS_*"}
	pol.Context[zone.Work] = zone.ContextRule{GitEmail: "nate@digitalturbine.com", ChromeProfile: "Profile 1"}
	pol.Context[zone.Personal] = zone.ContextRule{GitEmail: "nate@theoestudio.com", ChromeProfile: "Profile 3"}

	blk := entry(now.Add(-5*time.Minute), audit.Exec, false, "NAS_ROOT_SSH_KEY")
	blk.Error = "zone_blocked"
	blk.ContextZone = zone.Work
	blk.Zone = zone.Personal
	blk.Reason = "work context cannot access personal secret"

	okWork := entry(now.Add(-10*time.Minute), audit.Exec, true, "JIRA_API_TOKEN")
	okWork.ContextZone = zone.Work
	okWork.Zone = zone.Work

	in := Input{
		Now:     now,
		Secrets: []vault.Secret{{Name: "JIRA_API_TOKEN", Tier: vault.Private}, {Name: "NAS_ROOT_SSH_KEY", Tier: vault.Private}},
		Log:     []audit.Entry{okWork, blk},
		Zones:   pol,
	}
	snap := Build(in)
	lite := BuildLamp(in)
	if lite != snap.Lamp {
		t.Fatalf("BuildLamp = %+v, Build.Lamp = %+v", lite, snap.Lamp)
	}
	if snap.Lamp.Level != "alarm" || snap.Lamp.Count != 1 {
		t.Fatalf("expected alarm lamp count 1, got %+v", snap.Lamp)
	}
	if snap.Zones.Work.TotalSecrets != 1 || snap.Zones.Personal.TotalSecrets != 1 {
		t.Fatalf("zone counts: %+v", snap.Zones)
	}
	if snap.Zones.Matrix.WorkToWork != 1 || snap.Zones.Matrix.WorkToPersonal != 1 {
		t.Fatalf("matrix: %+v", snap.Zones.Matrix)
	}
	bar := Bar(snap.Lamp, func() *Config { c := &Config{}; c.Defaults(); return c }())
	if bar.Class != "alarm" {
		t.Fatalf("bar class: %+v", bar)
	}
	// Dismissing clears the alarm lamp.
	in.Dismissed = Dismissed{snap.Blocked[0].Key: true}
	snap2 := Build(in)
	if snap2.Lamp.Level != "quiet" {
		t.Fatalf("expected quiet after dismiss, got %+v", snap2.Lamp)
	}
}
