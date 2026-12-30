package cmd

import (
	"encoding/json"
	"testing"
)

func TestDoctorCommand(t *testing.T) {
	seedVault(t)
	out, _ := mustRun(t, "doctor", "--json")
	var rep doctorReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("doctor --json %q: %v", out, err)
	}
	if !rep.OK {
		t.Fatalf("expected doctor OK, got %+v", rep)
	}
	foundVault := false
	for _, ch := range rep.Checks {
		if ch.Name == "vault" && ch.Level == "ok" {
			foundVault = true
		}
	}
	if !foundVault {
		t.Fatalf("missing ok vault check in %+v", rep.Checks)
	}
}

func TestDoctorNoVault(t *testing.T) {
	t.Setenv("BROKER_HOME", t.TempDir())
	out, _ := mustRun(t, "doctor", "--json")
	var rep doctorReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("doctor --json %q: %v", out, err)
	}
	if !rep.OK {
		t.Fatalf("expected doctor OK without vault, got %+v", rep)
	}
	foundVault := false
	for _, ch := range rep.Checks {
		if ch.Name == "vault" && ch.Level == "info" {
			foundVault = true
		}
	}
	if !foundVault {
		t.Fatalf("missing info vault check in %+v", rep.Checks)
	}
}
