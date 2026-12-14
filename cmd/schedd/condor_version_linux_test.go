//go:build linux

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/htcondor/golang-htcondor/config"
	"github.com/htcondor/golang-htcondor/droppriv"
	"github.com/htcondor/golang-htcondor/logging"
)

// TestCondorVersionRunsAsCondor runs as a daemon under condor_master does:
// root, with its effective ids dropped to the condor account. condor_version
// must start with its real and effective uid both condor's.
//
// It needs root and a condor account:
//
//	sudo go test ./cmd/schedd -run TestCondorVersionRunsAsCondor -v
func TestCondorVersionRunsAsCondor(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("test requires root")
	}
	info, err := droppriv.LookupUser(context.Background(), "condor")
	if err != nil {
		t.Skipf("no condor account: %v", err)
	}
	if info.UID == 0 || info.GID == 0 {
		t.Skipf("condor account is %d.%d", info.UID, info.GID)
	}

	// The script's directory must be readable by condor.
	dir, err := os.MkdirTemp("", "condor-version-test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	fakeCondorVersion(t, dir, `echo "\$CondorVersion: ruid=$(id -ru) euid=$(id -u) \$"`)

	cfg := config.NewEmpty()
	cfg.Set("CONDOR_IDS", fmt.Sprintf("%d.%d", info.UID, info.GID))
	log, err := logging.New(&logging.Config{OutputPath: filepath.Join(t.TempDir(), "log")})
	if err != nil {
		t.Fatal(err)
	}

	// Drop as daemon.New does: effective ids to condor, real and saved uid root.
	condor := droppriv.Identity{UID: info.UID, GID: info.GID, Name: info.Username}
	dropper, err := droppriv.NewManager(droppriv.Config{Enabled: true, CondorIDs: &condor})
	if err != nil {
		t.Fatal(err)
	}
	if err := dropper.Start(); err != nil {
		t.Fatalf("dropping privileges: %v", err)
	}
	t.Cleanup(func() {
		if err := dropper.Stop(); err != nil {
			t.Errorf("restoring privileges: %v", err)
		}
	})
	if os.Getuid() != 0 || os.Geteuid() != int(info.UID) {
		t.Fatalf("after drop: uid=%d euid=%d, want 0 and %d", os.Getuid(), os.Geteuid(), info.UID)
	}

	got := detectCondorVersion(condorLauncher(cfg, log))
	want := fmt.Sprintf("$CondorVersion: ruid=%d euid=%d $", info.UID, info.UID)
	if got != want {
		t.Errorf("condor_version reported %q, want %q", got, want)
	}
}
