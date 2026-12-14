package main

import (
	"bytes"
	"os/exec"
	"strings"

	"github.com/htcondor/golang-htcondor/config"
	"github.com/htcondor/golang-htcondor/droppriv"
	"github.com/htcondor/golang-htcondor/logging"
)

// fallbackCondorVersion is presented when condor_version cannot be run or
// prints no version line.
const fallbackCondorVersion = "$CondorVersion: 25.0.0 2025-01-01 BuildID: golang-ap $"

// condorLauncher returns the function the schedd starts helper commands
// with: droppriv's StartAsCondor, for the condor account that CONDOR_IDS /
// CONDOR_USER in cfg name. When the schedd runs as root, or has dropped its
// effective ids to condor, the child runs with all of its ids set to the
// condor account. An unprivileged schedd starts the child as itself.
func condorLauncher(cfg *config.Config, log *logging.Logger) func(*exec.Cmd) error {
	mgr, err := droppriv.NewManager(droppriv.ConfigFromHTCondor(cfg))
	if err != nil {
		log.Warn(logging.DestinationGeneral, "cannot resolve the condor account; helper commands will not run", "err", err.Error())
		return func(*exec.Cmd) error { return err }
	}
	return mgr.StartAsCondor
}

// detectCondorVersion returns a "$CondorVersion: ...$" string for the shadow to
// present to the starter, so the starter treats us as a modern peer (enabling
// job_termination, event_notification, request_guidance). It runs
// condor_version from PATH with start, falling back to a plausible modern
// string.
func detectCondorVersion(start func(*exec.Cmd) error) string {
	cmd := exec.Command("condor_version")
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := start(cmd); err != nil {
		return fallbackCondorVersion
	}
	if err := cmd.Wait(); err != nil {
		return fallbackCondorVersion
	}
	for _, line := range strings.Split(out.String(), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "$CondorVersion:") {
			return line
		}
	}
	return fallbackCondorVersion
}
