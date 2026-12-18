package main

import (
	"fmt"

	"github.com/htcondor/cedar/commands"
	"github.com/htcondor/cedar/security"
	"github.com/htcondor/golang-htcondor/daemon"

	"github.com/bbockelm/golang-ap/internal/condorversion"
)

// scheddSecurityConfig is the command socket's base security policy: the
// server policy the HTCondor configuration (SEC_* knobs) gives the schedd,
// so it authenticates and encrypts like the C++ one, advertising
// condorversion.String() as its version.
//
// The version goes out in every DC_AUTHENTICATE response, and
// Daemon.InstallSecurityLevels gives it to each per-level policy. A C++ peer
// records it as the socket's peer version and gates wire features on it. It
// replaces whatever version golang-htcondor put in the policy, which
// describes the library rather than this schedd.
func scheddSecurityConfig(d *daemon.Daemon) (*security.SecurityConfig, error) {
	sec, err := d.ServerSecurityConfig(commands.QUERY_SCHEDD_ADS, "DAEMON")
	if err != nil {
		return nil, fmt.Errorf("building security config: %w", err)
	}
	sec.RemoteVersion = condorversion.String()
	return sec, nil
}
