// Package condorversion holds the HTCondor release golang-ap presents to its
// peers: in the DC_AUTHENTICATE handshake, the schedd address file, the
// Scheduler and Submitter ads, and the ShadowVersion its shadow hands the
// starter.
package condorversion

import (
	"strings"

	"github.com/htcondor/golang-htcondor/version"
)

// HTCondorCompat is the C++ HTCondor release whose schedd- and shadow-side
// protocol golang-ap implements. It is neither golang-ap's own version nor
// the version of the HTCondor installed beside it.
//
// C++ peers parse it with CondorVersionInfo and switch protocol behavior on
// built_since_version() checks against it, so it is a capability claim.
// Raising it asserts that golang-ap implements everything the C++ side gates
// on between the old and new values.
//
// The gates at or above 23.0.0 that check this version, in HTCondor main
// (1ef959cc04), and why each is fine:
//
//   - 23.1.0, PeerKnowsProtectedURLs (file_transfer.cpp:6457): assigned,
//     never read.
//   - 23.9.0, PASSWORD login name (condor_auth_passwd.cpp:593, 706, 2343):
//     only the PASSWORD method; cedar does not offer it.
//   - 23.8.0 and 24.9.0, condor_history -type and daemon history
//     (history.cpp:1244, 1261); 24.10.0, condor_qusers -projects
//     (qusers.cpp:937): golang-ap serves neither history nor user-record
//     queries, so these tools fail at the command whatever the version.
//   - 24.5.0, request_guidance (jic_shadow.cpp:1087): the shadow serves it.
//   - Unquoted transfer_output_remaps for schedds after 24.4
//     (submit_utils.cpp:7856): late materialization stores the value as a
//     string, quoted or not.
//   - 25.3.0, delayed chirp attributes (jic_shadow.cpp:2455): the starter
//     nests chirp updates under ChirpDelayedAttrs in register_job_info. The
//     shadow keeps the update ad but nothing applies it to the queue, so its
//     shape does not matter.
//
// The other gates in that range check a different daemon's version: the C++
// schedd checking a starter (cxfer.cpp:76, 96), the C++ shadow checking a
// starter (remoteresource.cpp:987, 1016; pseudo_ops.cpp:1337), a schedd
// checking a startd (dc_startd.cpp:404), a negotiator and a startd checking
// each other (MATCH_INFO, command.cpp:730, dc_startd.h:373), and clients
// checking a collector (dc_collector.cpp:340). Every older gate on this
// version is at 10.6.0 or below, among them late materialization, job sets,
// and the FileTransfer go-ahead, xfer_info and transfer acks that
// condor_submit -spool and condor_transfer_data need.
//
// The ceiling is 25.14.0 (submit_utils.cpp:8335): against a schedd that
// new, condor_submit puts transfer_common_input into a CommonInputFiles
// attribute, and with SUBMIT_SYNTHESIZE_COMMON_INPUT_FILES moves the entries
// of transfer_input_files that every proc shares there too. golang-ap does
// not transfer CommonInputFiles, so those jobs would run without the inputs.
// 25.13.3 is the last release below 25.14.0.
const HTCondorCompat = "25.13.3"

// String renders the "$CondorVersion: ... $" string golang-ap presents:
// HTCondorCompat, then golang-ap's own build in the BuildID segment, where a
// C++ peer keeps it as text and gates nothing on it.
//
// C++ parses the string (CondorVersionInfo::string_to_VersionData) by
// scanning "%d.%d.%d " after "$CondorVersion: ", rejecting a major version
// below 6, and erasing from the first " $", which must be present.
func String() string {
	return "$CondorVersion: " + HTCondorCompat + " BuildID: golang-ap-" + buildID() + " $"
}

// buildID is golang-ap's version and revision as the Go toolchain stamped
// them into this binary, with any whitespace removed so it cannot end the
// version string early.
func buildID() string {
	id := strings.Join(strings.Fields(version.GetBuild().BuildID()), "-")
	if id == "" {
		return "unknown"
	}
	return id
}
