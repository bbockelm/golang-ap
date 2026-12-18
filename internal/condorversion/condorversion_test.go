package condorversion

import (
	"fmt"
	"strings"
	"testing"
)

// parseCxx parses s as CondorVersionInfo::string_to_VersionData does,
// returning the version as major*1e6+minor*1e3+subminor, the scalar C++
// compares in built_since_version, and the text after the number.
func parseCxx(t *testing.T, s string) (int, string) {
	t.Helper()
	const prefix = "$CondorVersion: "
	if !strings.HasPrefix(s, prefix) {
		t.Fatalf("%q does not start with %q", s, prefix)
	}
	rest := s[len(prefix):]
	var major, minor, sub int
	if n, err := fmt.Sscanf(rest, "%d.%d.%d ", &major, &minor, &sub); n != 3 || err != nil {
		t.Fatalf("%q: version number does not scan: %d fields, %v", s, n, err)
	}
	if major < 6 || minor > 99 || sub > 99 {
		t.Fatalf("%q: C++ rejects version %d.%d.%d", s, major, minor, sub)
	}
	sp := strings.IndexByte(rest, ' ')
	if sp < 0 {
		t.Fatalf("%q: no space after the version number", s)
	}
	tail := rest[sp+1:]
	end := strings.Index(tail, " $")
	if end < 0 {
		t.Fatalf("%q: no trailing \" $\"", s)
	}
	return major*1_000_000 + minor*1_000 + sub, tail[:end]
}

func TestStringParsesAsHTCondorCompat(t *testing.T) {
	s := String()
	scalar, tail := parseCxx(t, s)
	want, _ := parseCxx(t, "$CondorVersion: "+HTCondorCompat+" x $")
	if scalar != want {
		t.Errorf("%q parses as %d, want HTCondorCompat %s", s, scalar, HTCondorCompat)
	}
	if !strings.HasPrefix(tail, "BuildID: golang-ap-") {
		t.Errorf("%q: build segment %q does not name golang-ap", s, tail)
	}
	if !strings.HasSuffix(s, " $") || strings.Count(s, "$") != 2 {
		t.Errorf("%q: want exactly one leading and one trailing $", s)
	}
}

// TestCompatBelowCommonInputFiles: condor_submit hands a schedd built since
// 25.14.0 the CommonInputFiles attribute, which golang-ap does not transfer.
func TestCompatBelowCommonInputFiles(t *testing.T) {
	got, _ := parseCxx(t, String())
	ceiling, _ := parseCxx(t, "$CondorVersion: 25.14.0 x $")
	if got >= ceiling {
		t.Errorf("HTCondorCompat %s claims 25.14.0 or later, which requires CommonInputFiles support", HTCondorCompat)
	}
}
