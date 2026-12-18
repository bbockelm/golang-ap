package main

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/htcondor/golang-htcondor/config"
	"github.com/htcondor/golang-htcondor/daemon"
	"github.com/htcondor/golang-htcondor/logging"

	"github.com/bbockelm/golang-ap/internal/condorversion"
)

// TestAddressFileCarriesVersion: the address file's second line is
// condorversion.String(). A C++ tool reaching the local schedd takes the
// schedd's version from it (Daemon::readAddressFile).
func TestAddressFileCarriesVersion(t *testing.T) {
	dir := t.TempDir()
	cfg := config.NewEmpty()
	cfg.Set("SCHEDD_ADDRESS_FILE", filepath.Join(dir, ".schedd_address"))
	log, err := logging.New(&logging.Config{OutputPath: filepath.Join(dir, "log")})
	if err != nil {
		t.Fatal(err)
	}
	d, err := daemon.New(daemon.Options{Subsys: "SCHEDD", Config: cfg, Logger: log})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	path := writeAddressFile(d, cfg, ln)
	if path == "" {
		t.Fatal("no address file written")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(b), "\n")
	if len(lines) < 2 || lines[1] != condorversion.String() {
		t.Errorf("address file %q: version line is not %q", b, condorversion.String())
	}
}
