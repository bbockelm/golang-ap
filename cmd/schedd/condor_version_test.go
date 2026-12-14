package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

// fakeCondorVersion puts a condor_version script printing body on PATH.
func fakeCondorVersion(t *testing.T, dir, body string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("uses a shell script")
	}
	script := "#!/bin/sh\n" + body + "\n"
	if err := os.WriteFile(filepath.Join(dir, "condor_version"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestDetectCondorVersionStartsWithLauncher(t *testing.T) {
	fakeCondorVersion(t, t.TempDir(), `echo '$CondorVersion: 26.1.0 2026-12-01 BuildID: test $'; echo '$CondorPlatform: x $'`)
	calls := 0
	got := detectCondorVersion(func(cmd *exec.Cmd) error {
		calls++
		return cmd.Start()
	})
	if calls != 1 {
		t.Fatalf("launcher called %d times, want 1", calls)
	}
	if want := "$CondorVersion: 26.1.0 2026-12-01 BuildID: test $"; got != want {
		t.Errorf("version = %q, want %q", got, want)
	}
}

func TestDetectCondorVersionFallback(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "ran")
	fakeCondorVersion(t, dir, `touch '`+marker+`'; echo '$CondorVersion: 26.1.0 2026-12-01 BuildID: test $'`)

	// A launcher that refuses: the command does not run.
	got := detectCondorVersion(func(*exec.Cmd) error { return errors.New("refused") })
	if got != fallbackCondorVersion {
		t.Errorf("refused launch: version = %q, want the fallback", got)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Errorf("condor_version ran although the launcher refused (stat: %v)", err)
	}

	// No version line, or a failing command.
	for _, body := range []string{"echo nothing here", "exit 1"} {
		fakeCondorVersion(t, t.TempDir(), body)
		if got := detectCondorVersion(func(cmd *exec.Cmd) error { return cmd.Start() }); got != fallbackCondorVersion {
			t.Errorf("%q: version = %q, want the fallback", body, got)
		}
	}
}
