package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRun_HelpAndUnknownSubcommand verifies docrefs CLI usage and exit codes.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestRun_HelpAndUnknownSubcommand$' ./cmd/docrefs
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestRun_HelpAndUnknownSubcommand(t *testing.T) {
	t.Parallel()
	var out, errBuf bytes.Buffer
	if code := run([]string{"--help"}, &out, &errBuf); code != 0 {
		t.Fatalf("run(--help) = %d, want 0", code)
	}
	if !strings.Contains(errBuf.String(), "Usage: docrefs") {
		t.Errorf("help text = %q, want usage", errBuf.String())
	}

	errBuf.Reset()
	if code := run(nil, &out, &errBuf); code != 2 {
		t.Fatalf("run(nil) = %d, want 2", code)
	}

	errBuf.Reset()
	if code := run([]string{"bogus"}, &out, &errBuf); code != 2 {
		t.Fatalf("run(bogus) = %d, want 2", code)
	}
}

// TestRun_RefreshAndCheck verifies the docrefs CLI check and refresh commands
// against a temporary module in the working directory.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestRun_RefreshAndCheck$' ./cmd/docrefs
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestRun_RefreshAndCheck(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/cli\n\ngo 1.26.12\n"), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	src := `package cli

// Ping returns true.
//
// # Parameters
//
// None.
//
// # Returns
//
// Always true.
//
// # Example
//
//	_ = Ping()
func Ping() bool { return true }
`
	if err := os.WriteFile(filepath.Join(dir, "cli.go"), []byte(src), 0o600); err != nil {
		t.Fatalf("write cli.go: %v", err)
	}

	t.Chdir(dir)

	var out, errBuf bytes.Buffer
	if code := run([]string{"check"}, &out, &errBuf); code != 1 {
		t.Fatalf("check(before) = %d, want 1 (stderr=%s)", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "docrefs check failed:") {
		t.Errorf("unexpected check stderr: %q", errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"refresh", "./..."}, &out, &errBuf); code != 0 {
		t.Fatalf("refresh = %d, want 0 (stderr=%s)", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "docrefs refresh OK:") {
		t.Errorf("unexpected refresh stdout: %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", "./..."}, &out, &errBuf); code != 0 {
		t.Fatalf("check(after) = %d, want 0 (stderr=%s)", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "docrefs check OK:") {
		t.Errorf("unexpected check stdout: %q", out.String())
	}
}
