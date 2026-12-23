package main

import (
	"bytes"
	"path/filepath"
	"testing"
)

// TestFleetCLI_StreamVerboseJSONStderrRace verifies that combining --stream,
// --verbose, and --format json across multiple hosts does not race on the
// shared stderr writer used by both OutputLineSink and TraceFunc.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -race -run '^TestFleetCLI_StreamVerboseJSONStderrRace$' ./cmd/fleet
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestFleetCLI_StreamVerboseJSONStderrRace(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)

	keyPath := filepath.Join(home, ".ssh", "id_ed25519")
	writeTestRestrictedFile(t, keyPath, "test-private-key\n")
	khPath := filepath.Join(home, ".ssh", "known_hosts")
	kh1, _ := makeEd25519KnownHostsEntry(t, "127.0.0.1", 2201)
	writeTestRestrictedFile(t, khPath, kh1+"\n")

	setupCLIDoubles(t, cliDoubleConfig{
		TargetKnownHostsLine: kh1,
	})

	var out, errBuf bytes.Buffer
	code := run(t.Context(), []string{
		"run",
		"--hosts", "127.0.0.1:2201,127.0.0.1:2202,127.0.0.1:2203,127.0.0.1:2204",
		"--user", "fleetop",
		"--key-file", "~/.ssh/id_ed25519",
		"--known-hosts", "~/.ssh/known_hosts",
		"--stream",
		"--verbose",
		"--format", "json",
		"stream-test",
	}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("run --stream --verbose --format json = %d, stderr=%s", code, errBuf.String())
	}
}
