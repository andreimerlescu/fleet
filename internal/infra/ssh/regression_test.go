package ssh_test

import (
	"testing"
	"time"

	"github.com/andreimerlescu/fleet/internal/execution"
	fleetssh "github.com/andreimerlescu/fleet/internal/infra/ssh"
	"github.com/andreimerlescu/fleet/internal/inventory"
	"github.com/andreimerlescu/fleet/internal/security"
)

// TestClient_PinnedConcurrentTraceFuncRace verifies that concurrent Ping/Exec
// calls on a HostKeyModePinned Client serialize all TraceFunc invocations via
// Client.traceMu, preventing data races on caller-owned trace slices.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -race -run '^TestClient_PinnedConcurrentTraceFuncRace$' ./internal/infra/ssh
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestClient_PinnedConcurrentTraceFuncRace(t *testing.T) {
	t.Parallel()
	targetLine1, fp1 := makeEd25519HostKey("pin-race-1", "127.0.0.1", 2201)
	targetLine2, fp2 := makeEd25519HostKey("pin-race-2", "127.0.0.1", 2202)
	keyPath := writeTestKey(t, "id_ed25519")

	h := setupTestDoubles(t, doubleConfig{
		KeyscanResponses: map[string]string{
			"127.0.0.1:2201": targetLine1 + "\n",
			"127.0.0.1:2202": targetLine2 + "\n",
		},
	})

	pol, err := security.NewPinnedHostKeyPolicy(map[string]string{
		"127.0.0.1:2201": fp1,
		"127.0.0.1:2202": fp2,
	})
	if err != nil {
		t.Fatalf("NewPinnedHostKeyPolicy: %v", err)
	}

	var traces []string
	c, err := fleetssh.NewClient(fleetssh.ClientConfig{
		HostKeyPolicy:  pol,
		DefaultKeyPath: keyPath,
		SSHBinary:      h.sshBin,
		KeyscanBinary:  h.keyscanBin,
		TraceFunc: func(line string) {
			traces = append(traces, line)
		},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	h1 := mustHost(t, "n1", "127.0.0.1:2201", "fleetop", inventory.JumpHost{})
	h2 := mustHost(t, "n2", "127.0.0.1:2202", "fleetop", inventory.JumpHost{})
	fl, err := inventory.NewFleet("pin-race", []inventory.Host{h1, h2})
	if err != nil {
		t.Fatalf("NewFleet: %v", err)
	}
	disp, err := execution.NewDispatcher(c)
	if err != nil {
		t.Fatalf("NewDispatcher: %v", err)
	}

	snap, err := disp.Ping(t.Context(), fl, 5*time.Second, execution.DispatchOptions{Concurrency: 2})
	if err != nil || !snap.Summary.AllSucceeded() {
		t.Fatalf("Ping failed: err=%v snap=%+v", err, snap)
	}
	if len(traces) == 0 {
		t.Fatalf("expected trace lines, got 0")
	}
}
