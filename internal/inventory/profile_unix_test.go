//go:build !windows

package inventory_test

import (
	"errors"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/andreimerlescu/fleet/internal/inventory"
)

// TestLoadProfileFromPath_RejectsFIFO verifies that LoadProfileFromPath fails
// closed immediately with ErrInvalidProfile on a named pipe (FIFO) without
// blocking in os.Open.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestLoadProfileFromPath_RejectsFIFO$' ./internal/inventory
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestLoadProfileFromPath_RejectsFIFO(t *testing.T) {
	t.Parallel()
	fifo := filepath.Join(t.TempDir(), ".fleet.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		_, err := inventory.LoadProfileFromPath("fifo", fifo)
		done <- err
	}()

	select {
	case err := <-done:
		if !errors.Is(err, inventory.ErrInvalidProfile) {
			t.Fatalf("LoadProfileFromPath(FIFO) = %v, want ErrInvalidProfile", err)
		}
	case <-time.After(300 * time.Millisecond):
		t.Fatalf("LoadProfileFromPath(FIFO) blocked instead of failing closed via Lstat")
	}
}
