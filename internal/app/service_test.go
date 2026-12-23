package app_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/andreimerlescu/fleet/internal/app"
	"github.com/andreimerlescu/fleet/internal/execution"
	infrainv "github.com/andreimerlescu/fleet/internal/infra/inventory"
	"github.com/andreimerlescu/fleet/internal/inventory"
	"github.com/andreimerlescu/fleet/internal/security"
)

type fakeExec struct{}

// Exec returns a deterministic succeeded HostResult for application service tests.
//
// # Parameters
//
//   - ctx: Per-host context.
//   - host: Target host.
//   - spec: Command specification.
//
// # Returns
//
// Succeeded execution.HostResult.
//
// # Example
//
//	go test ./internal/app
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - No statically resolvable in-repo references found in the stated scope.
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (fakeExec) Exec(_ context.Context, host inventory.Host, spec execution.CommandSpec) execution.HostResult {
	return execution.HostResult{
		HostID:   host.ID(),
		Address:  host.Endpoint().Address(),
		Username: host.Username().String(),
		Status:   execution.HostStatusSucceeded,
		ExitCode: 0,
		Stdout:   spec.Command() + "\n",
	}
}

// Ping returns a deterministic succeeded HostResult for application service tests.
//
// # Parameters
//
//   - ctx: Per-host context.
//   - host: Target host.
//
// # Returns
//
// Succeeded execution.HostResult.
//
// # Example
//
//	go test ./internal/app
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - No statically resolvable in-repo references found in the stated scope.
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (fakeExec) Ping(_ context.Context, host inventory.Host) execution.HostResult {
	return execution.HostResult{
		HostID:   host.ID(),
		Address:  host.Endpoint().Address(),
		Username: host.Username().String(),
		Status:   execution.HostStatusSucceeded,
		ExitCode: 0,
	}
}

// TestFleetService_ExecutePingAndInventory verifies end-to-end application
// coordination across CSV targeting, policy enforcement, and ping/exec runs.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestFleetService_ExecutePingAndInventory$' ./internal/app
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestFleetService_ExecutePingAndInventory(t *testing.T) {
	t.Parallel()
	src := infrainv.CSVSource{
		FleetName:   "svc-test",
		RawCSV:      "127.0.0.1:2201,127.0.0.1:2202",
		DefaultUser: "fleetop",
	}

	fl, err := app.LoadInventory(t.Context(), app.InventoryRequest{Source: src})
	if err != nil || fl.Len() != 2 {
		t.Fatalf("LoadInventory = (%d, %v), want 2", fl.Len(), err)
	}

	svc, err := app.NewFleetService(fakeExec{})
	if err != nil {
		t.Fatalf("NewFleetService: %v", err)
	}

	pingSnap, err := svc.Ping(t.Context(), app.PingRequest{
		Source:         src,
		PerHostTimeout: 5 * time.Second,
		Dispatch:       execution.DispatchOptions{Concurrency: 2},
	})
	if err != nil || !pingSnap.Summary.AllSucceeded() {
		t.Fatalf("Ping = (%+v, %v)", pingSnap.Summary, err)
	}

	pol, _ := security.NewCommandPolicy([]string{`^sudo date$`}, nil)
	execSnap, err := svc.Execute(t.Context(), app.ExecRequest{
		Source:         src,
		Policy:         pol,
		Command:        "sudo date",
		PerHostTimeout: 5 * time.Second,
		Dispatch:       execution.DispatchOptions{Concurrency: 2},
	})
	if err != nil || !execSnap.Summary.AllSucceeded() {
		t.Fatalf("Execute(allowed) = (%+v, %v)", execSnap.Summary, err)
	}

	if _, err := svc.Execute(t.Context(), app.ExecRequest{
		Source:  src,
		Policy:  pol,
		Command: "sudo id",
	}); err == nil {
		t.Fatal("Execute(denied command) succeeded unexpectedly")
	}

	k, v, err := app.ParseTagFilter("env=staging")
	if err != nil || k != "env" || v != "staging" {
		t.Fatalf("ParseTagFilter = (%q, %q, %v)", k, v, err)
	}
}

type fakeCopier struct{}

// CopyFile returns a deterministic succeeded CopyResult for application service tests.
//
// # Parameters
//
//   - ctx: Per-host context.
//   - host: Target host.
//   - spec: Copy specification.
//
// # Returns
//
// Succeeded execution.CopyResult.
//
// # Example
//
//	go test ./internal/app
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - No statically resolvable in-repo references found in the stated scope.
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (fakeCopier) CopyFile(_ context.Context, host inventory.Host, spec execution.CopySpec) execution.CopyResult {
	return execution.CopyResult{
		HostID:      host.ID(),
		Address:     host.Endpoint().Address(),
		Username:    host.Username().String(),
		Status:      execution.HostStatusSucceeded,
		BytesCopied: 42,
		SHA256:      "abcd",
		RemotePath:  spec.RemotePath(),
	}
}

// TestFleetService_Copy verifies NewFleetServiceWithCopier, uninitialized
// Copy error handling, spec validation, and end-to-end fleet file copy dispatch.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestFleetService_Copy$' ./internal/app
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestFleetService_Copy(t *testing.T) {
	t.Parallel()
	src := infrainv.CSVSource{
		FleetName:   "copy-test",
		RawCSV:      "127.0.0.1:2201,127.0.0.1:2202",
		DefaultUser: "fleetop",
	}

	if _, err := app.NewFleetServiceWithCopier(nil, fakeCopier{}); !errors.Is(err, execution.ErrNilExecutor) {
		t.Fatalf("NewFleetServiceWithCopier(nil, copier) = %v, want ErrNilExecutor", err)
	}
	if _, err := app.NewFleetServiceWithCopier(fakeExec{}, nil); !errors.Is(err, execution.ErrNilCopier) {
		t.Fatalf("NewFleetServiceWithCopier(exec, nil) = %v, want ErrNilCopier", err)
	}

	var nilSvc *app.FleetService
	if _, err := nilSvc.Copy(t.Context(), app.CopyRequest{}); !errors.Is(err, app.ErrInvalidUseCase) {
		t.Fatalf("nil FleetService.Copy = %v, want ErrInvalidUseCase", err)
	}

	execOnlySvc, err := app.NewFleetService(fakeExec{})
	if err != nil {
		t.Fatalf("NewFleetService: %v", err)
	}
	if _, err := execOnlySvc.Copy(t.Context(), app.CopyRequest{
		Source:     src,
		LocalPath:  "./a.txt",
		RemotePath: "/tmp/a.txt",
		Mode:       0o644,
	}); !errors.Is(err, app.ErrInvalidUseCase) {
		t.Fatalf("execOnlySvc.Copy = %v, want ErrInvalidUseCase", err)
	}

	svc, err := app.NewFleetServiceWithCopier(fakeExec{}, fakeCopier{})
	if err != nil {
		t.Fatalf("NewFleetServiceWithCopier: %v", err)
	}

	if _, err := svc.Copy(t.Context(), app.CopyRequest{
		Source:     src,
		LocalPath:  "./a.txt",
		RemotePath: "/tmp/bad\npath",
		Mode:       0o644,
	}); !errors.Is(err, execution.ErrInvalidSpec) {
		t.Fatalf("Copy(invalid remote path) = %v, want ErrInvalidSpec", err)
	}

	snap, err := svc.Copy(t.Context(), app.CopyRequest{
		Source:         src,
		LocalPath:      "./a.txt",
		RemotePath:     "/tmp/a.txt",
		Mode:           0o644,
		PerHostTimeout: 5 * time.Second,
		Dispatch:       execution.DispatchOptions{Concurrency: 2},
	})
	if err != nil {
		t.Fatalf("Copy(valid): %v", err)
	}
	if !snap.Summary.AllSucceeded() || snap.Summary.Succeeded != 2 || len(snap.Results) != 2 {
		t.Fatalf("unexpected Copy snapshot: status=%s summary=%+v results=%+v", snap.Status, snap.Summary, snap.Results)
	}

	drySnap, err := svc.Copy(t.Context(), app.CopyRequest{
		Source:     src,
		LocalPath:  "./a.txt",
		RemotePath: "/tmp/a.txt",
		Mode:       0o644,
		DryRun:     true,
	})
	if err != nil {
		t.Fatalf("Copy(dry-run): %v", err)
	}
	if !drySnap.Summary.AllSucceeded() || drySnap.Summary.DryRun != 2 {
		t.Fatalf("unexpected dry-run Copy snapshot: %+v", drySnap.Summary)
	}

	// Ensure Ping still works on a service constructed via NewFleetServiceWithCopier.
	pingSnap, err := svc.Ping(t.Context(), app.PingRequest{Source: src})
	if err != nil || !pingSnap.Summary.AllSucceeded() {
		t.Fatalf("Ping on NewFleetServiceWithCopier = (%+v, %v)", pingSnap.Summary, err)
	}
}
