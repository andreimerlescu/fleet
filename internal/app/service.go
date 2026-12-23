// Package app implements the Application Service Layer coordinating use cases
// across the inventory, security, and execution bounded contexts without
// absorbing domain invariants or CLI presentation details.
package app

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"time"

	"github.com/andreimerlescu/fleet/internal/execution"
	"github.com/andreimerlescu/fleet/internal/inventory"
	"github.com/andreimerlescu/fleet/internal/security"
)

// ErrInvalidUseCase is returned when a required use-case dependency is missing.
var ErrInvalidUseCase = errors.New("invalid application service request")

// FilterOptions narrows a loaded Fleet by optional group and "key=value" tag
// selector before execution or display.
type FilterOptions struct {
	Group  string
	TagKey string
	TagVal string
}

// ParseTagFilter splits an optional "key=value" or "key" tag selector into
// separate key and value strings.
//
// # Parameters
//
//   - raw: Optional tag filter expression; blank returns ("", "", nil).
//
// # Returns
//
// Tag key, optional tag value, and an error if key is empty when "=" is used.
//
// # Example
//
//	k, v, err := ParseTagFilter("env=prod")
//	_, _, _ = k, v, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/flags.go:377 (direct call)
//   - internal/app/service_test.go:149 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func ParseTagFilter(raw string) (string, string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", "", nil
	}
	key, val, hasEq := strings.Cut(trimmed, "=")
	key = strings.TrimSpace(key)
	val = strings.TrimSpace(val)
	if key == "" {
		return "", "", fmt.Errorf("tag filter %q missing key: %w", raw, ErrInvalidUseCase)
	}
	if !hasEq {
		return key, "", nil
	}
	return key, val, nil
}

// ExecRequest supplies all inputs needed to run a remote command across a fleet.
type ExecRequest struct {
	Source         inventory.HostSource
	Filter         FilterOptions
	Policy         security.CommandPolicy
	Command        string
	PerHostTimeout time.Duration
	MaxOutputBytes int64
	DryRun         bool
	Dispatch       execution.DispatchOptions
}

// PingRequest supplies all inputs needed to verify SSH reachability across a fleet.
type PingRequest struct {
	Source         inventory.HostSource
	Filter         FilterOptions
	PerHostTimeout time.Duration
	Dispatch       execution.DispatchOptions
}

// InventoryRequest supplies all inputs needed to resolve and filter a Fleet.
type InventoryRequest struct {
	Source inventory.HostSource
	Filter FilterOptions
}

// CopyRequest supplies all inputs needed to copy a local file across a fleet.
type CopyRequest struct {
	Source         inventory.HostSource
	Filter         FilterOptions
	LocalPath      string
	RemotePath     string
	Mode           fs.FileMode
	PerHostTimeout time.Duration
	MaxBytes       int64
	DryRun         bool
	Dispatch       execution.DispatchOptions
}

// FleetService coordinates fleet inventory loading, policy validation, and
// bounded concurrent execution or file copying via domain dispatchers.
type FleetService struct {
	dispatcher     *execution.Dispatcher
	copyDispatcher *execution.CopyDispatcher
}

// NewFleetService creates a FleetService backed by executor.
//
// # Parameters
//
//   - executor: Non-nil execution.RemoteExecutor used for Exec and Ping runs.
//
// # Returns
//
// A *FleetService, or an error wrapping execution.ErrNilExecutor.
//
// # Example
//
//	svc, err := NewFleetService(sshClient)
//	_, _ = svc, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_ping.go:108 (direct call)
//   - cmd/fleet/cmd_run.go:194 (direct call)
//   - internal/app/service_test.go:115 (direct call)
//   - internal/app/service_test.go:230 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func NewFleetService(executor execution.RemoteExecutor) (*FleetService, error) {
	disp, err := execution.NewDispatcher(executor)
	if err != nil {
		return nil, err
	}
	return &FleetService{dispatcher: disp}, nil
}

// NewFleetServiceWithCopier creates a FleetService backed by both executor
// (for Exec and Ping) and copier (for Copy).
//
// # Parameters
//
//   - executor: Non-nil execution.RemoteExecutor used for Exec and Ping runs.
//   - copier: Non-nil execution.RemoteCopier used for Copy runs.
//
// # Returns
//
// A *FleetService, or an error wrapping execution.ErrNilExecutor or
// execution.ErrNilCopier.
//
// # Example
//
//	svc, err := NewFleetServiceWithCopier(sshClient, sshClient)
//	_, _ = svc, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_copy.go:158 (direct call)
//   - internal/app/service_test.go:218 (direct call)
//   - internal/app/service_test.go:221 (direct call)
//   - internal/app/service_test.go:243 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func NewFleetServiceWithCopier(executor execution.RemoteExecutor, copier execution.RemoteCopier) (*FleetService, error) {
	disp, err := execution.NewDispatcher(executor)
	if err != nil {
		return nil, err
	}
	copyDisp, err := execution.NewCopyDispatcher(copier)
	if err != nil {
		return nil, err
	}
	return &FleetService{
		dispatcher:     disp,
		copyDispatcher: copyDisp,
	}, nil
}

// LoadInventory resolves and optionally filters a Fleet from req.Source.
// This helper works even on a nil FleetService receiver because listing
// inventory requires no remote SSH executor.
//
// # Parameters
//
//   - ctx: Cancellation context passed to HostSource.Load.
//   - req: InventoryRequest specifying the HostSource and optional filters.
//
// # Returns
//
// Validated, filtered inventory.Fleet or an error.
//
// # Example
//
//	fl, err := LoadInventory(ctx, InventoryRequest{Source: src})
//	_, _ = fl, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/flags.go:497 (direct call)
//   - internal/app/service.go:272 (direct call)
//   - internal/app/service.go:309 (direct call)
//   - internal/app/service.go:354 (direct call)
//   - internal/app/service_test.go:110 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func LoadInventory(ctx context.Context, req InventoryRequest) (inventory.Fleet, error) {
	if req.Source == nil {
		return inventory.Fleet{}, fmt.Errorf("inventory source is nil: %w", ErrInvalidUseCase)
	}
	fl, err := req.Source.Load(ctx)
	if err != nil {
		return inventory.Fleet{}, fmt.Errorf("load inventory: %w", err)
	}
	filtered, err := fl.Filter(req.Filter.Group, req.Filter.TagKey, req.Filter.TagVal)
	if err != nil {
		return inventory.Fleet{}, fmt.Errorf("filter inventory: %w", err)
	}
	return filtered, nil
}

// Execute resolves the target fleet, validates the command against
// req.Policy, and runs it concurrently via the domain Dispatcher.
//
// # Parameters
//
//   - ctx: Fleet-wide deadline and cancellation context.
//   - req: ExecRequest containing source, policy, command, and bounds.
//
// # Returns
//
// Immutable execution.RunSnapshot, or an error if inventory loading or command
// policy validation fails before dispatch.
//
// # Example
//
//	snap, err := svc.Execute(ctx, req)
//	_, _ = snap, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_run.go:201 (direct call)
//   - internal/app/service_test.go:130 (direct call)
//   - internal/app/service_test.go:141 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (s *FleetService) Execute(ctx context.Context, req ExecRequest) (execution.RunSnapshot, error) {
	if s == nil || s.dispatcher == nil {
		return execution.RunSnapshot{}, fmt.Errorf("fleet service uninitialized: %w", ErrInvalidUseCase)
	}
	spec, err := execution.NewCommandSpec(req.Command, req.Policy, req.PerHostTimeout, req.MaxOutputBytes, req.DryRun)
	if err != nil {
		return execution.RunSnapshot{}, err
	}
	fl, err := LoadInventory(ctx, InventoryRequest{Source: req.Source, Filter: req.Filter})
	if err != nil {
		return execution.RunSnapshot{}, err
	}
	return s.dispatcher.Execute(ctx, fl, spec, req.Dispatch)
}

// Ping resolves the target fleet and concurrently verifies SSH handshakes and
// host keys across every selected host.
//
// # Parameters
//
//   - ctx: Fleet-wide deadline and cancellation context.
//   - req: PingRequest containing source, filters, and timeout settings.
//
// # Returns
//
// Immutable execution.RunSnapshot or an inventory/configuration error.
//
// # Example
//
//	snap, err := svc.Ping(ctx, req)
//	_, _ = snap, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_ping.go:115 (direct call)
//   - internal/app/service_test.go:120 (direct call)
//   - internal/app/service_test.go:287 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (s *FleetService) Ping(ctx context.Context, req PingRequest) (execution.RunSnapshot, error) {
	if s == nil || s.dispatcher == nil {
		return execution.RunSnapshot{}, fmt.Errorf("fleet service uninitialized: %w", ErrInvalidUseCase)
	}
	fl, err := LoadInventory(ctx, InventoryRequest{Source: req.Source, Filter: req.Filter})
	if err != nil {
		return execution.RunSnapshot{}, err
	}
	return s.dispatcher.Ping(ctx, fl, req.PerHostTimeout, req.Dispatch)
}

// Copy resolves the target fleet, validates the copy specification, and
// transfers the file concurrently via the domain CopyDispatcher.
//
// # Parameters
//
//   - ctx: Fleet-wide deadline and cancellation context.
//   - req: CopyRequest containing source, paths, mode, and bounds.
//
// # Returns
//
// Immutable execution.CopyRunSnapshot, or an error wrapping ErrInvalidUseCase,
// execution.ErrInvalidSpec, or inventory loading errors.
//
// # Example
//
//	snap, err := svc.Copy(ctx, req)
//	_, _ = snap, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_copy.go:165 (direct call)
//   - internal/app/service_test.go:226 (direct call)
//   - internal/app/service_test.go:234 (direct call)
//   - internal/app/service_test.go:248 (direct call)
//   - internal/app/service_test.go:257 (direct call)
//   - internal/app/service_test.go:272 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (s *FleetService) Copy(ctx context.Context, req CopyRequest) (execution.CopyRunSnapshot, error) {
	if s == nil || s.copyDispatcher == nil {
		return execution.CopyRunSnapshot{}, fmt.Errorf("fleet service copy uninitialized: %w", ErrInvalidUseCase)
	}
	spec, err := execution.NewCopySpec(req.LocalPath, req.RemotePath, req.Mode, req.PerHostTimeout, req.MaxBytes, req.DryRun)
	if err != nil {
		return execution.CopyRunSnapshot{}, err
	}
	fl, err := LoadInventory(ctx, InventoryRequest{Source: req.Source, Filter: req.Filter})
	if err != nil {
		return execution.CopyRunSnapshot{}, err
	}
	return s.copyDispatcher.Copy(ctx, fl, spec, req.Dispatch)
}
