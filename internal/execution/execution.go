// Package execution implements the Core Domain for fleet: orchestrating
// bounded concurrent remote command runs and connectivity checks across an
// inventory.Fleet via the Run aggregate, CommandSpec value object, DomainEvents,
// and Dispatcher worker pool.
package execution

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/andreimerlescu/fleet/internal/inventory"
	"github.com/andreimerlescu/fleet/internal/security"
)

const (
	// DefaultPerHostTimeout caps a single host's SSH dial, handshake, and command execution.
	DefaultPerHostTimeout = 30 * time.Second
	// DefaultMaxOutputBytes caps stdout and stderr capture independently per host.
	DefaultMaxOutputBytes int64 = 1 << 20 // 1 MiB
	// HardMaxOutputBytes prevents unbounded memory allocation from extreme CLI flags.
	HardMaxOutputBytes int64 = 16 << 20 // 16 MiB
	// DefaultMaxCopyBytes caps a single local file copied by fleet copy when unspecified.
	DefaultMaxCopyBytes int64 = 64 << 20 // 64 MiB
	// HardMaxCopyBytes bounds the maximum configurable copy payload limit.
	HardMaxCopyBytes int64 = 512 << 20 // 512 MiB
	// MaxConcurrency bounds the maximum simultaneous worker goroutines per Run.
	MaxConcurrency = 256
)

// Sentinel errors returned by execution domain invariants and orchestration.
var (
	ErrInvalidSpec       = errors.New("invalid command specification")
	ErrInvalidTransition = errors.New("invalid run lifecycle transition")
	ErrInvalidHostIndex  = errors.New("host result index out of bounds")
	ErrNilExecutor       = errors.New("remote executor is nil")
	ErrNilCopier         = errors.New("remote copier is nil")
)

// RunMode distinguishes command execution runs, connectivity ping runs, and file copy runs.
type RunMode string

const (
	RunModeExec RunMode = "exec"
	RunModePing RunMode = "ping"
	RunModeCopy RunMode = "copy"
)

// RunStatus models the aggregate lifecycle state of a fleet Run.
type RunStatus string

const (
	RunStatusPending        RunStatus = "pending"
	RunStatusRunning        RunStatus = "running"
	RunStatusCompleted      RunStatus = "completed"
	RunStatusPartialFailure RunStatus = "partial_failure"
	RunStatusCancelled      RunStatus = "cancelled"
)

// HostStatus classifies the outcome of executing against a single Fleet Host.
type HostStatus string

const (
	HostStatusSucceeded HostStatus = "succeeded"
	HostStatusFailed    HostStatus = "failed"
	HostStatusTimedOut  HostStatus = "timed_out"
	HostStatusCancelled HostStatus = "cancelled"
	HostStatusDryRun    HostStatus = "dry_run"
	HostStatusDenied    HostStatus = "denied"
)

// CommandSpec is an immutable value object describing a validated remote
// command execution request.
type CommandSpec struct {
	command        string
	perHostTimeout time.Duration
	maxOutputBytes int64
	dryRun         bool
}

// NewCommandSpec validates raw against policy and bounds timeout and output
// limits to produce an immutable CommandSpec.
//
// # Parameters
//
//   - raw: Remote shell command string; validated via policy.Evaluate.
//   - policy: Security CommandPolicy enforcing hygiene and allow/deny rules.
//   - perHostTimeout: Per-host execution deadline; 0 defaults to
//     DefaultPerHostTimeout; negative values return ErrInvalidSpec.
//   - maxOutputBytes: Per-stream byte cap; 0 defaults to DefaultMaxOutputBytes;
//     negative or values above HardMaxOutputBytes return ErrInvalidSpec.
//   - dryRun: When true, Dispatcher records planned execution without opening
//     remote SSH connections.
//
// # Returns
//
// A validated CommandSpec, or zero CommandSpec and an error wrapping a policy
// sentinel or ErrInvalidSpec.
//
// # Example
//
//	spec, err := NewCommandSpec("sudo date", security.DefaultCommandPolicy(), 10*time.Second, 1<<20, false)
//	if err != nil {
//	    return err
//	}
//	_ = spec.Command()
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/app/service.go:268 (direct call)
//   - internal/execution/execution_test.go:161 (direct call)
//   - internal/execution/execution_test.go:196 (direct call)
//   - internal/execution/execution_test.go:292 (direct call)
//   - internal/execution/execution_test.go:383 (direct call)
//   - internal/execution/execution_test.go:471 (direct call)
//   - internal/execution/execution_test.go:667 (direct call)
//   - internal/infra/ssh/client_test.go:1296 (direct call)
//   - internal/infra/ssh/client_test.go:1304 (direct call)
//   - internal/infra/ssh/client_test.go:1312 (direct call)
//   - internal/infra/ssh/client_test.go:1323 (direct call)
//   - internal/infra/ssh/client_test.go:1584 (direct call)
//   - internal/infra/ssh/client_test.go:1690 (direct call)
//   - internal/infra/ssh/client_test.go:1697 (direct call)
//   - internal/infra/ssh/client_test.go:1990 (direct call)
//   - internal/infra/ssh/client_test.go:2011 (direct call)
//   - internal/infra/ssh/client_test.go:2142 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func NewCommandSpec(raw string, policy security.CommandPolicy, perHostTimeout time.Duration, maxOutputBytes int64, dryRun bool) (CommandSpec, error) {
	if _, err := policy.Evaluate(raw); err != nil {
		return CommandSpec{}, fmt.Errorf("evaluate command policy: %w", err)
	}
	if perHostTimeout < 0 {
		return CommandSpec{}, fmt.Errorf("per-host timeout %v must be non-negative: %w", perHostTimeout, ErrInvalidSpec)
	}
	if perHostTimeout == 0 {
		perHostTimeout = DefaultPerHostTimeout
	}
	if maxOutputBytes < 0 || maxOutputBytes > HardMaxOutputBytes {
		return CommandSpec{}, fmt.Errorf("max output bytes %d must be in [0, %d]: %w", maxOutputBytes, HardMaxOutputBytes, ErrInvalidSpec)
	}
	if maxOutputBytes == 0 {
		maxOutputBytes = DefaultMaxOutputBytes
	}
	return CommandSpec{
		command:        raw,
		perHostTimeout: perHostTimeout,
		maxOutputBytes: maxOutputBytes,
		dryRun:         dryRun,
	}, nil
}

// Command returns the policy-approved remote command string.
//
// # Parameters
//
// None. Operates on the immutable CommandSpec value.
//
// # Returns
//
// Validated command string.
//
// # Example
//
//	_ = spec.Command()
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/app/service_test.go:48 (direct call)
//   - internal/execution/execution.go:1025 (direct call)
//   - internal/execution/execution.go:1032 (direct call)
//   - internal/execution/execution_test.go:165 (direct call)
//   - internal/infra/ssh/client.go:295 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (s CommandSpec) Command() string { return s.command }

// PerHostTimeout returns the execution deadline enforced per host.
//
// # Parameters
//
// None. Operates on the immutable CommandSpec value.
//
// # Returns
//
// Positive timeout duration.
//
// # Example
//
//	_ = spec.PerHostTimeout()
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/execution/execution.go:1025 (direct call)
//   - internal/execution/execution_test.go:165 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (s CommandSpec) PerHostTimeout() time.Duration { return s.perHostTimeout }

// MaxOutputBytes returns the independent byte cap for stdout and stderr.
//
// # Parameters
//
// None. Operates on the immutable CommandSpec value.
//
// # Returns
//
// Byte cap in [1, HardMaxOutputBytes].
//
// # Example
//
//	_ = spec.MaxOutputBytes()
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:295 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (s CommandSpec) MaxOutputBytes() int64 { return s.maxOutputBytes }

// DryRun reports whether execution should skip live SSH dispatch.
//
// # Parameters
//
// None. Operates on the immutable CommandSpec value.
//
// # Returns
//
// true when dry-run mode is active.
//
// # Example
//
//	_ = spec.DryRun()
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/execution/execution.go:1026 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (s CommandSpec) DryRun() bool { return s.dryRun }

// HostResult is an immutable value object capturing the complete observable
// outcome of executing a command or ping against a single Host.
type HostResult struct {
	HostID          string
	Address         string
	Username        string
	Status          HostStatus
	ExitCode        int
	Stdout          string
	Stderr          string
	StdoutTruncated bool
	StderrTruncated bool
	Duration        time.Duration
	ErrorMessage    string
}

// OK reports whether the host operation succeeded (or completed as a dry run).
//
// # Parameters
//
// None. Operates on the immutable HostResult value.
//
// # Returns
//
// true for HostStatusSucceeded and HostStatusDryRun; false otherwise.
//
// # Example
//
//	if !res.OK() {
//	    // handle failure
//	}
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/execution/execution.go:1175 (direct call)
//   - internal/infra/ssh/client_test.go:1325 (direct call)
//   - internal/infra/ssh/client_test.go:1462 (direct call)
//   - internal/infra/ssh/client_test.go:1476 (direct call)
//   - internal/infra/ssh/client_test.go:1490 (direct call)
//   - internal/infra/ssh/client_test.go:1506 (direct call)
//   - internal/infra/ssh/client_test.go:1523 (direct call)
//   - internal/infra/ssh/client_test.go:1586 (direct call)
//   - internal/infra/ssh/client_test.go:1628 (direct call)
//   - internal/infra/ssh/client_test.go:1692 (direct call)
//   - internal/reporting/renderer.go:1028 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (r HostResult) OK() bool {
	return r.Status == HostStatusSucceeded || r.Status == HostStatusDryRun
}

// DomainEventKind identifies meaningful past-tense facts in a Run lifecycle.
type DomainEventKind string

const (
	EventRunStarted    DomainEventKind = "RunStarted"
	EventHostCompleted DomainEventKind = "HostCompleted"
	EventRunFinished   DomainEventKind = "RunFinished"
)

// EventSink receives past-tense DomainEvents emitted during Run or Copy
// lifecycle transitions. Callbacks are always invoked outside internal locks;
// EventHostCompleted may be called concurrently from worker goroutines.
type EventSink func(DomainEvent)

// OutputLineSink receives incremental stdout or stderr lines streamed from a
// remote host execution. Implementations must be safe for concurrent calls.
type OutputLineSink func(hostID, stream, line string)

// DomainEvent records a past-tense domain fact emitted by the Run aggregate.
type DomainEvent struct {
	Kind       DomainEventKind `json:"kind"`
	RunID      string          `json:"run_id"`
	OccurredAt time.Time       `json:"occurred_at"`
	HostID     string          `json:"host_id,omitempty"`
	HostStatus HostStatus      `json:"host_status,omitempty"`
	RunStatus  RunStatus       `json:"run_status,omitempty"`
}

// RunSummary holds aggregate outcome counts and latency percentiles derived
// from a completed Run.
type RunSummary struct {
	Total        int
	Succeeded    int
	Failed       int
	TimedOut     int
	Cancelled    int
	DryRun       int
	Denied       int
	WallDuration time.Duration
	MinDuration  time.Duration
	P50Duration  time.Duration
	P95Duration  time.Duration
	MaxDuration  time.Duration
}

// AllSucceeded reports whether every host in the run succeeded or dry-ran with
// zero failures, timeouts, denials, or cancellations.
//
// # Parameters
//
// None. Operates on the RunSummary value.
//
// # Returns
//
// true when Total > 0 and Succeeded+DryRun == Total.
//
// # Example
//
//	if summary.AllSucceeded() {
//	    // exit 0
//	}
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_ping.go:145 (direct call)
//   - cmd/fleet/cmd_run.go:235 (direct call)
//   - internal/app/service_test.go:125 (direct call)
//   - internal/app/service_test.go:137 (direct call)
//   - internal/app/service_test.go:288 (direct call)
//   - internal/execution/execution.go:735 (direct call)
//   - internal/execution/execution.go:737 (direct call)
//   - internal/execution/execution_test.go:256 (direct call)
//   - internal/execution/execution_test.go:401 (direct call)
//   - internal/execution/execution_test.go:484 (direct call)
//   - internal/infra/ssh/client_test.go:2147 (direct call)
//   - internal/infra/ssh/regression_test.go:79 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (s RunSummary) AllSucceeded() bool {
	return s.Total > 0 && (s.Succeeded+s.DryRun) == s.Total
}

// RunSnapshot is an immutable point-in-time read model of a Run aggregate.
type RunSnapshot struct {
	ID         string
	FleetName  string
	Mode       RunMode
	Command    string
	Status     RunStatus
	StartedAt  time.Time
	FinishedAt time.Time
	Results    []HostResult
	Events     []DomainEvent
	Summary    RunSummary
}

// Run is the Core Domain Aggregate Root coordinating lifecycle invariants for
// executing one command or ping across a Fleet. All mutable state is guarded
// by mu so concurrent workers can record host outcomes safely.
type Run struct {
	id        string
	fleetName string
	mode      RunMode
	command   string
	hostCount int

	mu         sync.Mutex
	status     RunStatus     // guarded by mu
	startedAt  time.Time     // guarded by mu
	finishedAt time.Time     // guarded by mu
	results    []HostResult  // guarded by mu; indexed by host position
	recorded   []bool        // guarded by mu; tracks which indices were filled
	events     []DomainEvent // guarded by mu
}

// NewRun constructs a new Run aggregate in RunStatusPending for fleet.
//
// # Parameters
//
//   - fleet: Non-empty target Fleet snapshot.
//   - mode: RunModeExec or RunModePing.
//   - command: Validated remote command (empty for RunModePing).
//
// # Returns
//
// A *Run ready for Start, or an error if fleet is empty or random ID
// generation fails.
//
// # Example
//
//	run, err := NewRun(fleet, RunModePing, "")
//	_, _ = run, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/execution/execution.go:1122 (direct call)
//   - internal/execution/execution_test.go:427 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func NewRun(fleet inventory.Fleet, mode RunMode, command string) (*Run, error) {
	if fleet.Len() == 0 {
		return nil, inventory.ErrEmptyFleet
	}
	id, err := newRunID()
	if err != nil {
		return nil, err
	}
	n := fleet.Len()
	return &Run{
		id:        id,
		fleetName: fleet.Name(),
		mode:      mode,
		command:   command,
		hostCount: n,
		status:    RunStatusPending,
		results:   make([]HostResult, n),
		recorded:  make([]bool, n),
		events:    make([]DomainEvent, 0, n+2),
	}, nil
}

// newRunID generates a 128-bit cryptographically random identifier for a Run.
//
// # Parameters
//
// None.
//
// # Returns
//
// Lowercase hex-prefixed ID ("run-<32 hex chars>") or an entropy error.
//
// # Example
//
//	id, err := newRunID()
//	_, _ = id, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/execution/execution.go:460 (direct call)
//   - internal/execution/execution.go:1770 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func newRunID() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("generate run id: %w", err)
	}
	return "run-" + hex.EncodeToString(buf[:]), nil
}

// Start transitions the Run from RunStatusPending to RunStatusRunning and
// emits EventRunStarted. Calling Start twice fails with ErrInvalidTransition.
//
// # Parameters
//
//   - now: Start timestamp recorded in UTC.
//
// # Returns
//
// nil on valid transition, or ErrInvalidTransition.
//
// # Example
//
//	if err := run.Start(time.Now().UTC()); err != nil {
//	    return err
//	}
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/execution/execution_test.go:435 (direct call)
//   - internal/execution/execution_test.go:438 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (r *Run) Start(now time.Time) error {
	_, err := r.startEvent(now)
	return err
}

// startEvent transitions the Run from RunStatusPending to RunStatusRunning
// under r.mu and returns the emitted EventRunStarted value after unlocking.
//
// # Parameters
//
//   - now: Start timestamp recorded in UTC.
//
// # Returns
//
// The recorded DomainEvent and nil, or zero DomainEvent and ErrInvalidTransition.
//
// # Example
//
//	ev, err := run.startEvent(time.Now().UTC())
//	_, _ = ev, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/execution/execution.go:535 (direct call)
//   - internal/execution/execution.go:1126 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (r *Run) startEvent(now time.Time) (DomainEvent, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.status != RunStatusPending {
		return DomainEvent{}, fmt.Errorf("start run from %s: %w", r.status, ErrInvalidTransition)
	}
	ts := now.UTC()
	r.status = RunStatusRunning
	r.startedAt = ts
	ev := DomainEvent{
		Kind:       EventRunStarted,
		RunID:      r.id,
		OccurredAt: ts,
		RunStatus:  RunStatusRunning,
	}
	r.events = append(r.events, ev)
	return ev, nil
}

// RecordResult stores the immutable outcome for host position index and emits
// EventHostCompleted. Safe for concurrent invocation by worker goroutines.
//
// # Parameters
//
//   - index: Zero-based position of the host in the Fleet [0, hostCount).
//   - res: Immutable HostResult value.
//   - now: Completion timestamp recorded in UTC.
//
// # Returns
//
// nil on success, ErrInvalidTransition if the Run is not Running or index was
// already recorded, or ErrInvalidHostIndex if index is out of range.
//
// # Example
//
//	err := run.RecordResult(0, HostResult{HostID: "node-1", Status: HostStatusSucceeded}, time.Now().UTC())
//	_ = err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/execution/execution_test.go:441 (direct call)
//   - internal/execution/execution_test.go:444 (direct call)
//   - internal/execution/execution_test.go:447 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (r *Run) RecordResult(index int, res HostResult, now time.Time) error {
	_, err := r.recordResultEvent(index, res, now)
	return err
}

// recordResultEvent records res for host index under r.mu and returns the
// emitted EventHostCompleted value after releasing the lock.
//
// # Parameters
//
//   - index: Zero-based position of the host in the Fleet [0, hostCount).
//   - res: Immutable HostResult value.
//   - now: Completion timestamp recorded in UTC.
//
// # Returns
//
// Emitted DomainEvent and nil, or zero DomainEvent and ErrInvalidTransition or
// ErrInvalidHostIndex.
//
// # Example
//
//	ev, err := run.recordResultEvent(0, HostResult{HostID: "node-1", Status: HostStatusSucceeded}, time.Now().UTC())
//	_, _ = ev, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/execution/execution.go:611 (direct call)
//   - internal/execution/execution.go:1171 (direct call)
//   - internal/execution/execution.go:1195 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (r *Run) recordResultEvent(index int, res HostResult, now time.Time) (DomainEvent, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.status != RunStatusRunning {
		return DomainEvent{}, fmt.Errorf("record result while run is %s: %w", r.status, ErrInvalidTransition)
	}
	if index < 0 || index >= r.hostCount {
		return DomainEvent{}, fmt.Errorf("index %d for fleet size %d: %w", index, r.hostCount, ErrInvalidHostIndex)
	}
	if r.recorded[index] {
		return DomainEvent{}, fmt.Errorf("duplicate result for host index %d: %w", index, ErrInvalidTransition)
	}
	r.results[index] = res
	r.recorded[index] = true
	ev := DomainEvent{
		Kind:       EventHostCompleted,
		RunID:      r.id,
		OccurredAt: now.UTC(),
		HostID:     res.HostID,
		HostStatus: res.Status,
	}
	r.events = append(r.events, ev)
	return ev, nil
}

// Finish transitions the Run from RunStatusRunning to its terminal status
// (RunStatusCompleted, RunStatusPartialFailure, or RunStatusCancelled) and
// emits EventRunFinished.
//
// # Parameters
//
//   - now: Completion timestamp recorded in UTC.
//   - cancelled: True when the run terminated because its context was cancelled.
//
// # Returns
//
// nil on valid transition, or ErrInvalidTransition.
//
// # Example
//
//	if err := run.Finish(time.Now().UTC(), false); err != nil {
//	    return err
//	}
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/execution/execution_test.go:432 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (r *Run) Finish(now time.Time, cancelled bool) error {
	_, err := r.finishEvent(now, cancelled)
	return err
}

// finishEvent transitions the Run to its terminal status under r.mu and returns
// the emitted EventRunFinished value after releasing the lock.
//
// # Parameters
//
//   - now: Completion timestamp recorded in UTC.
//   - cancelled: True when terminated due to parent context cancellation.
//
// # Returns
//
// Emitted DomainEvent and nil, or zero DomainEvent and ErrInvalidTransition.
//
// # Example
//
//	ev, err := run.finishEvent(time.Now().UTC(), false)
//	_, _ = ev, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/execution/execution.go:695 (direct call)
//   - internal/execution/execution.go:1208 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (r *Run) finishEvent(now time.Time, cancelled bool) (DomainEvent, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.status != RunStatusRunning {
		return DomainEvent{}, fmt.Errorf("finish run from %s: %w", r.status, ErrInvalidTransition)
	}
	ts := now.UTC()
	r.finishedAt = ts

	summary := computeSummaryLocked(r.results, r.recorded, ts.Sub(r.startedAt))
	switch {
	case cancelled && !summary.AllSucceeded():
		r.status = RunStatusCancelled
	case summary.AllSucceeded():
		r.status = RunStatusCompleted
	default:
		r.status = RunStatusPartialFailure
	}
	ev := DomainEvent{
		Kind:       EventRunFinished,
		RunID:      r.id,
		OccurredAt: ts,
		RunStatus:  r.status,
	}
	r.events = append(r.events, ev)
	return ev, nil
}

// Snapshot returns a deeply independent RunSnapshot safe to inspect without
// holding locks.
//
// # Parameters
//
// None. Operates under r.mu.
//
// # Returns
//
// Immutable RunSnapshot containing defensive copies of results and events.
//
// # Example
//
//	snap := run.Snapshot()
//	fmt.Println(snap.Status, snap.Summary.Succeeded)
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/execution/execution.go:1215 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (r *Run) Snapshot() RunSnapshot {
	r.mu.Lock()
	defer r.mu.Unlock()

	results := make([]HostResult, 0, r.hostCount)
	for i := 0; i < r.hostCount; i++ {
		if r.recorded[i] {
			results = append(results, r.results[i])
		}
	}
	var wall time.Duration
	if !r.startedAt.IsZero() && !r.finishedAt.IsZero() {
		wall = r.finishedAt.Sub(r.startedAt)
	}
	return RunSnapshot{
		ID:         r.id,
		FleetName:  r.fleetName,
		Mode:       r.mode,
		Command:    r.command,
		Status:     r.status,
		StartedAt:  r.startedAt,
		FinishedAt: r.finishedAt,
		Results:    results,
		Events:     slices.Clone(r.events),
		Summary:    computeSummaryLocked(r.results, r.recorded, wall),
	}
}

// computeSummaryLocked aggregates counts and nearest-rank latency percentiles.
// Callers must hold r.mu.
//
// # Parameters
//
//   - results: Indexed HostResult slice.
//   - recorded: Presence bitmap matching results.
//   - wall: Wall-clock duration of the Run.
//
// # Returns
//
// Computed RunSummary value.
//
// # Example
//
//	summary := computeSummaryLocked(r.results, r.recorded, time.Second)
//	_ = summary
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/execution/execution.go:733 (direct call)
//   - internal/execution/execution.go:799 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func computeSummaryLocked(results []HostResult, recorded []bool, wall time.Duration) RunSummary {
	var s RunSummary
	if wall > 0 {
		s.WallDuration = wall
	}
	durations := make([]time.Duration, 0, len(results))
	for i, res := range results {
		if !recorded[i] {
			continue
		}
		s.Total++
		durations = append(durations, res.Duration)
		switch res.Status {
		case HostStatusSucceeded:
			s.Succeeded++
		case HostStatusFailed:
			s.Failed++
		case HostStatusTimedOut:
			s.TimedOut++
		case HostStatusCancelled:
			s.Cancelled++
		case HostStatusDryRun:
			s.DryRun++
		case HostStatusDenied:
			s.Denied++
		}
	}
	if len(durations) > 0 {
		slices.Sort(durations)
		s.MinDuration = durations[0]
		s.MaxDuration = durations[len(durations)-1]
		s.P50Duration = percentileDuration(durations, 50)
		s.P95Duration = percentileDuration(durations, 95)
	}
	return s
}

// percentileDuration returns the nearest-rank p-th percentile from a sorted
// non-empty duration slice.
//
// # Parameters
//
//   - sorted: Ascending-sorted, non-empty slice of durations.
//   - pct: Integer percentile in [1, 100].
//
// # Returns
//
// The nearest-rank duration value.
//
// # Example
//
//	p95 := percentileDuration([]time.Duration{time.Millisecond, 5 * time.Millisecond}, 95)
//	_ = p95
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/execution/execution.go:860 (direct call)
//   - internal/execution/execution.go:861 (direct call)
//   - internal/execution/execution.go:2043 (direct call)
//   - internal/execution/execution.go:2044 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func percentileDuration(sorted []time.Duration, pct int) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	rank := (pct*len(sorted) + 99) / 100
	if rank < 1 {
		rank = 1
	}
	if rank > len(sorted) {
		rank = len(sorted)
	}
	return sorted[rank-1]
}

// RemoteExecutor is the infrastructure gateway port invoked by Dispatcher to
// run commands or connectivity checks against individual Host targets.
// Implementations must honor ctx cancellation and be safe for concurrent calls.
type RemoteExecutor interface {
	Exec(ctx context.Context, host inventory.Host, spec CommandSpec) HostResult
	Ping(ctx context.Context, host inventory.Host) HostResult
}

// DispatchOptions tunes bounded worker concurrency, failure behavior, and
// optional lifecycle event streaming.
type DispatchOptions struct {
	// Concurrency limits parallel host executions; <= 0 uses a bounded default.
	Concurrency int
	// FailFast cancels remaining pending/in-flight hosts after the first error.
	FailFast bool
	// EventSink receives DomainEvents immediately after state transitions
	// without holding internal Run locks. EventHostCompleted may be invoked
	// concurrently by worker goroutines.
	EventSink EventSink
}

// Dispatcher executes a Run across an inventory.Fleet with a bounded worker
// pool, deterministic result ordering, and strict goroutine ownership.
type Dispatcher struct {
	executor RemoteExecutor
	now      func() time.Time
}

// NewDispatcher constructs a Dispatcher backed by executor.
//
// # Parameters
//
//   - executor: Non-nil RemoteExecutor implementation safe for concurrent use.
//
// # Returns
//
// A *Dispatcher, or ErrNilExecutor when executor is nil.
//
// # Example
//
//	d, err := NewDispatcher(sshClient)
//	if err != nil {
//	    return err
//	}
//	_ = d
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/app/service.go:143 (direct call)
//   - internal/app/service.go:179 (direct call)
//   - internal/execution/execution_test.go:235 (direct call)
//   - internal/execution/execution_test.go:299 (direct call)
//   - internal/execution/execution_test.go:332 (direct call)
//   - internal/execution/execution_test.go:388 (direct call)
//   - internal/execution/execution_test.go:475 (direct call)
//   - internal/execution/execution_test.go:678 (direct call)
//   - internal/infra/ssh/client_test.go:2136 (direct call)
//   - internal/infra/ssh/regression_test.go:73 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func NewDispatcher(executor RemoteExecutor) (*Dispatcher, error) {
	if executor == nil {
		return nil, ErrNilExecutor
	}
	return &Dispatcher{
		executor: executor,
		now:      func() time.Time { return time.Now().UTC() },
	}, nil
}

// indexedHost binds a Fleet host entity to its deterministic slot index.
type indexedHost struct {
	index int
	host  inventory.Host
}

// Execute dispatches spec concurrently across every Host in fleet using a
// bounded worker pool. It returns an immutable RunSnapshot containing results
// in deterministic Fleet order; a host failure is reflected in the snapshot
// rather than discarding sibling host outputs.
//
// # Parameters
//
//   - ctx: Controls fleet-wide cancellation and deadline. Must be non-nil.
//   - fleet: Non-empty target Fleet snapshot.
//   - spec: Policy-validated CommandSpec.
//   - opts: Bounded concurrency and fail-fast settings.
//
// # Returns
//
// A completed RunSnapshot and nil error on normal completion (even if some
// hosts failed), or an error only when the run cannot be initialized.
//
// # Example
//
//	snap, err := dispatcher.Execute(ctx, fleet, spec, DispatchOptions{Concurrency: 8})
//	if err != nil {
//	    return err
//	}
//	fmt.Println(snap.Summary.AllSucceeded())
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/app/service.go:276 (direct call)
//   - internal/execution/execution_test.go:242 (direct call)
//   - internal/execution/execution_test.go:309 (direct call)
//   - internal/execution/execution_test.go:346 (direct call)
//   - internal/execution/execution_test.go:394 (direct call)
//   - internal/execution/execution_test.go:483 (direct call)
//   - internal/execution/execution_test.go:685 (direct call)
//   - internal/infra/ssh/client_test.go:2146 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (d *Dispatcher) Execute(ctx context.Context, fleet inventory.Fleet, spec CommandSpec, opts DispatchOptions) (RunSnapshot, error) {
	return d.dispatch(ctx, fleet, RunModeExec, spec.Command(), spec.PerHostTimeout(), opts, func(hostCtx context.Context, h inventory.Host) HostResult {
		if spec.DryRun() {
			return HostResult{
				HostID:   h.ID(),
				Address:  h.Endpoint().Address(),
				Username: h.Username().String(),
				Status:   HostStatusDryRun,
				Stdout:   fmt.Sprintf("[dry-run] would execute on %s@%s: %s", h.Username(), h.Endpoint(), spec.Command()),
			}
		}
		return d.executor.Exec(hostCtx, h, spec)
	})
}

// Ping concurrently verifies TCP reachability, SSH handshake, and host-key
// identity across every Host in fleet.
//
// # Parameters
//
//   - ctx: Controls fleet-wide cancellation and deadline. Must be non-nil.
//   - fleet: Non-empty target Fleet snapshot.
//   - perHostTimeout: Deadline per host; <= 0 uses DefaultPerHostTimeout.
//   - opts: Bounded concurrency and fail-fast settings.
//
// # Returns
//
// A completed RunSnapshot with per-host ping latency and pass/fail status.
//
// # Example
//
//	snap, err := dispatcher.Ping(ctx, fleet, 10*time.Second, DispatchOptions{Concurrency: 8})
//	_, _ = snap, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/app/service.go:313 (direct call)
//   - internal/infra/ssh/regression_test.go:78 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (d *Dispatcher) Ping(ctx context.Context, fleet inventory.Fleet, perHostTimeout time.Duration, opts DispatchOptions) (RunSnapshot, error) {
	if perHostTimeout <= 0 {
		perHostTimeout = DefaultPerHostTimeout
	}
	return d.dispatch(ctx, fleet, RunModePing, "", perHostTimeout, opts, func(hostCtx context.Context, h inventory.Host) HostResult {
		return d.executor.Ping(hostCtx, h)
	})
}

// dispatch owns the bounded worker pool lifecycle:
//  1. Sole producer goroutine sends indexedHost values over an unbuffered jobs
//     channel and closes it on completion or cancellation.
//  2. Exactly workers goroutines drain jobs, execute with a per-host timeout
//     context released per iteration, and record results into Run under lock.
//  3. All goroutines are joined via wg.Wait() before recording any unstarted
//     hosts as HostStatusCancelled and finishing the Run aggregate.
//
// # Parameters
//
//   - ctx: Parent context for cancellation.
//   - fleet: Target hosts.
//   - mode: RunModeExec or RunModePing.
//   - command: Command string (or empty for ping).
//   - perHostTimeout: Positive timeout per host execution.
//   - opts: Worker cap and fail-fast options.
//   - fn: Per-host execution callback safe for concurrent calls.
//
// # Returns
//
// Immutable RunSnapshot and any lifecycle initialization error.
//
// # Example
//
//	snap, err := d.dispatch(ctx, fleet, RunModePing, "", 5*time.Second, DispatchOptions{}, fn)
//	_, _ = snap, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/execution/execution.go:1025 (direct call)
//   - internal/execution/execution.go:1070 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (d *Dispatcher) dispatch(
	ctx context.Context,
	fleet inventory.Fleet,
	mode RunMode,
	command string,
	perHostTimeout time.Duration,
	opts DispatchOptions,
	fn func(context.Context, inventory.Host) HostResult,
) (RunSnapshot, error) {
	if ctx == nil {
		return RunSnapshot{}, fmt.Errorf("dispatch: nil context: %w", ErrInvalidSpec)
	}
	run, err := NewRun(fleet, mode, command)
	if err != nil {
		return RunSnapshot{}, err
	}
	startEv, err := run.startEvent(d.now())
	if err != nil {
		return RunSnapshot{}, err
	}
	if opts.EventSink != nil {
		opts.EventSink(startEv)
	}

	hosts := fleet.Hosts()
	workers := resolveConcurrency(opts.Concurrency, len(hosts))

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	// Unbuffered channel applies natural backpressure from workers to producer.
	jobs := make(chan indexedHost)

	var wg sync.WaitGroup

	// Producer goroutine: sole sender and sole closer of jobs.
	wg.Go(func() {
		defer close(jobs)
		for i, h := range hosts {
			// Guard against Go select choosing jobs<- when both jobs<- and
			// runCtx.Done() are simultaneously ready after fail-fast/cancel.
			if runCtx.Err() != nil {
				return
			}
			select {
			case jobs <- indexedHost{index: i, host: h}:
			case <-runCtx.Done():
				return
			}
		}
	})

	// Bounded worker pool: every goroutine exits when jobs is closed or when
	// runCtx is cancelled (producer also observes runCtx.Done() and closes jobs).
	for range workers {
		wg.Go(func() {
			for item := range jobs {
				if runCtx.Err() != nil {
					return
				}
				res := d.runSingleHost(runCtx, item.host, perHostTimeout, fn)
				ev, recErr := run.recordResultEvent(item.index, res, d.now()) // Index is unique and Run is Running until wg.Wait completes.
				if recErr == nil && opts.EventSink != nil {
					opts.EventSink(ev)
				}
				if opts.FailFast && !res.OK() {
					cancelRun()
					return
				}
			}
		})
	}

	wg.Wait()

	// Fill deterministic HostStatusCancelled results for any hosts skipped due
	// to parent cancellation or fail-fast abort so every fleet member appears
	// in the final RunSnapshot.
	cancelMsg := "cancelled before execution"
	if err := ctx.Err(); err != nil {
		cancelMsg = fmt.Sprintf("cancelled before execution: %v", err)
	} else if opts.FailFast {
		cancelMsg = "skipped due to --fail-fast after earlier host failure"
	}
	for i, h := range hosts {
		ev, recErr := run.recordResultEvent(i, HostResult{
			HostID:       h.ID(),
			Address:      h.Endpoint().Address(),
			Username:     h.Username().String(),
			Status:       HostStatusCancelled,
			ExitCode:     -1,
			ErrorMessage: cancelMsg,
		}, d.now())
		if recErr == nil && opts.EventSink != nil {
			opts.EventSink(ev)
		}
	}

	finishEv, err := run.finishEvent(d.now(), ctx.Err() != nil)
	if err != nil {
		return RunSnapshot{}, err
	}
	if opts.EventSink != nil {
		opts.EventSink(finishEv)
	}
	return run.Snapshot(), nil
}

// runSingleHost enforces the per-host timeout in its own function scope so
// defer cancel() releases timer resources immediately after each host finishes.
//
// # Parameters
//
//   - parent: Fleet-level cancellable context.
//   - h: Target Host entity.
//   - timeout: Positive per-host deadline.
//   - fn: Execution callback.
//
// # Returns
//
// Normalized HostResult populated with HostID, Address, and Username.
//
// # Example
//
//	res := d.runSingleHost(ctx, host, 10*time.Second, fn)
//	_ = res
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/execution/execution.go:1170 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (d *Dispatcher) runSingleHost(
	parent context.Context,
	h inventory.Host,
	timeout time.Duration,
	fn func(context.Context, inventory.Host) HostResult,
) HostResult {
	hostCtx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	start := d.now()
	res := fn(hostCtx, h)
	if res.Duration == 0 {
		res.Duration = d.now().Sub(start)
	}
	if res.HostID == "" {
		res.HostID = h.ID()
	}
	if res.Address == "" {
		res.Address = h.Endpoint().Address()
	}
	if res.Username == "" {
		res.Username = h.Username().String()
	}
	return res
}

// resolveConcurrency bounds requested parallelism to [1, min(MaxConcurrency, hostCount)].
//
// # Parameters
//
//   - requested: Caller-supplied concurrency; <= 0 selects a safe CPU-based default.
//   - hostCount: Number of hosts in the fleet (must be >= 1).
//
// # Returns
//
// Bounded worker count.
//
// # Example
//
//	w := resolveConcurrency(0, 8)
//	_ = w
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/execution/execution.go:1135 (direct call)
//   - internal/execution/execution.go:2154 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func resolveConcurrency(requested, hostCount int) int {
	w := requested
	if w <= 0 {
		w = min(8, max(1, runtime.GOMAXPROCS(0)))
	}
	if w > MaxConcurrency {
		w = MaxConcurrency
	}
	if hostCount > 0 && w > hostCount {
		w = hostCount
	}
	if w < 1 {
		w = 1
	}
	return w
}

// CopySpec is an immutable value object describing a validated file copy
// transfer from a local source path to a remote destination path across a Fleet.
type CopySpec struct {
	localPath      string
	remotePath     string
	mode           fs.FileMode
	perHostTimeout time.Duration
	maxBytes       int64
	dryRun         bool
}

// NewCopySpec validates local and remote paths, permission mode, timeout, and
// maximum byte limits to produce an immutable CopySpec.
//
// # Parameters
//
//   - localPath: Non-blank local file path without NUL, CR, LF, or ASCII control bytes.
//   - remotePath: Non-blank remote destination path without NUL, CR, LF, or ASCII control bytes.
//   - mode: Target POSIX file permission bits in [0, 0777].
//   - perHostTimeout: Per-host copy deadline; 0 defaults to DefaultPerHostTimeout;
//     negative values return ErrInvalidSpec.
//   - maxBytes: Maximum allowed source file size in bytes; 0 defaults to
//     DefaultMaxCopyBytes; negative or values above HardMaxCopyBytes return ErrInvalidSpec.
//   - dryRun: When true, CopyDispatcher records HostStatusDryRun without opening
//     remote SFTP connections.
//
// # Returns
//
// A validated CopySpec, or zero CopySpec and an error wrapping ErrInvalidSpec.
//
// # Example
//
//	spec, err := NewCopySpec("./app.conf", "/tmp/app.conf", 0o644, 15*time.Second, 1<<20, false)
//	if err != nil {
//	    return err
//	}
//	_ = spec.RemotePath()
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_copy.go:103 (direct call)
//   - internal/app/service.go:350 (direct call)
//   - internal/execution/execution_test.go:551 (direct call)
//   - internal/execution/execution_test.go:588 (direct call)
//   - internal/execution/execution_test.go:748 (direct call)
//   - internal/execution/execution_test.go:882 (direct call)
//   - internal/infra/ssh/client_test.go:1844 (direct call)
//   - internal/infra/ssh/client_test.go:1873 (direct call)
//   - internal/infra/ssh/client_test.go:1902 (direct call)
//   - internal/infra/ssh/client_test.go:1921 (direct call)
//   - internal/infra/ssh/client_test.go:1936 (direct call)
//   - internal/infra/ssh/client_test.go:2152 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func NewCopySpec(localPath, remotePath string, mode fs.FileMode, perHostTimeout time.Duration, maxBytes int64, dryRun bool) (CopySpec, error) {
	if hasPathControlBytes(localPath) {
		return CopySpec{}, fmt.Errorf("local path contains disallowed control byte: %w", ErrInvalidSpec)
	}
	if hasPathControlBytes(remotePath) {
		return CopySpec{}, fmt.Errorf("remote path contains disallowed control byte: %w", ErrInvalidSpec)
	}
	cleanLocal := strings.TrimSpace(localPath)
	if cleanLocal == "" {
		return CopySpec{}, fmt.Errorf("local path is blank: %w", ErrInvalidSpec)
	}
	cleanRemote := strings.TrimSpace(remotePath)
	if cleanRemote == "" {
		return CopySpec{}, fmt.Errorf("remote path is blank: %w", ErrInvalidSpec)
	}
	if mode > 0o777 {
		return CopySpec{}, fmt.Errorf("file mode %#o exceeds 0777: %w", mode, ErrInvalidSpec)
	}
	if perHostTimeout < 0 {
		return CopySpec{}, fmt.Errorf("per-host timeout %v must be non-negative: %w", perHostTimeout, ErrInvalidSpec)
	}
	if perHostTimeout == 0 {
		perHostTimeout = DefaultPerHostTimeout
	}
	if maxBytes < 0 || maxBytes > HardMaxCopyBytes {
		return CopySpec{}, fmt.Errorf("max copy bytes %d must be in [0, %d]: %w", maxBytes, HardMaxCopyBytes, ErrInvalidSpec)
	}
	if maxBytes == 0 {
		maxBytes = DefaultMaxCopyBytes
	}
	return CopySpec{
		localPath:      cleanLocal,
		remotePath:     cleanRemote,
		mode:           mode,
		perHostTimeout: perHostTimeout,
		maxBytes:       maxBytes,
		dryRun:         dryRun,
	}, nil
}

// hasPathControlBytes reports whether s contains NUL, CR, LF, DEL, or any
// ASCII control byte below 0x20.
//
// # Parameters
//
//   - s: Raw path string inspected before trimming.
//
// # Returns
//
// true if any byte in s is < 0x20 or == 0x7f.
//
// # Example
//
//	_ = hasPathControlBytes("/tmp/safe.txt") // false
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/execution/execution.go:1368 (direct call)
//   - internal/execution/execution.go:1371 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func hasPathControlBytes(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// LocalPath returns the validated local source file path.
//
// # Parameters
//
// None. Operates on the immutable CopySpec value.
//
// # Returns
//
// Validated local path string.
//
// # Example
//
//	_ = spec.LocalPath()
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/execution/execution.go:1778 (direct call)
//   - internal/execution/execution_test.go:555 (direct call)
//   - internal/execution/execution_test.go:556 (direct call)
//   - internal/infra/ssh/client.go:392 (direct call)
//   - internal/infra/ssh/client.go:394 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (s CopySpec) LocalPath() string { return s.localPath }

// RemotePath returns the validated remote destination file path.
//
// # Parameters
//
// None. Operates on the immutable CopySpec value.
//
// # Returns
//
// Validated remote path string.
//
// # Example
//
//	_ = spec.RemotePath()
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/flags.go:1352 (direct call)
//   - internal/app/service_test.go:188 (direct call)
//   - internal/execution/execution.go:1779 (direct call)
//   - internal/execution/execution.go:2213 (direct call)
//   - internal/execution/execution.go:2263 (direct call)
//   - internal/execution/execution.go:2284 (direct call)
//   - internal/execution/execution_test.go:525 (direct call)
//   - internal/execution/execution_test.go:555 (direct call)
//   - internal/execution/execution_test.go:556 (direct call)
//   - internal/infra/ssh/client.go:376 (direct call)
//   - internal/infra/ssh/client.go:424 (direct call)
//   - internal/infra/ssh/client.go:438 (direct call)
//   - internal/infra/ssh/client.go:458 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (s CopySpec) RemotePath() string { return s.remotePath }

// Mode returns the POSIX file permission bits applied to the remote file.
//
// # Parameters
//
// None. Operates on the immutable CopySpec value.
//
// # Returns
//
// File mode in [0, 0777].
//
// # Example
//
//	_ = spec.Mode()
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/execution/execution.go:1780 (direct call)
//   - internal/execution/execution_test.go:558 (direct call)
//   - internal/execution/execution_test.go:559 (direct call)
//   - internal/infra/ssh/client.go:458 (direct call)
//   - internal/infra/ssh/client.go:462 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (s CopySpec) Mode() fs.FileMode { return s.mode }

// PerHostTimeout returns the copy deadline enforced per host.
//
// # Parameters
//
// None. Operates on the immutable CopySpec value.
//
// # Returns
//
// Positive timeout duration.
//
// # Example
//
//	_ = spec.PerHostTimeout()
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/execution/execution.go:2266 (direct call)
//   - internal/execution/execution_test.go:558 (direct call)
//   - internal/execution/execution_test.go:559 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (s CopySpec) PerHostTimeout() time.Duration { return s.perHostTimeout }

// MaxBytes returns the maximum allowed source file size in bytes.
//
// # Parameters
//
// None. Operates on the immutable CopySpec value.
//
// # Returns
//
// Byte limit in [1, HardMaxCopyBytes].
//
// # Example
//
//	_ = spec.MaxBytes()
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/execution/execution_test.go:558 (direct call)
//   - internal/execution/execution_test.go:559 (direct call)
//   - internal/infra/ssh/client.go:396 (direct call)
//   - internal/infra/ssh/client.go:467 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (s CopySpec) MaxBytes() int64 { return s.maxBytes }

// DryRun reports whether CopyDispatcher should skip live SFTP transfers.
//
// # Parameters
//
// None. Operates on the immutable CopySpec value.
//
// # Returns
//
// true when dry-run mode is active.
//
// # Example
//
//	_ = spec.DryRun()
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/execution/execution.go:2257 (direct call)
//   - internal/infra/ssh/client.go:378 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (s CopySpec) DryRun() bool { return s.dryRun }

// CopyResult is an immutable value object capturing the outcome of copying a
// file to a single Host.
type CopyResult struct {
	HostID       string
	Address      string
	Username     string
	Status       HostStatus
	BytesCopied  int64
	SHA256       string
	RemotePath   string
	Duration     time.Duration
	ErrorMessage string
}

// OK reports whether the host copy succeeded or completed as a dry run.
//
// # Parameters
//
// None. Operates on the immutable CopyResult value.
//
// # Returns
//
// true for HostStatusSucceeded and HostStatusDryRun; false otherwise.
//
// # Example
//
//	if !res.OK() {
//	    // handle failure
//	}
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/execution/execution.go:2191 (direct call)
//   - internal/execution/execution_test.go:825 (direct call)
//   - internal/infra/ssh/client_test.go:1849 (direct call)
//   - internal/infra/ssh/client_test.go:1875 (direct call)
//   - internal/infra/ssh/client_test.go:1904 (direct call)
//   - internal/infra/ssh/client_test.go:1923 (direct call)
//   - internal/infra/ssh/client_test.go:1938 (direct call)
//   - internal/reporting/renderer.go:1147 (direct call)
//   - internal/reporting/renderer.go:1188 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (r CopyResult) OK() bool {
	return r.Status == HostStatusSucceeded || r.Status == HostStatusDryRun
}

// CopySummary holds aggregate outcome counts and latency percentiles derived
// from a completed file copy run.
type CopySummary struct {
	Total        int
	Succeeded    int
	Failed       int
	TimedOut     int
	Cancelled    int
	DryRun       int
	WallDuration time.Duration
	MinDuration  time.Duration
	P50Duration  time.Duration
	P95Duration  time.Duration
	MaxDuration  time.Duration
}

// AllSucceeded reports whether every host in the copy run succeeded or dry-ran
// with zero failures, timeouts, or cancellations.
//
// # Parameters
//
// None. Operates on the CopySummary value.
//
// # Returns
//
// true when Total > 0 and Succeeded+DryRun == Total.
//
// # Example
//
//	if summary.AllSucceeded() {
//	    // exit 0
//	}
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_copy.go:200 (direct call)
//   - internal/app/service_test.go:268 (direct call)
//   - internal/app/service_test.go:282 (direct call)
//   - internal/execution/execution.go:1918 (direct call)
//   - internal/execution/execution.go:1920 (direct call)
//   - internal/execution/execution_test.go:817 (direct call)
//   - internal/execution/execution_test.go:900 (direct call)
//   - internal/infra/ssh/client_test.go:2154 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (s CopySummary) AllSucceeded() bool {
	return s.Total > 0 && (s.Succeeded+s.DryRun) == s.Total
}

// CopyRunSnapshot is an immutable point-in-time read model of a completed
// CopyDispatcher run.
type CopyRunSnapshot struct {
	ID         string
	FleetName  string
	LocalPath  string
	RemotePath string
	Mode       fs.FileMode
	Status     RunStatus
	StartedAt  time.Time
	FinishedAt time.Time
	Results    []CopyResult
	Events     []DomainEvent
	Summary    CopySummary
}

// RemoteCopier is the infrastructure gateway port invoked by CopyDispatcher to
// transfer and verify a file on a single Host target. Implementations must
// honor ctx cancellation and be safe for concurrent calls.
type RemoteCopier interface {
	CopyFile(ctx context.Context, host inventory.Host, spec CopySpec) CopyResult
}

type copyRun struct {
	id         string
	fleetName  string
	localPath  string
	remotePath string
	mode       fs.FileMode
	hostCount  int

	mu         sync.Mutex
	status     RunStatus     // guarded by mu
	startedAt  time.Time     // guarded by mu
	finishedAt time.Time     // guarded by mu
	results    []CopyResult  // guarded by mu; indexed by host position
	recorded   []bool        // guarded by mu; tracks which indices were filled
	events     []DomainEvent // guarded by mu
}

// newCopyRun constructs a copyRun lifecycle aggregate in RunStatusPending.
//
// # Parameters
//
//   - fleet: Non-empty target Fleet snapshot.
//   - spec: Validated CopySpec.
//
// # Returns
//
// Initialized *copyRun or an error if fleet is empty or ID generation fails.
//
// # Example
//
//	cr, err := newCopyRun(fleet, spec)
//	_, _ = cr, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/execution/execution.go:2141 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func newCopyRun(fleet inventory.Fleet, spec CopySpec) (*copyRun, error) {
	if fleet.Len() == 0 {
		return nil, inventory.ErrEmptyFleet
	}
	id, err := newRunID()
	if err != nil {
		return nil, err
	}
	n := fleet.Len()
	return &copyRun{
		id:         id,
		fleetName:  fleet.Name(),
		localPath:  spec.LocalPath(),
		remotePath: spec.RemotePath(),
		mode:       spec.Mode(),
		hostCount:  n,
		status:     RunStatusPending,
		results:    make([]CopyResult, n),
		recorded:   make([]bool, n),
		events:     make([]DomainEvent, 0, n+2),
	}, nil
}

// startEvent transitions copyRun from RunStatusPending to RunStatusRunning
// under mu and returns the emitted EventRunStarted value after unlocking.
//
// # Parameters
//
//   - now: Start timestamp recorded in UTC.
//
// # Returns
//
// Emitted DomainEvent and nil, or zero DomainEvent and ErrInvalidTransition.
//
// # Example
//
//	ev, err := cr.startEvent(time.Now().UTC())
//	_, _ = ev, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/execution/execution.go:2145 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (r *copyRun) startEvent(now time.Time) (DomainEvent, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.status != RunStatusPending {
		return DomainEvent{}, fmt.Errorf("start copy run from %s: %w", r.status, ErrInvalidTransition)
	}
	ts := now.UTC()
	r.status = RunStatusRunning
	r.startedAt = ts
	ev := DomainEvent{
		Kind:       EventRunStarted,
		RunID:      r.id,
		OccurredAt: ts,
		RunStatus:  RunStatusRunning,
	}
	r.events = append(r.events, ev)
	return ev, nil
}

// recordResultEvent stores res at host slot index under mu and returns the
// emitted EventHostCompleted value after releasing the lock.
//
// # Parameters
//
//   - index: Zero-based position of the host in the Fleet [0, hostCount).
//   - res: Immutable CopyResult value.
//   - now: Completion timestamp recorded in UTC.
//
// # Returns
//
// Emitted DomainEvent and nil, or zero DomainEvent and ErrInvalidTransition or
// ErrInvalidHostIndex.
//
// # Example
//
//	ev, err := cr.recordResultEvent(0, CopyResult{HostID: "node-1", Status: HostStatusSucceeded}, time.Now().UTC())
//	_, _ = ev, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/execution/execution.go:2187 (direct call)
//   - internal/execution/execution.go:2208 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (r *copyRun) recordResultEvent(index int, res CopyResult, now time.Time) (DomainEvent, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.status != RunStatusRunning {
		return DomainEvent{}, fmt.Errorf("record copy result while run is %s: %w", r.status, ErrInvalidTransition)
	}
	if index < 0 || index >= r.hostCount {
		return DomainEvent{}, fmt.Errorf("index %d for fleet size %d: %w", index, r.hostCount, ErrInvalidHostIndex)
	}
	if r.recorded[index] {
		return DomainEvent{}, fmt.Errorf("duplicate copy result for host index %d: %w", index, ErrInvalidTransition)
	}
	r.results[index] = res
	r.recorded[index] = true
	ev := DomainEvent{
		Kind:       EventHostCompleted,
		RunID:      r.id,
		OccurredAt: now.UTC(),
		HostID:     res.HostID,
		HostStatus: res.Status,
	}
	r.events = append(r.events, ev)
	return ev, nil
}

// finishEvent transitions copyRun to its terminal status under mu and returns
// the emitted EventRunFinished value after unlocking.
//
// # Parameters
//
//   - now: Completion timestamp recorded in UTC.
//   - cancelled: True when terminated due to parent context cancellation.
//
// # Returns
//
// Emitted DomainEvent and nil, or zero DomainEvent and ErrInvalidTransition.
//
// # Example
//
//	ev, err := cr.finishEvent(time.Now().UTC(), false)
//	_, _ = ev, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/execution/execution.go:2221 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (r *copyRun) finishEvent(now time.Time, cancelled bool) (DomainEvent, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.status != RunStatusRunning {
		return DomainEvent{}, fmt.Errorf("finish copy run from %s: %w", r.status, ErrInvalidTransition)
	}
	ts := now.UTC()
	r.finishedAt = ts

	summary := computeCopySummaryLocked(r.results, r.recorded, ts.Sub(r.startedAt))
	switch {
	case cancelled && !summary.AllSucceeded():
		r.status = RunStatusCancelled
	case summary.AllSucceeded():
		r.status = RunStatusCompleted
	default:
		r.status = RunStatusPartialFailure
	}
	ev := DomainEvent{
		Kind:       EventRunFinished,
		RunID:      r.id,
		OccurredAt: ts,
		RunStatus:  r.status,
	}
	r.events = append(r.events, ev)
	return ev, nil
}

// snapshot returns an independent CopyRunSnapshot safe to inspect without locks.
//
// # Parameters
//
// None. Operates under r.mu.
//
// # Returns
//
// Immutable CopyRunSnapshot containing defensive copies of results and events.
//
// # Example
//
//	snap := cr.snapshot()
//	_ = snap.Summary
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/execution/execution.go:2228 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (r *copyRun) snapshot() CopyRunSnapshot {
	r.mu.Lock()
	defer r.mu.Unlock()

	results := make([]CopyResult, 0, r.hostCount)
	for i := 0; i < r.hostCount; i++ {
		if r.recorded[i] {
			results = append(results, r.results[i])
		}
	}
	var wall time.Duration
	if !r.startedAt.IsZero() && !r.finishedAt.IsZero() {
		wall = r.finishedAt.Sub(r.startedAt)
	}
	return CopyRunSnapshot{
		ID:         r.id,
		FleetName:  r.fleetName,
		LocalPath:  r.localPath,
		RemotePath: r.remotePath,
		Mode:       r.mode,
		Status:     r.status,
		StartedAt:  r.startedAt,
		FinishedAt: r.finishedAt,
		Results:    results,
		Events:     slices.Clone(r.events),
		Summary:    computeCopySummaryLocked(r.results, r.recorded, wall),
	}
}

// computeCopySummaryLocked aggregates copy outcome counts and nearest-rank
// latency percentiles. Callers must hold copyRun.mu.
//
// # Parameters
//
//   - results: Indexed CopyResult slice.
//   - recorded: Presence bitmap matching results.
//   - wall: Wall-clock duration of the copy run.
//
// # Returns
//
// Computed CopySummary value.
//
// # Example
//
//	summary := computeCopySummaryLocked(cr.results, cr.recorded, time.Second)
//	_ = summary
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/execution/execution.go:1916 (direct call)
//   - internal/execution/execution.go:1982 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func computeCopySummaryLocked(results []CopyResult, recorded []bool, wall time.Duration) CopySummary {
	var s CopySummary
	if wall > 0 {
		s.WallDuration = wall
	}
	durations := make([]time.Duration, 0, len(results))
	for i, res := range results {
		if !recorded[i] {
			continue
		}
		s.Total++
		durations = append(durations, res.Duration)
		switch res.Status {
		case HostStatusSucceeded:
			s.Succeeded++
		case HostStatusFailed:
			s.Failed++
		case HostStatusTimedOut:
			s.TimedOut++
		case HostStatusCancelled:
			s.Cancelled++
		case HostStatusDryRun:
			s.DryRun++
		default:
			s.Failed++
		}
	}
	if len(durations) > 0 {
		slices.Sort(durations)
		s.MinDuration = durations[0]
		s.MaxDuration = durations[len(durations)-1]
		s.P50Duration = percentileDuration(durations, 50)
		s.P95Duration = percentileDuration(durations, 95)
	}
	return s
}

// CopyDispatcher executes concurrent file copies across an inventory.Fleet
// using a bounded worker pool, deterministic result ordering, and lock-free
// EventSink notifications.
type CopyDispatcher struct {
	copier RemoteCopier
	now    func() time.Time
}

// NewCopyDispatcher constructs a CopyDispatcher backed by copier.
//
// # Parameters
//
//   - copier: Non-nil RemoteCopier implementation safe for concurrent use.
//
// # Returns
//
// A *CopyDispatcher, or ErrNilCopier when copier is nil.
//
// # Example
//
//	cd, err := NewCopyDispatcher(sshClient)
//	if err != nil {
//	    return err
//	}
//	_ = cd
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/app/service.go:183 (direct call)
//   - internal/execution/execution_test.go:743 (direct call)
//   - internal/execution/execution_test.go:761 (direct call)
//   - internal/execution/execution_test.go:836 (direct call)
//   - internal/execution/execution_test.go:861 (direct call)
//   - internal/execution/execution_test.go:887 (direct call)
//   - internal/infra/ssh/client_test.go:2137 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func NewCopyDispatcher(copier RemoteCopier) (*CopyDispatcher, error) {
	if copier == nil {
		return nil, ErrNilCopier
	}
	return &CopyDispatcher{
		copier: copier,
		now:    func() time.Time { return time.Now().UTC() },
	}, nil
}

// Copy dispatches spec concurrently across every Host in fleet using a bounded
// worker pool. EventSink notifications are always emitted outside internal
// locks after each lifecycle transition completes.
//
// # Parameters
//
//   - ctx: Controls fleet-wide cancellation and deadline. Must be non-nil.
//   - fleet: Non-empty target Fleet snapshot.
//   - spec: Validated CopySpec specifying local/remote paths, mode, and bounds.
//   - opts: Bounded concurrency, fail-fast, and optional EventSink settings.
//
// # Returns
//
// An immutable CopyRunSnapshot in deterministic Fleet order, or an error if the
// run cannot be initialized.
//
// # Example
//
//	snap, err := copyDispatcher.Copy(ctx, fleet, spec, DispatchOptions{Concurrency: 8})
//	if err != nil {
//	    return err
//	}
//	fmt.Println(snap.Summary.AllSucceeded())
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/app/service.go:358 (direct call)
//   - internal/execution/execution_test.go:796 (direct call)
//   - internal/execution/execution_test.go:845 (direct call)
//   - internal/execution/execution_test.go:870 (direct call)
//   - internal/execution/execution_test.go:893 (direct call)
//   - internal/infra/ssh/client_test.go:2153 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (d *CopyDispatcher) Copy(ctx context.Context, fleet inventory.Fleet, spec CopySpec, opts DispatchOptions) (CopyRunSnapshot, error) {
	if ctx == nil {
		return CopyRunSnapshot{}, fmt.Errorf("copy dispatch: nil context: %w", ErrInvalidSpec)
	}
	if d == nil || d.copier == nil {
		return CopyRunSnapshot{}, ErrNilCopier
	}
	run, err := newCopyRun(fleet, spec)
	if err != nil {
		return CopyRunSnapshot{}, err
	}
	startEv, err := run.startEvent(d.now())
	if err != nil {
		return CopyRunSnapshot{}, err
	}
	if opts.EventSink != nil {
		opts.EventSink(startEv)
	}

	hosts := fleet.Hosts()
	workers := resolveConcurrency(opts.Concurrency, len(hosts))

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	// Unbuffered channel applies natural backpressure from workers to producer.
	jobs := make(chan indexedHost)

	var wg sync.WaitGroup

	// Producer goroutine: sole sender and sole closer of jobs.
	wg.Go(func() {
		defer close(jobs)
		for i, h := range hosts {
			if runCtx.Err() != nil {
				return
			}
			select {
			case jobs <- indexedHost{index: i, host: h}:
			case <-runCtx.Done():
				return
			}
		}
	})

	// Bounded worker pool: every goroutine exits when jobs is closed or runCtx is cancelled.
	for range workers {
		wg.Go(func() {
			for item := range jobs {
				if runCtx.Err() != nil {
					return
				}
				res := d.copySingleHost(runCtx, item.host, spec)
				ev, recErr := run.recordResultEvent(item.index, res, d.now())
				if recErr == nil && opts.EventSink != nil {
					opts.EventSink(ev)
				}
				if opts.FailFast && !res.OK() {
					cancelRun()
					return
				}
			}
		})
	}

	wg.Wait()

	cancelMsg := "cancelled before copy"
	if err := ctx.Err(); err != nil {
		cancelMsg = fmt.Sprintf("cancelled before copy: %v", err)
	} else if opts.FailFast {
		cancelMsg = "skipped due to --fail-fast after earlier host copy failure"
	}
	for i, h := range hosts {
		ev, recErr := run.recordResultEvent(i, CopyResult{
			HostID:       h.ID(),
			Address:      h.Endpoint().Address(),
			Username:     h.Username().String(),
			Status:       HostStatusCancelled,
			RemotePath:   spec.RemotePath(),
			ErrorMessage: cancelMsg,
		}, d.now())
		if recErr == nil && opts.EventSink != nil {
			opts.EventSink(ev)
		}
	}

	finishEv, err := run.finishEvent(d.now(), ctx.Err() != nil)
	if err != nil {
		return CopyRunSnapshot{}, err
	}
	if opts.EventSink != nil {
		opts.EventSink(finishEv)
	}
	return run.snapshot(), nil
}

// copySingleHost executes one host copy under spec.PerHostTimeout (or synthesizes
// HostStatusDryRun when spec.DryRun() is true) and normalizes metadata fields.
//
// # Parameters
//
//   - parent: Fleet-level cancellable context.
//   - h: Target Host entity.
//   - spec: Validated CopySpec.
//
// # Returns
//
// Normalized CopyResult populated with HostID, Address, Username, and RemotePath.
//
// # Example
//
//	res := d.copySingleHost(ctx, host, spec)
//	_ = res
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/execution/execution.go:2186 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (d *CopyDispatcher) copySingleHost(parent context.Context, h inventory.Host, spec CopySpec) CopyResult {
	if spec.DryRun() {
		return CopyResult{
			HostID:     h.ID(),
			Address:    h.Endpoint().Address(),
			Username:   h.Username().String(),
			Status:     HostStatusDryRun,
			RemotePath: spec.RemotePath(),
		}
	}
	hostCtx, cancel := context.WithTimeout(parent, spec.PerHostTimeout())
	defer cancel()

	start := d.now()
	res := d.copier.CopyFile(hostCtx, h, spec)
	if res.Duration == 0 {
		res.Duration = d.now().Sub(start)
	}
	if res.HostID == "" {
		res.HostID = h.ID()
	}
	if res.Address == "" {
		res.Address = h.Endpoint().Address()
	}
	if res.Username == "" {
		res.Username = h.Username().String()
	}
	if res.RemotePath == "" {
		res.RemotePath = spec.RemotePath()
	}
	return res
}
