package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/andreimerlescu/fleet/internal/app"
	"github.com/andreimerlescu/fleet/internal/execution"
	"github.com/andreimerlescu/fleet/internal/reporting"
	"github.com/andreimerlescu/fleet/internal/security"
)

// runPing parses `fleet ping` flags, resolves target inventory prior to
// known_hosts fallback, verifies SSH connectivity and strict host keys across
// all selected targets, optionally logs DomainEvents, and renders output.
//
// # Parameters
//
//   - ctx: Signal-cancellable parent context.
//   - args: CLI arguments after "ping".
//   - stdin: Input reader for optional "-" secret ingestion.
//   - stdout: Destination for formatted Run output.
//   - stderr: Destination for diagnostics, verbose traces, and help output.
//
// # Returns
//
// 0 when all hosts pass verification (or --help), 1 on host/runtime/audit
// failure, 2 on CLI usage or SSH configuration error.
//
// # Example
//
//	code := runPing(ctx, []string{"--help"}, nil, os.Stdout, os.Stderr)
//	_ = code
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/main.go:147 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func runPing(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("fleet ping", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var tf targetFlags
	registerTargetFlags(fs, &tf, true, true)

	concurrency := fs.Int("concurrency", 0, "Max parallel hosts (0 = bounded CPU default, max 256)")
	timeout := fs.Duration("timeout", 1*time.Minute, "Overall fleet ping timeout")
	hostTimeout := fs.Duration("host-timeout", 10*time.Second, "Per-host SSH dial/handshake timeout")
	failFast := fs.Bool("fail-fast", false, "Cancel remaining hosts after the first failure")

	posArgs, code, ok := parseFlagsWithProfile(fs, args, &tf, stderr)
	if !ok {
		return code
	}
	if len(posArgs) > 0 {
		fmt.Fprintf(stderr, "error: unexpected positional arguments for ping: %v\n", posArgs)
		return 2
	}
	if err := expandTargetFlags(&tf); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	format, err := reporting.ParseFormat(tf.format)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	var glToken security.Secret
	var pass security.Secret
	traceFn := newTraceWriter(tf, stderr, &glToken, &pass)

	runCtx, cancel := withOptionalTimeout(ctx, *timeout)
	defer cancel()

	fl, filter, resolvedGL, code, err := resolveTargetFleet(runCtx, tf, stdin, traceFn)
	glToken = resolvedGL
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return code
	}

	auditWriter, err := newAuditLogWriter(tf.auditLog)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	var eventSink execution.EventSink
	if auditWriter != nil {
		eventSink = auditWriter.RecordEvent
	}

	client, resolvedPass, clientCode, clientErr := buildSSHClient(runCtx, fl, tf, stdin, *hostTimeout, traceFn, nil)
	pass = resolvedPass
	if clientErr != nil {
		_ = auditWriter.Close()
		fmt.Fprintf(stderr, "error: %v\n", clientErr)
		return clientCode
	}

	svc, err := app.NewFleetService(client)
	if err != nil {
		_ = auditWriter.Close()
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	snap, pingErr := svc.Ping(runCtx, app.PingRequest{
		Source:         preloadedSource{fleet: fl},
		Filter:         filter,
		PerHostTimeout: *hostTimeout,
		Dispatch: execution.DispatchOptions{
			Concurrency: *concurrency,
			FailFast:    *failFast,
			EventSink:   eventSink,
		},
	})
	if closeErr := auditWriter.Close(); closeErr != nil {
		fmt.Fprintf(stderr, "error: %v\n", closeErr)
		return 1
	}
	if pingErr != nil {
		fmt.Fprintf(stderr, "error: %v\n", pingErr)
		return 1
	}

	if traceFn != nil && auditWriter != nil {
		traceFn(reporting.FormatTraceLine("audit", auditWriter.path, fmt.Sprintf("events=%d", len(snap.Events)), glToken, pass))
	}

	renderOpts := reporting.RenderOptions{
		Color: reporting.ShouldUseColor(stdout, tf.noColor),
	}
	if err := reporting.RenderRunWithOptions(stdout, snap, format, renderOpts); err != nil {
		fmt.Fprintf(stderr, "error: render output: %v\n", err)
		return 1
	}
	if !snap.Summary.AllSucceeded() {
		return 1
	}
	return 0
}
