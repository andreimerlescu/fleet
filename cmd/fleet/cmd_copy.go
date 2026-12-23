package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"strconv"
	"strings"
	"time"

	"github.com/andreimerlescu/fleet/internal/app"
	"github.com/andreimerlescu/fleet/internal/execution"
	"github.com/andreimerlescu/fleet/internal/reporting"
	"github.com/andreimerlescu/fleet/internal/security"
)

// runCopy handles `fleet copy [@profile] <local-file> <remote-path>`, validating
// octal mode, copy size bounds, inventory-first SSH host-key policy, and
// dispatching concurrent SFTP transfers with SHA-256 verification via
// app.NewFleetServiceWithCopier.
//
// # Parameters
//
//   - ctx: Signal-cancellable parent context.
//   - args: CLI arguments after "copy".
//   - stdin: Input reader for optional "-" secret ingestion.
//   - stdout: Destination for formatted CopyRun output.
//   - stderr: Destination for diagnostics, verbose traces, and help output.
//
// # Returns
//
// 0 when all hosts succeed or dry-run (and --help), 1 on copy/runtime/audit
// failure, 2 on CLI usage, mode/bounds, or SSH configuration error.
//
// # Example
//
//	code := runCopy(ctx, []string{"--hosts", "127.0.0.1:2201", "--dry-run", "./app.conf", "/tmp/app.conf"}, nil, os.Stdout, os.Stderr)
//	_ = code
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/main.go:149 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func runCopy(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fsSet := flag.NewFlagSet("fleet copy", flag.ContinueOnError)
	fsSet.SetOutput(stderr)

	var tf targetFlags
	registerTargetFlags(fsSet, &tf, true, true)

	modeStr := fsSet.String("mode", "0644", "Octal POSIX permissions applied to the remote file (0000..0777)")
	maxBytes := fsSet.Int64("max-copy-bytes", execution.DefaultMaxCopyBytes, "Maximum allowed local source file size in bytes (max 512 MiB)")
	concurrency := fsSet.Int("concurrency", 0, "Max parallel hosts (0 = bounded CPU default, max 256)")
	timeout := fsSet.Duration("timeout", 5*time.Minute, "Overall fleet copy timeout")
	hostTimeout := fsSet.Duration("host-timeout", execution.DefaultPerHostTimeout, "Per-host SFTP transfer timeout")
	failFast := fsSet.Bool("fail-fast", false, "Cancel remaining hosts after the first failure")
	dryRun := fsSet.Bool("dry-run", false, "Validate targets and copy parameters without opening SFTP connections")

	posArgs, code, ok := parseFlagsWithProfile(fsSet, args, &tf, stderr)
	if !ok {
		return code
	}
	// Support flags placed after <local-file> <remote-path>, e.g.:
	// `fleet copy @prod ./app.conf /etc/app.conf --mode 0600`.
	if len(posArgs) > 2 && strings.HasPrefix(posArgs[2], "-") {
		if err := fsSet.Parse(posArgs[2:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		markKnownHostsExplicit(fsSet, &tf)
		posArgs = append(posArgs[:2], fsSet.Args()...)
	}
	if err := expandTargetFlags(&tf); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	if len(posArgs) != 2 {
		fmt.Fprintln(stderr, "error: usage: fleet copy [@profile | --hosts ... | --fleet ...] <local-file> <remote-path>")
		return 2
	}

	localPath, err := expandPathFlag("local-file", posArgs[0])
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	remotePath := posArgs[1]

	parsedMode, err := strconv.ParseUint(strings.TrimSpace(*modeStr), 8, 32)
	if err != nil || parsedMode > 0o777 {
		fmt.Fprintf(stderr, "error: invalid octal --mode %q (expected 0000..0777)\n", *modeStr)
		return 2
	}

	if _, specErr := execution.NewCopySpec(localPath, remotePath, fs.FileMode(parsedMode), *hostTimeout, *maxBytes, *dryRun); specErr != nil {
		fmt.Fprintf(stderr, "error: %v\n", specErr)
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

	var execGateway execution.RemoteExecutor
	var copyGateway execution.RemoteCopier
	if *dryRun {
		if traceFn != nil {
			traceFn(reporting.FormatTraceLine("dry-run", fl.Name(), fmt.Sprintf("copy hosts=%d", fl.Len()), glToken))
		}
		execGateway = dryRunExecutor{}
		copyGateway = dryRunCopier{}
	} else {
		client, resolvedPass, clientCode, clientErr := buildSSHClient(runCtx, fl, tf, stdin, *hostTimeout, traceFn, nil)
		pass = resolvedPass
		if clientErr != nil {
			_ = auditWriter.Close()
			fmt.Fprintf(stderr, "error: %v\n", clientErr)
			return clientCode
		}
		execGateway = client
		copyGateway = client
	}

	svc, err := app.NewFleetServiceWithCopier(execGateway, copyGateway)
	if err != nil {
		_ = auditWriter.Close()
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	snap, copyErr := svc.Copy(runCtx, app.CopyRequest{
		Source:         preloadedSource{fleet: fl},
		Filter:         filter,
		LocalPath:      localPath,
		RemotePath:     remotePath,
		Mode:           fs.FileMode(parsedMode),
		PerHostTimeout: *hostTimeout,
		MaxBytes:       *maxBytes,
		DryRun:         *dryRun,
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
	if copyErr != nil {
		fmt.Fprintf(stderr, "error: %v\n", copyErr)
		return 1
	}

	if traceFn != nil && auditWriter != nil {
		traceFn(reporting.FormatTraceLine("audit", auditWriter.path, fmt.Sprintf("events=%d", len(snap.Events)), glToken, pass))
	}

	renderOpts := reporting.RenderOptions{
		Color: reporting.ShouldUseColor(stdout, tf.noColor),
	}
	if err := reporting.RenderCopyRunWithOptions(stdout, snap, format, renderOpts); err != nil {
		fmt.Fprintf(stderr, "error: render output: %v\n", err)
		return 1
	}
	if !snap.Summary.AllSucceeded() {
		return 1
	}
	return 0
}
