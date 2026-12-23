package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/andreimerlescu/fleet/internal/app"
	"github.com/andreimerlescu/fleet/internal/execution"
	"github.com/andreimerlescu/fleet/internal/reporting"
	"github.com/andreimerlescu/fleet/internal/security"
)

const maxScriptBytes = 16 << 10 // 16 KiB, matching security.CommandPolicy limit

// runExec parses `fleet run` / `fleet exec` flags, enforces mutually exclusive
// command/script selection and CommandPolicy evaluation, resolves target
// inventory prior to SSH host-key fallback, streams output if requested, records
// optional JSONL DomainEvents, and renders results.
//
// # Parameters
//
//   - ctx: Signal-cancellable parent context.
//   - subcmd: Invoked subcommand verb ("run" or "exec").
//   - args: CLI arguments after subcmd.
//   - stdin: Input reader for optional "-" secret ingestion.
//   - stdout: Destination for formatted Run output (and --stream lines).
//   - stderr: Destination for diagnostics, verbose traces, and help output.
//
// # Returns
//
// 0 when all hosts succeed or dry-run (and --help), 1 on host/policy/runtime/audit
// failure, 2 on CLI usage, script-read, or SSH configuration error.
//
// # Example
//
//	code := runExec(ctx, "run", []string{"--hosts", "127.0.0.1:2201", "--dry-run", "sudo date"}, nil, os.Stdout, os.Stderr)
//	_ = code
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/main.go:145 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func runExec(ctx context.Context, subcmd string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("fleet "+subcmd, flag.ContinueOnError)
	fs.SetOutput(stderr)

	var tf targetFlags
	registerTargetFlags(fs, &tf, true, true)

	cmdFlag := fs.String("cmd", "", "Remote command to execute (mutually exclusive with --script)")
	scriptFlag := fs.String("script", "", "Path to local script file (max 16 KiB; mutually exclusive with --cmd/trailing args)")
	streamFlag := fs.Bool("stream", false, "Stream host stdout/stderr lines incrementally as they arrive")
	policyFile := fs.String("policy", "", "Path to optional YAML command allow/deny policy file")
	concurrency := fs.Int("concurrency", 0, "Max parallel hosts (0 = bounded CPU default, max 256)")
	timeout := fs.Duration("timeout", 2*time.Minute, "Overall fleet execution timeout")
	hostTimeout := fs.Duration("host-timeout", execution.DefaultPerHostTimeout, "Per-host SSH timeout")
	maxOutput := fs.Int64("max-output-bytes", execution.DefaultMaxOutputBytes, "Max captured stdout/stderr bytes per host")
	failFast := fs.Bool("fail-fast", false, "Cancel remaining hosts after the first host failure")
	dryRun := fs.Bool("dry-run", false, "Validate targets and policy without opening SSH connections")

	posArgs, code, ok := parseFlagsWithProfile(fs, args, &tf, stderr)
	if !ok {
		return code
	}
	if err := expandTargetFlags(&tf); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	hasCmdFlag := strings.TrimSpace(*cmdFlag) != ""
	hasPosCmd := len(posArgs) > 0
	hasScriptFlag := strings.TrimSpace(*scriptFlag) != ""

	if hasCmdFlag && hasPosCmd {
		fmt.Fprintln(stderr, "error: pass remote command via either --cmd or trailing arguments, not both")
		return 2
	}
	if (hasCmdFlag || hasPosCmd) && hasScriptFlag {
		fmt.Fprintln(stderr, "error: --script and --cmd/trailing command arguments are mutually exclusive")
		return 2
	}
	if !hasCmdFlag && !hasPosCmd && !hasScriptFlag {
		fmt.Fprintln(stderr, "error: remote command or --script is required")
		return 2
	}

	expandedPolicy, err := expandPathFlag("policy", *policyFile)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	format, err := reporting.ParseFormat(tf.format)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	pol := security.DefaultCommandPolicy()
	if expandedPolicy != "" {
		pol, err = security.LoadCommandPolicyFile(expandedPolicy)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 2
		}
	}

	var rawCmd string
	if hasScriptFlag {
		expandedScript, expErr := expandPathFlag("script", *scriptFlag)
		if expErr != nil {
			fmt.Fprintf(stderr, "error: %v\n", expErr)
			return 2
		}
		scriptBody, readErr := readBoundedScript(expandedScript)
		if readErr != nil {
			fmt.Fprintf(stderr, "error: %v\n", readErr)
			return 2
		}
		rawCmd = scriptBody
	} else if hasCmdFlag {
		rawCmd = strings.TrimSpace(*cmdFlag)
	} else {
		rawCmd = strings.Join(posArgs, " ")
	}

	if _, evalErr := pol.Evaluate(rawCmd); evalErr != nil {
		fmt.Fprintf(stderr, "error: evaluate command policy: %v\n", evalErr)
		return 1
	}

	var glToken security.Secret
	var pass security.Secret
	// Share a single mutex-guarded stderr writer across TraceFunc and JSON/JSONL
	// OutputLineSink so concurrent host workers cannot race on stderr.
	safeStderr := newSyncWriter(stderr)
	traceFn := newTraceWriter(tf, safeStderr, &glToken, &pass)

	runCtx, cancel := withOptionalTimeout(ctx, *timeout)
	defer cancel()

	fl, filter, resolvedGL, code, err := resolveTargetFleet(runCtx, tf, stdin, traceFn)
	glToken = resolvedGL
	if err != nil {
		fmt.Fprintf(safeStderr, "error: %v\n", err)
		return code
	}

	var streamSink execution.OutputLineSink
	if *streamFlag {
		streamDest := stdout
		if format == reporting.FormatJSON || format == reporting.FormatJSONL {
			// Keep structured stdout streams parseable as JSON/JSONL.
			streamDest = safeStderr
		}
		streamSink = newStreamLineSink(streamDest, &glToken, &pass)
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
	if *dryRun {
		if traceFn != nil {
			traceFn(reporting.FormatTraceLine("dry-run", fl.Name(), fmt.Sprintf("hosts=%d", fl.Len()), glToken))
		}
		execGateway = dryRunExecutor{}
	} else {
		client, resolvedPass, clientCode, clientErr := buildSSHClient(runCtx, fl, tf, stdin, *hostTimeout, traceFn, streamSink)
		pass = resolvedPass
		if clientErr != nil {
			_ = auditWriter.Close()
			fmt.Fprintf(stderr, "error: %v\n", clientErr)
			return clientCode
		}
		execGateway = client
	}

	svc, err := app.NewFleetService(execGateway)
	if err != nil {
		_ = auditWriter.Close()
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	snap, execErr := svc.Execute(runCtx, app.ExecRequest{
		Source:         preloadedSource{fleet: fl},
		Filter:         filter,
		Policy:         pol,
		Command:        rawCmd,
		PerHostTimeout: *hostTimeout,
		MaxOutputBytes: *maxOutput,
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
	if execErr != nil {
		fmt.Fprintf(stderr, "error: %v\n", execErr)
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

// readBoundedScript opens path, verifies it is a regular file via f.Stat(),
// reads up to maxScriptBytes (16 KiB) via io.LimitReader, and rejects empty or
// oversized files.
//
// # Parameters
//
//   - path: Expanded filesystem path to the script file.
//
// # Returns
//
// Non-empty script contents within maxScriptBytes, or an error on open/stat,
// non-regular file, oversized content, or empty/whitespace-only content.
//
// # Example
//
//	script, err := readBoundedScript("/tmp/check.sh")
//	_, _ = script, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_run.go:123 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func readBoundedScript(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", errors.New("--script path is empty")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open script %q: %w", path, err)
	}
	defer f.Close() // Read-only handle; close error does not alter read bytes.

	fi, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("stat script %q: %w", path, err)
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("script %q is not a regular file: %w", path, security.ErrNotRegular)
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxScriptBytes+1))
	if err != nil {
		return "", fmt.Errorf("read script %q: %w", path, err)
	}
	if len(raw) > maxScriptBytes {
		return "", fmt.Errorf("script %q exceeds %d bytes: %w", path, maxScriptBytes, security.ErrCommandTooLong)
	}
	text := string(raw)
	if strings.TrimSpace(text) == "" {
		return "", fmt.Errorf("script %q is empty: %w", path, security.ErrEmptyCommand)
	}
	return text, nil
}

// newStreamLineSink creates a mutex-guarded execution.OutputLineSink writing
// incremental host output lines to w while redacting any registered secrets.
//
// # Parameters
//
//   - w: Destination io.Writer.
//   - secrets: Optional dynamic secret pointers whose values must be redacted.
//
// # Returns
//
// Concurrency-safe execution.OutputLineSink callback.
//
// # Example
//
//	sink := newStreamLineSink(os.Stdout)
//	sink("node-1", "stdout", "ok")
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_run.go:164 (direct call)
//   - cmd/fleet/main_test.go:1668 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func newStreamLineSink(w io.Writer, secrets ...*security.Secret) execution.OutputLineSink {
	safeW := newSyncWriter(w)
	return func(hostID, stream, line string) {
		line = redactSecretValues(line, secrets...)
		prefix := hostID
		if stream == "stderr" {
			prefix = hostID + " !"
		}
		_, _ = fmt.Fprintf(safeW, "[%s] %s\n", prefix, line)
	}
}
