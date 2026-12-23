package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/andreimerlescu/fleet/internal/infra/discovery"
	"github.com/andreimerlescu/fleet/internal/inventory"
	"github.com/andreimerlescu/fleet/internal/reporting"
	"github.com/andreimerlescu/fleet/internal/security"
)

type profileSummaryDTO struct {
	Name      string `json:"name"`
	Path      string `json:"path"`
	User      string `json:"user,omitempty"`
	Jump      string `json:"jump,omitempty"`
	HostCount int    `json:"host_count"`
}

// runList handles `fleet list [@profile | dir]` and its `fleet inventory` alias,
// resolving either an explicit target source (@profile, --fleet, --hosts,
// --tf-dir, --workspace) or zero-index IaC workspace discovery on dir.
//
// # Parameters
//
//   - ctx: Signal-cancellable parent context.
//   - subcmd: Invoked subcommand verb ("list" or "inventory").
//   - args: CLI arguments after subcmd.
//   - stdin: Input reader for optional "-" secret ingestion.
//   - stdout: Destination for formatted Fleet or WorkspaceReport output.
//   - stderr: Destination for diagnostics, verbose traces, and help output.
//
// # Returns
//
// 0 on success (or --help), 1 on load/discovery/render error, 2 on usage error.
//
// # Example
//
//	code := runList(ctx, "list", []string{"--hosts", "127.0.0.1:2201", "--format", "json"}, nil, os.Stdout, os.Stderr)
//	_ = code
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/main.go:151 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func runList(ctx context.Context, subcmd string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fsSet := flag.NewFlagSet("fleet "+subcmd, flag.ContinueOnError)
	fsSet.SetOutput(stderr)

	var tf targetFlags
	registerTargetFlags(fsSet, &tf, false, false)
	fsSet.StringVar(&tf.keyFile, "key-file", "", "Fallback private key path for discovered hosts (supports ~/)")
	fsSet.StringVar(&tf.knownHosts, "known-hosts", "", "Fallback known_hosts path for discovered hosts (supports ~/)")
	live := fsSet.Bool("live", false, "Invoke provider CLIs (terraform, knife, aws) for live state during IaC discovery")

	posArgs, code, ok := parseFlagsWithProfile(fsSet, args, &tf, stderr)
	if !ok {
		return code
	}
	// Support `fleet list ./dir --format json` when positional dir precedes flags.
	if !tf.hasProfile && len(posArgs) > 0 && strings.TrimSpace(tf.fleetFile) == "" &&
		strings.TrimSpace(tf.hostsCSV) == "" && strings.TrimSpace(tf.tfDir) == "" &&
		strings.TrimSpace(tf.workspaceDir) == "" && len(args) > 0 && !strings.HasPrefix(args[0], "-") && !strings.HasPrefix(args[0], "@") {
		dirFirst := args[0]
		if err := fsSet.Parse(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		markKnownHostsExplicit(fsSet, &tf)
		posArgs = append([]string{dirFirst}, fsSet.Args()...)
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
	renderOpts := reporting.RenderOptions{
		Color: reporting.ShouldUseColor(stdout, tf.noColor),
	}

	var glToken security.Secret
	traceFn := newTraceWriter(tf, stderr, &glToken)

	hasExplicitSource := tf.hasProfile ||
		strings.TrimSpace(tf.fleetFile) != "" ||
		strings.TrimSpace(tf.hostsCSV) != "" ||
		strings.TrimSpace(tf.tfDir) != "" ||
		strings.TrimSpace(tf.workspaceDir) != ""

	if hasExplicitSource {
		if len(posArgs) > 0 {
			fmt.Fprintf(stderr, "error: unexpected positional arguments with explicit target source: %v\n", posArgs)
			return 2
		}
		fl, _, resolvedGL, resCode, loadErr := resolveTargetFleet(ctx, tf, stdin, traceFn)
		glToken = resolvedGL
		if loadErr != nil {
			fmt.Fprintf(stderr, "error: %v\n", loadErr)
			return resCode
		}
		if err := reporting.RenderFleetWithOptions(stdout, fl, format, renderOpts); err != nil {
			fmt.Fprintf(stderr, "error: render inventory: %v\n", err)
			return 1
		}
		return 0
	}

	if len(posArgs) > 1 {
		fmt.Fprintf(stderr, "error: expected at most one workspace directory, got %v\n", posArgs)
		return 2
	}
	dir := "."
	if len(posArgs) == 1 {
		dir = posArgs[0]
	}
	return discoverAndRenderWorkspace(ctx, tf.provider, dir, *live, tf, format, renderOpts, traceFn, stdout, stderr)
}

// runProfiles handles `fleet profiles`, performing a live scan of
// ~/.ssh/.fleet.<name> files without maintaining any cache or index.
//
// # Parameters
//
//   - ctx: Signal-cancellable parent context.
//   - args: CLI arguments after "profiles".
//   - stdout: Destination for formatted profile summary output.
//   - stderr: Destination for diagnostics and help output.
//
// # Returns
//
// 0 on success (or --help), 1 on profile read/parse/render error, 2 on usage error.
//
// # Example
//
//	code := runProfiles(ctx, []string{"--format", "json"}, os.Stdout, os.Stderr)
//	_ = code
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/main.go:153 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func runProfiles(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fsSet := flag.NewFlagSet("fleet profiles", flag.ContinueOnError)
	fsSet.SetOutput(stderr)

	formatFlag := fsSet.String("format", "pretty", "Output format: pretty, table, json, jsonl")
	noColor := fsSet.Bool("no-color", false, "Disable ANSI color output")

	if err := fsSet.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fsSet.NArg() > 0 {
		fmt.Fprintf(stderr, "error: unexpected arguments for profiles: %v\n", fsSet.Args())
		return 2
	}
	format, err := reporting.ParseFormat(*formatFlag)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	if err := ctx.Err(); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	summaries, err := inventory.ListProfiles()
	if err != nil {
		fmt.Fprintf(stderr, "error: list profiles: %v\n", err)
		return 1
	}

	dtos := make([]profileSummaryDTO, 0, len(summaries))
	for _, s := range summaries {
		dtos = append(dtos, profileSummaryDTO{
			Name:      s.Name,
			Path:      s.Path,
			User:      s.User,
			Jump:      s.Jump,
			HostCount: s.HostCount,
		})
	}

	switch format {
	case reporting.FormatJSON:
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(dtos); err != nil {
			fmt.Fprintf(stderr, "error: render profiles: %v\n", err)
			return 1
		}
	case reporting.FormatJSONL:
		enc := json.NewEncoder(stdout)
		for _, d := range dtos {
			if err := enc.Encode(d); err != nil {
				fmt.Fprintf(stderr, "error: render profiles: %v\n", err)
				return 1
			}
		}
	default:
		if len(dtos) == 0 {
			fmt.Fprintln(stdout, "No fleet profiles found in ~/.ssh. Run 'fleet init <name>' to create one.")
			return 0
		}
		_ = reporting.ShouldUseColor(stdout, *noColor)
		renderProfilesTable(stdout, dtos)
	}
	return 0
}

// runProviderSubcommand handles `fleet <provider> list [--live] [dir]` for
// terraform, chef, ansible, and cloudformation.
//
// # Parameters
//
//   - ctx: Signal-cancellable parent context.
//   - provider: Canonical IaC provider name ("terraform", "chef", "ansible", "cloudformation").
//   - args: CLI arguments after the provider subcommand name.
//   - stdout: Destination for formatted WorkspaceReport output.
//   - stderr: Destination for diagnostics, verbose traces, and help output.
//
// # Returns
//
// 0 on success (or --help), 1 on discovery/missing-binary/render error, 2 on usage error.
//
// # Example
//
//	code := runProviderSubcommand(ctx, "ansible", []string{"list", "--format", "json", "."}, os.Stdout, os.Stderr)
//	_ = code
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/main.go:155 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func runProviderSubcommand(ctx context.Context, provider string, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintf(stderr, "error: usage: fleet %s list [--live] [--format pretty|table|json|jsonl] [dir]\n", provider)
		return 2
	}
	switch args[0] {
	case "-h", "--help", "help":
		fmt.Fprintf(stdout, "Usage:\n  fleet %s list [--live] [--format pretty|table|json|jsonl] [dir]\n", provider)
		return 0
	case "list":
	default:
		fmt.Fprintf(stderr, "error: unknown %s action %q (expected \"list\")\n", provider, args[0])
		return 2
	}

	fsSet := flag.NewFlagSet("fleet "+provider+" list", flag.ContinueOnError)
	fsSet.SetOutput(stderr)

	var tf targetFlags
	fsSet.BoolVar(&tf.verbose, "verbose", false, "Emit redacted discovery diagnostics to stderr")
	fsSet.BoolVar(&tf.debug, "debug", false, "Alias for --verbose")
	fsSet.BoolVar(&tf.noColor, "no-color", false, "Disable ANSI color output")
	fsSet.StringVar(&tf.format, "format", "pretty", "Output format: pretty, table, json, jsonl")
	fsSet.StringVar(&tf.user, "user", "ubuntu", "Fallback SSH username for discovered hosts")
	fsSet.UintVar(&tf.port, "port", uint(inventory.DefaultSSHPort), "Fallback SSH TCP port for discovered hosts")
	fsSet.StringVar(&tf.keyFile, "key-file", "", "Fallback SSH private key path (supports ~/)")
	fsSet.StringVar(&tf.knownHosts, "known-hosts", "", "Fallback known_hosts path (supports ~/)")
	fsSet.StringVar(&tf.jump, "jump", "", "Fallback ProxyJump bastion ([user@]host[:port])")
	live := fsSet.Bool("live", false, "Query live provider CLI state when supported")

	parseArgs := args[1:]
	var leadingDir string
	if len(parseArgs) > 0 && !strings.HasPrefix(parseArgs[0], "-") {
		leadingDir = parseArgs[0]
		parseArgs = parseArgs[1:]
	}

	if err := fsSet.Parse(parseArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if err := expandTargetFlags(&tf); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	dir := "."
	if leadingDir != "" {
		if fsSet.NArg() > 0 {
			fmt.Fprintf(stderr, "error: unexpected positional arguments after directory %q: %v\n", leadingDir, fsSet.Args())
			return 2
		}
		dir = leadingDir
	} else if fsSet.NArg() == 1 {
		dir = fsSet.Arg(0)
	} else if fsSet.NArg() > 1 {
		fmt.Fprintf(stderr, "error: expected at most one workspace directory, got %v\n", fsSet.Args())
		return 2
	}

	format, err := reporting.ParseFormat(tf.format)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	renderOpts := reporting.RenderOptions{
		Color: reporting.ShouldUseColor(stdout, tf.noColor),
	}
	traceFn := newTraceWriter(tf, stderr)

	return discoverAndRenderWorkspace(ctx, provider, dir, *live, tf, format, renderOpts, traceFn, stdout, stderr)
}

// discoverAndRenderWorkspace validates directory/port options, invokes
// discovery.Discover, and writes the formatted WorkspaceReport to stdout.
//
// # Parameters
//
//   - ctx: Context controlling directory walk and optional --live subprocesses.
//   - provider: IaC provider filter (empty discovers all built-in providers).
//   - rawDir: Workspace directory (supports "~/").
//   - live: Whether --live provider CLI queries are enabled.
//   - tf: Parsed fallback options (user, port, key, known_hosts, jump).
//   - format: Output format constant.
//   - renderOpts: Terminal ANSI color options.
//   - traceFn: Optional redacted stderr trace callback.
//   - stdout: Destination for formatted WorkspaceReport output.
//   - stderr: Destination for diagnostics.
//
// # Returns
//
// 0 on success, 1 on discovery/render failure, 2 on invalid port or path.
//
// # Example
//
//	code := discoverAndRenderWorkspace(ctx, "terraform", ".", false, tf, reporting.FormatJSON, reporting.RenderOptions{}, nil, os.Stdout, os.Stderr)
//	_ = code
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_list.go:133 (direct call)
//   - cmd/fleet/cmd_list.go:332 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func discoverAndRenderWorkspace(
	ctx context.Context,
	provider string,
	rawDir string,
	live bool,
	tf targetFlags,
	format reporting.Format,
	renderOpts reporting.RenderOptions,
	traceFn func(string),
	stdout, stderr io.Writer,
) int {
	if tf.port == 0 || tf.port > 65535 {
		fmt.Fprintf(stderr, "error: default port %d out of range 1..65535: %v\n", tf.port, inventory.ErrInvalidPort)
		return 2
	}
	dir, err := expandPathFlag("dir", rawDir)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	if traceFn != nil {
		label := provider
		if label == "" {
			label = "all"
		}
		traceFn(reporting.FormatTraceLine("discover", label, fmt.Sprintf("dir=%s live=%t", dir, live)))
	}

	rep, err := discovery.Discover(ctx, dir, discovery.DiscoverOptions{
		Provider:       provider,
		Live:           live,
		DefaultUser:    tf.user,
		DefaultPort:    uint16(tf.port),
		KeyFile:        tf.keyFile,
		KnownHostsFile: tf.knownHosts,
		JumpHost:       tf.jump,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	if err := reporting.RenderWorkspaceReportWithOptions(stdout, rep, format, renderOpts); err != nil {
		fmt.Fprintf(stderr, "error: render discovery report: %v\n", err)
		return 1
	}
	return 0
}

// renderProfilesTable formats discovered ~/.ssh/.fleet.<name> profile summaries
// as an aligned plain-text table.
//
// # Parameters
//
//   - w: Destination io.Writer.
//   - dtos: Non-empty slice of profileSummaryDTO entries.
//
// # Returns
//
// None.
//
// # Example
//
//	renderProfilesTable(os.Stdout, []profileSummaryDTO{{Name: "prod", User: "fleetop", HostCount: 2, Path: "/home/u/.ssh/.fleet.prod"}})
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_list.go:228 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func renderProfilesTable(w io.Writer, dtos []profileSummaryDTO) {
	headers := []string{"NAME", "USER", "JUMP", "HOSTS", "PATH"}
	widths := make([]int, len(headers))
	for i, h := range headers {
		widths[i] = len(h)
	}

	rows := make([][]string, 0, len(dtos))
	for _, d := range dtos {
		user := d.User
		if user == "" {
			user = "-"
		}
		jump := d.Jump
		if jump == "" {
			jump = "-"
		}
		row := []string{
			d.Name,
			user,
			jump,
			fmt.Sprintf("%d", d.HostCount),
			d.Path,
		}
		for i, col := range row {
			if len(col) > widths[i] {
				widths[i] = len(col)
			}
		}
		rows = append(rows, row)
	}

	writeTableRow(w, headers, widths)
	seps := make([]string, len(widths))
	for i, width := range widths {
		seps[i] = strings.Repeat("-", width)
	}
	writeTableRow(w, seps, widths)
	for _, row := range rows {
		writeTableRow(w, row, widths)
	}
}

// writeTableRow prints a single space-padded row aligned to widths.
//
// # Parameters
//
//   - w: Destination io.Writer.
//   - cols: Column cell values matching len(widths).
//   - widths: Minimum column widths in bytes.
//
// # Returns
//
// None.
//
// # Example
//
//	writeTableRow(os.Stdout, []string{"prod", "fleetop"}, []int{6, 8})
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_list.go:472 (direct call)
//   - cmd/fleet/cmd_list.go:477 (direct call)
//   - cmd/fleet/cmd_list.go:479 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func writeTableRow(w io.Writer, cols []string, widths []int) {
	for i, col := range cols {
		if i > 0 {
			_, _ = io.WriteString(w, "  ")
		}
		if i == len(cols)-1 {
			_, _ = io.WriteString(w, col)
		} else {
			_, _ = fmt.Fprintf(w, "%-*s", widths[i], col)
		}
	}
	_, _ = io.WriteString(w, "\n")
}
