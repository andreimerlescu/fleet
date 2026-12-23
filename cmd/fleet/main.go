// Command fleet is a high-security, multi-host SSH fleet management CLI
// supporting stateless profiles, zero-index IaC discovery, host-key trust
// verification, concurrent command execution, and SHA-256 verified file copy
// via host system SSH and SFTP binaries.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"syscall"
)

// Build metadata injected at release time via GoReleaser -ldflags.
// Never inject secrets through ldflags.
var (
	version = "v0.0.1"
	commit  = "dev"
	date    = "unknown"
)

// main wires OS termination signals into the root context and exits with the
// deterministic status code returned by run.
//
// # Parameters
//
// None. Invoked by the Go runtime at startup.
//
// # Returns
//
// None. Exits the process via os.Exit.
//
// # Example
//
//	fleet run @prod "sudo date"
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go runtime at program startup.
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// run dispatches top-level fleet subcommands and returns a deterministic process
// exit code without calling os.Exit.
//
// # Parameters
//
//   - ctx: Root signal-cancellable context.
//   - args: CLI arguments excluding argv[0].
//   - stdin: Input reader for interactive confirmation or explicit "-" secret ingestion.
//   - stdout: Destination for command output (pretty/table/json/jsonl).
//   - stderr: Destination for diagnostics, verbose traces, and help output.
//
// # Returns
//
// 0 on full success, 1 on partial/total remote failure or runtime error,
// 2 on CLI usage or configuration error.
//
// # Example
//
//	code := run(context.Background(), []string{"version"}, nil, os.Stdout, os.Stderr)
//	_ = code
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/main.go:50 (direct call)
//   - cmd/fleet/main_test.go:717 (direct call)
//   - cmd/fleet/main_test.go:720 (direct call)
//   - cmd/fleet/main_test.go:726 (direct call)
//   - cmd/fleet/main_test.go:750 (direct call)
//   - cmd/fleet/main_test.go:758 (direct call)
//   - cmd/fleet/main_test.go:768 (direct call)
//   - cmd/fleet/main_test.go:779 (direct call)
//   - cmd/fleet/main_test.go:791 (direct call)
//   - cmd/fleet/main_test.go:823 (direct call)
//   - cmd/fleet/main_test.go:839 (direct call)
//   - cmd/fleet/main_test.go:846 (direct call)
//   - cmd/fleet/main_test.go:882 (direct call)
//   - cmd/fleet/main_test.go:887 (direct call)
//   - cmd/fleet/main_test.go:893 (direct call)
//   - cmd/fleet/main_test.go:903 (direct call)
//   - cmd/fleet/main_test.go:955 (direct call)
//   - cmd/fleet/main_test.go:964 (direct call)
//   - cmd/fleet/main_test.go:975 (direct call)
//   - cmd/fleet/main_test.go:999 (direct call)
//   - cmd/fleet/main_test.go:1015 (direct call)
//   - cmd/fleet/main_test.go:1072 (direct call)
//   - cmd/fleet/main_test.go:1079 (direct call)
//   - cmd/fleet/main_test.go:1086 (direct call)
//   - cmd/fleet/main_test.go:1144 (direct call)
//   - cmd/fleet/main_test.go:1149 (direct call)
//   - cmd/fleet/main_test.go:1157 (direct call)
//   - cmd/fleet/main_test.go:1167 (direct call)
//   - cmd/fleet/main_test.go:1177 (direct call)
//   - cmd/fleet/main_test.go:1187 (direct call)
//   - cmd/fleet/main_test.go:1235 (direct call)
//   - cmd/fleet/main_test.go:1248 (direct call)
//   - cmd/fleet/main_test.go:1297 (direct call)
//   - cmd/fleet/main_test.go:1302 (direct call)
//   - cmd/fleet/main_test.go:1309 (direct call)
//   - cmd/fleet/main_test.go:1320 (direct call)
//   - cmd/fleet/main_test.go:1390 (direct call)
//   - cmd/fleet/main_test.go:1397 (direct call)
//   - cmd/fleet/main_test.go:1407 (direct call)
//   - cmd/fleet/main_test.go:1421 (direct call)
//   - cmd/fleet/main_test.go:1430 (direct call)
//   - cmd/fleet/main_test.go:1471 (direct call)
//   - cmd/fleet/main_test.go:1555 (direct call)
//   - cmd/fleet/main_test.go:1569 (direct call)
//   - cmd/fleet/main_test.go:1589 (direct call)
//   - cmd/fleet/regression_test.go:43 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printRootUsage(stderr)
		return 2
	}

	switch args[0] {
	case "-h", "--help", "help":
		printRootUsage(stdout)
		return 0
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "fleet %s (%s, %s, %s/%s, %s)\n",
			version, commit, date, runtime.GOOS, runtime.GOARCH, runtime.Version())
		return 0
	case "init":
		return runInit(ctx, args[1:], stdout, stderr)
	case "trust":
		return runTrust(ctx, args[1:], stdin, stdout, stderr)
	case "run", "exec":
		return runExec(ctx, args[0], args[1:], stdin, stdout, stderr)
	case "ping":
		return runPing(ctx, args[1:], stdin, stdout, stderr)
	case "copy":
		return runCopy(ctx, args[1:], stdin, stdout, stderr)
	case "list", "inventory":
		return runList(ctx, args[0], args[1:], stdin, stdout, stderr)
	case "profiles":
		return runProfiles(ctx, args[1:], stdout, stderr)
	case "terraform", "chef", "ansible", "cloudformation":
		return runProviderSubcommand(ctx, args[0], args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "error: unknown subcommand %q\n\n", args[0])
		printRootUsage(stderr)
		return 2
	}
}

// printRootUsage writes concise top-level CLI subcommands and usage syntax to w.
//
// # Parameters
//
//   - w: Destination io.Writer (os.Stdout for help, os.Stderr on usage errors).
//
// # Returns
//
// None.
//
// # Example
//
//	printRootUsage(os.Stderr)
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/main.go:128 (direct call)
//   - cmd/fleet/main.go:134 (direct call)
//   - cmd/fleet/main.go:158 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func printRootUsage(w io.Writer) {
	fmt.Fprintln(w, "fleet — secure multi-host SSH fleet management & concurrent execution")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  fleet <subcommand> [flags]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Subcommands:")
	fmt.Fprintln(w, "  init            Create a stateless ~/.ssh/.fleet.<name> target profile")
	fmt.Fprintln(w, "  trust           Verify and record SSH host key fingerprints into known_hosts")
	fmt.Fprintln(w, "  run             Execute a policy-validated command or script across targets (alias: exec)")
	fmt.Fprintln(w, "  ping            Verify SSH connectivity and strict host keys across targets")
	fmt.Fprintln(w, "  copy            Copy a local file concurrently via SFTP with SHA-256 verification")
	fmt.Fprintln(w, "  list            List targets from a profile, inventory, or IaC workspace (alias: inventory)")
	fmt.Fprintln(w, "  profiles        List stateless ~/.ssh/.fleet.<name> profiles")
	fmt.Fprintln(w, "  terraform       Inspect Terraform workspace hosts (terraform list [--live] [dir])")
	fmt.Fprintln(w, "  chef            Inspect Chef workspace hosts (chef list [--live] [dir])")
	fmt.Fprintln(w, "  ansible         Inspect Ansible inventory hosts (ansible list [dir])")
	fmt.Fprintln(w, "  cloudformation  Inspect CloudFormation stack hosts (cloudformation list [--live] [dir])")
	fmt.Fprintln(w, "  version         Print build version metadata")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Run 'fleet <subcommand> --help' for subcommand options.")
}
