// Command docrefs maintains and verifies repository-relative "# Used By" GoDoc
// reference sections using a typed Go AST index.
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/andreimerlescu/fleet/internal/docrefs"
)

// main executes the docrefs CLI and exits with the returned process code.
//
// # Parameters
//
// None. Invoked by the Go runtime at startup.
//
// # Returns
//
// None. Exits via os.Exit(code).
//
// # Example
//
//	go run ./cmd/docrefs check ./...
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go runtime at program startup.
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run parses docrefs subcommands ("refresh" or "check") and executes the
// typed-AST reference scan against the current working directory.
//
// # Parameters
//
//   - args: CLI arguments excluding argv[0].
//   - stdout: Destination for human-readable status lines.
//   - stderr: Destination for usage and error diagnostics.
//
// # Returns
//
// Exit code 0 on success, 2 on usage error, or 1 on drift/typecheck failure.
//
// # Example
//
//	code := run([]string{"check", "./..."}, os.Stdout, os.Stderr)
//	_ = code
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/docrefs/main.go:35 (direct call)
//   - cmd/docrefs/main_test.go:31 (direct call)
//   - cmd/docrefs/main_test.go:39 (direct call)
//   - cmd/docrefs/main_test.go:44 (direct call)
//   - cmd/docrefs/main_test.go:96 (direct call)
//   - cmd/docrefs/main_test.go:105 (direct call)
//   - cmd/docrefs/main_test.go:114 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printUsage(stderr)
		if len(args) == 0 {
			return 2
		}
		return 0
	}

	mode := args[0]
	patterns := args[1:]
	if len(patterns) == 0 {
		patterns = []string{"./..."}
	}

	switch mode {
	case "refresh":
		sum, err := docrefs.Refresh(".", patterns)
		if err != nil {
			fmt.Fprintf(stderr, "docrefs refresh failed: %v\n", err)
			for _, d := range sum.Drifts {
				fmt.Fprintf(stderr, "  - %s: %s\n", d.RelPath, d.Reason)
			}
			return 1
		}
		fmt.Fprintf(stdout, "docrefs refresh OK: passes=%d files=%d symbols=%d changed=%d\n",
			sum.Passes, sum.FilesScanned, sum.SymbolsIndexed, len(sum.FilesChanged))
		return 0

	case "check":
		sum, err := docrefs.Check(".", patterns)
		if err != nil {
			fmt.Fprintf(stderr, "docrefs check failed: %v\n", err)
			for _, d := range sum.Drifts {
				fmt.Fprintf(stderr, "  - %s: %s\n", d.RelPath, d.Reason)
			}
			return 1
		}
		fmt.Fprintf(stdout, "docrefs check OK: files=%d symbols=%d\n", sum.FilesScanned, sum.SymbolsIndexed)
		return 0

	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n", mode)
		printUsage(stderr)
		return 2
	}
}

// printUsage writes CLI usage instructions for docrefs to w.
//
// # Parameters
//
//   - w: Destination io.Writer.
//
// # Returns
//
// None.
//
// # Example
//
//	printUsage(os.Stderr)
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/docrefs/main.go:71 (direct call)
//   - cmd/docrefs/main.go:112 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: docrefs <refresh|check> [packages...]")
	fmt.Fprintln(w, "  refresh  Update # Used By GoDoc blocks until line numbers converge")
	fmt.Fprintln(w, "  check    Verify all named funcs/methods have up-to-date # Used By blocks")
}
