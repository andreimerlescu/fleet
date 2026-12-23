package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/andreimerlescu/fleet/internal/inventory"
	"github.com/andreimerlescu/fleet/internal/security"
)

// runInit handles `fleet init <name>`, validating target profile fields and
// writing an ultra-lean 0600 ~/.ssh/.fleet.<name> YAML profile without any
// comments or on-disk index files.
//
// # Parameters
//
//   - ctx: Signal-cancellable parent context.
//   - args: CLI arguments after "init".
//   - stdout: Destination for the created profile summary.
//   - stderr: Destination for diagnostics and help output.
//
// # Returns
//
// 0 on success (or --help), 1 on existing-profile conflict or write error,
// 2 on invalid arguments, profile slug, or field validation errors.
//
// # Example
//
//	code := runInit(ctx, []string{"prod", "--user", "fleetop", "--hosts", "10.0.0.1"}, os.Stdout, os.Stderr)
//	_ = code
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/main.go:141 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func runInit(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("fleet init", flag.ContinueOnError)
	fs.SetOutput(stderr)

	user := fs.String("user", "", "Default SSH username for the profile")
	port := fs.Uint("port", 0, "Default SSH TCP port (1..65535; omitted when 0)")
	keyFile := fs.String("key", "", "Path to 0600 SSH private key file (supports ~/)")
	knownHosts := fs.String("known-hosts", "", "Path to OpenSSH known_hosts file (supports ~/)")
	jump := fs.String("jump", "", "Optional ProxyJump bastion ([user@]host[:port])")
	hostsCSV := fs.String("hosts", "", "Comma-separated hosts ([user@]host[:port])")
	groupsCSV := fs.String("groups", "", "Comma-separated fleet group names")
	tagsCSV := fs.String("tags", "", "Comma-separated key=value metadata tags")
	force := fs.Bool("force", false, "Overwrite an existing ~/.ssh/.fleet.<name> profile")

	var name string
	parseArgs := args
	if len(parseArgs) > 0 && !strings.HasPrefix(parseArgs[0], "-") {
		name = parseArgs[0]
		parseArgs = parseArgs[1:]
	}

	if err := fs.Parse(parseArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if name == "" {
		if fs.NArg() != 1 {
			fmt.Fprintln(stderr, "error: usage: fleet init <name> [--hosts ...] [--user ...] [--port ...] [--key ...] [--known-hosts ...] [--jump ...]")
			return 2
		}
		name = fs.Arg(0)
	} else if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "error: unexpected positional arguments after profile name %q: %v\n", name, fs.Args())
		return 2
	}

	if err := inventory.ValidateProfileName(name); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	if *port > 65535 {
		fmt.Fprintf(stderr, "error: port %d out of range 1..65535\n", *port)
		return 2
	}

	// Validate tilde syntax upfront while preserving user-supplied "~/" paths
	// in the serialized profile file.
	if _, err := security.ExpandHomePath(*keyFile); err != nil {
		fmt.Fprintf(stderr, "error: --key %q: %v\n", *keyFile, err)
		return 2
	}
	if _, err := security.ExpandHomePath(*knownHosts); err != nil {
		fmt.Fprintf(stderr, "error: --known-hosts %q: %v\n", *knownHosts, err)
		return 2
	}

	hosts := splitCommaList(*hostsCSV)
	if strings.TrimSpace(*hostsCSV) != "" && len(hosts) == 0 {
		fmt.Fprintln(stderr, "error: --hosts contains no valid host entries")
		return 2
	}
	groups := splitCommaList(*groupsCSV)
	tags, err := parseInitTags(*tagsCSV)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	if err := ctx.Err(); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	targetPath, err := inventory.ProfilePath(name)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	if info, statErr := os.Lstat(targetPath); statErr == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			fmt.Fprintf(stderr, "error: profile path %q exists and is not a regular file\n", targetPath)
			return 1
		}
		if !*force {
			fmt.Fprintf(stderr, "error: profile %q already exists at %s (pass --force to overwrite)\n", name, targetPath)
			return 1
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		fmt.Fprintf(stderr, "error: stat profile %q: %v\n", targetPath, statErr)
		return 1
	}

	profile := inventory.Profile{
		Name:       name,
		User:       strings.TrimSpace(*user),
		Port:       uint16(*port),
		KeyFile:    strings.TrimSpace(*keyFile),
		KnownHosts: strings.TrimSpace(*knownHosts),
		Jump:       strings.TrimSpace(*jump),
		Groups:     groups,
		Tags:       tags,
		Hosts:      hosts,
	}

	writtenPath, err := inventory.WriteProfile(profile)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		if errors.Is(err, inventory.ErrInvalidProfile) {
			return 2
		}
		return 1
	}

	fmt.Fprintf(stdout, "profile %q written to %s (mode 0600, %d host(s))\n", name, writtenPath, len(hosts))
	return 0
}

// splitCommaList splits a comma-separated CLI flag into trimmed non-empty elements.
//
// # Parameters
//
//   - raw: Comma-separated string.
//
// # Returns
//
// Slice of trimmed non-empty tokens, or nil when none exist.
//
// # Example
//
//	items := splitCommaList("web, api")
//	_ = items
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_init.go:103 (direct call)
//   - cmd/fleet/cmd_init.go:108 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func splitCommaList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// parseInitTags parses a comma-separated list of "key=value" metadata pairs.
//
// # Parameters
//
//   - raw: Comma-separated tag specification string.
//
// # Returns
//
// Tag map (nil when raw is blank), or an error on empty keys or missing "=".
//
// # Example
//
//	tags, err := parseInitTags("env=prod,role=web")
//	_, _ = tags, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_init.go:109 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func parseInitTags(raw string) (map[string]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	tags := make(map[string]string, len(parts))
	for _, part := range parts {
		item := strings.TrimSpace(part)
		if item == "" {
			continue
		}
		k, v, hasEq := strings.Cut(item, "=")
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if !hasEq || k == "" {
			return nil, fmt.Errorf("--tags entry %q must use key=value syntax", item)
		}
		tags[k] = v
	}
	if len(tags) == 0 {
		return nil, nil
	}
	return tags, nil
}
