package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/andreimerlescu/fleet/internal/app"
	"github.com/andreimerlescu/fleet/internal/execution"
	"github.com/andreimerlescu/fleet/internal/infra/discovery"
	infrainv "github.com/andreimerlescu/fleet/internal/infra/inventory"
	fleetssh "github.com/andreimerlescu/fleet/internal/infra/ssh"
	"github.com/andreimerlescu/fleet/internal/inventory"
	"github.com/andreimerlescu/fleet/internal/reporting"
	"github.com/andreimerlescu/fleet/internal/security"
)

type targetFlags struct {
	profile            string
	hasProfile         bool
	fleetFile          string
	hostsCSV           string
	tfDir              string
	tfVar              string
	workspaceDir       string
	provider           string
	gitlabAPI          string
	gitlabProjectID    int
	gitlabUser         string
	gitlabTokenFile    string
	group              string
	tag                string
	user               string
	port               uint
	keyFile            string
	passphraseFile     string
	knownHosts         string
	knownHostsExplicit bool
	jump               string
	useAgent           bool
	format             string
	verbose            bool
	debug              bool
	noColor            bool
	auditLog           string
}

// registerTargetFlags binds shared inventory targeting, SSH identity, output,
// and trace flags to fs. Credential flags strictly accept file paths (never
// raw secret values) and carry no secret defaults.
//
// # Parameters
//
//   - fs: Destination *flag.FlagSet.
//   - f: Target struct updated by flag parsing.
//   - includeSSHAuth: True for subcommands that open SSH/SFTP sessions.
//   - includeAuditLog: True for subcommands that emit DomainEvent audit logs.
//
// # Returns
//
// None. Mutates fs by registering flag definitions.
//
// # Example
//
//	fs := flag.NewFlagSet("fleet ping", flag.ContinueOnError)
//	var tf targetFlags
//	registerTargetFlags(fs, &tf, true, true)
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_copy.go:55 (direct call)
//   - cmd/fleet/cmd_list.go:60 (direct call)
//   - cmd/fleet/cmd_ping.go:50 (direct call)
//   - cmd/fleet/cmd_run.go:57 (direct call)
//   - cmd/fleet/cmd_trust.go:70 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func registerTargetFlags(fs *flag.FlagSet, f *targetFlags, includeSSHAuth, includeAuditLog bool) {
	fs.StringVar(&f.fleetFile, "fleet", "", "Path to declarative YAML fleet inventory file")
	fs.StringVar(&f.hostsCSV, "hosts", "", "Comma-separated targets (host, host:port, or user@host:port)")
	fs.StringVar(&f.tfDir, "tf-dir", "", "Path to Terraform directory for dynamic host discovery")
	fs.StringVar(&f.tfVar, "tf-var", "public_ips", "Terraform output variable name (public_ips or public_ip)")
	fs.StringVar(&f.workspaceDir, "workspace", "", "Path to IaC workspace directory for zero-index discovery")
	fs.StringVar(&f.provider, "provider", "", "Optional IaC provider filter for --workspace (terraform, chef, ansible, cloudformation)")
	fs.StringVar(&f.gitlabAPI, "gitlab-api", "", "Optional GitLab API URL for Terraform HTTP state backend")
	fs.IntVar(&f.gitlabProjectID, "gitlab-project-id", 0, "Optional GitLab Project ID for Terraform HTTP state")
	fs.StringVar(&f.gitlabUser, "gitlab-user", "", "Optional GitLab HTTP backend username")
	fs.StringVar(&f.gitlabTokenFile, "gitlab-token-file", "", "Path to 0600 file holding GitLab token (or FLEET_GITLAB_TOKEN_FILE / FLEET_GITLAB_TOKEN)")
	fs.StringVar(&f.group, "group", "", "Filter targets by fleet group name")
	fs.StringVar(&f.tag, "tag", "", "Filter targets by tag selector (key or key=value)")
	fs.StringVar(&f.user, "user", "ubuntu", "Default remote SSH username")
	fs.UintVar(&f.port, "port", uint(inventory.DefaultSSHPort), "Default remote SSH TCP port")
	fs.StringVar(&f.jump, "jump", "", "Optional ProxyJump bastion ([user@]host[:port])")
	fs.StringVar(&f.format, "format", "pretty", "Output format: pretty, table, json, jsonl")
	fs.BoolVar(&f.verbose, "verbose", false, "Emit redacted step-by-step transport diagnostics to stderr")
	fs.BoolVar(&f.debug, "debug", false, "Alias for --verbose")
	fs.BoolVar(&f.noColor, "no-color", false, "Disable ANSI color output")

	if includeSSHAuth {
		fs.StringVar(&f.keyFile, "key-file", "", "Path to 0600 SSH private key file")
		fs.StringVar(&f.passphraseFile, "key-passphrase-file", "", "Path to 0600 file (or '-' for stdin) holding SSH key passphrase (or FLEET_SSH_PASSPHRASE_FILE / FLEET_SSH_PASSPHRASE)")
		fs.StringVar(&f.knownHosts, "known-hosts", "", "Path to OpenSSH known_hosts file (defaults to ~/.ssh/known_hosts when omitted)")
		fs.BoolVar(&f.useAgent, "use-agent", false, "Authenticate via SSH_AUTH_SOCK ssh-agent")
	}
	if includeAuditLog {
		fs.StringVar(&f.auditLog, "audit-log", "", "Path to 0600 JSONL audit log file recording execution DomainEvents")
	}
}

// parseFlagsWithProfile parses fs while accepting an optional leading @profile
// positional argument either immediately before flags or immediately after flags
// (before remaining positional arguments).
//
// # Parameters
//
//   - fs: Configured *flag.FlagSet for the active subcommand.
//   - args: Subcommand argument slice after the subcommand verb.
//   - tf: targetFlags receiving parsed profile name and --known-hosts presence.
//   - stderr: Writer for profile validation diagnostics.
//
// # Returns
//
// Remaining positional arguments, exit status (-1 when parsing succeeded, 0 on
// --help, or 2 on usage/profile-slug errors), and a boolean indicating whether
// execution should proceed.
//
// # Example
//
//	pos, code, ok := parseFlagsWithProfile(fs, args, &tf, stderr)
//	if !ok {
//	    return code
//	}
//	_ = pos
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_copy.go:65 (direct call)
//   - cmd/fleet/cmd_list.go:65 (direct call)
//   - cmd/fleet/cmd_ping.go:57 (direct call)
//   - cmd/fleet/cmd_run.go:70 (direct call)
//   - cmd/fleet/cmd_trust.go:77 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func parseFlagsWithProfile(fs *flag.FlagSet, args []string, tf *targetFlags, stderr io.Writer) ([]string, int, bool) {
	parseArgs := args
	if len(parseArgs) > 0 && strings.HasPrefix(parseArgs[0], "@") {
		tf.hasProfile = true
		tf.profile = strings.TrimPrefix(parseArgs[0], "@")
		parseArgs = parseArgs[1:]
	}

	if err := fs.Parse(parseArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, 0, false
		}
		return nil, 2, false
	}
	markKnownHostsExplicit(fs, tf)

	posArgs := fs.Args()
	if !tf.hasProfile && len(posArgs) > 0 && strings.HasPrefix(posArgs[0], "@") {
		tf.hasProfile = true
		tf.profile = strings.TrimPrefix(posArgs[0], "@")
		posArgs = posArgs[1:]
	}

	if tf.hasProfile {
		if err := inventory.ValidateProfileName(tf.profile); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return nil, 2, false
		}
	}
	return posArgs, 0, true
}

// markKnownHostsExplicit records whether --known-hosts was explicitly passed on
// the command line so callers can distinguish omitted defaults from --known-hosts "".
//
// # Parameters
//
//   - fs: Parsed *flag.FlagSet.
//   - tf: Destination targetFlags updated in place.
//
// # Returns
//
// None.
//
// # Example
//
//	markKnownHostsExplicit(fs, &tf)
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_copy.go:78 (direct call)
//   - cmd/fleet/cmd_list.go:80 (direct call)
//   - cmd/fleet/flags.go:172 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func markKnownHostsExplicit(fs *flag.FlagSet, tf *targetFlags) {
	fs.Visit(func(fl *flag.Flag) {
		if fl.Name == "known-hosts" {
			tf.knownHostsExplicit = true
		}
	})
}

// expandTargetFlags applies security.ExpandHomePath uniformly across all
// path-valued fields in tf.
//
// # Parameters
//
//   - tf: Pointer to targetFlags to normalize in place.
//
// # Returns
//
// nil on success, or an error wrapping security.ErrInvalidPath.
//
// # Example
//
//	if err := expandTargetFlags(&tf); err != nil {
//	    return 2
//	}
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_copy.go:81 (direct call)
//   - cmd/fleet/cmd_list.go:84 (direct call)
//   - cmd/fleet/cmd_list.go:303 (direct call)
//   - cmd/fleet/cmd_ping.go:65 (direct call)
//   - cmd/fleet/cmd_run.go:74 (direct call)
//   - cmd/fleet/cmd_trust.go:85 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func expandTargetFlags(tf *targetFlags) error {
	var err error
	if tf.fleetFile, err = expandPathFlag("fleet", tf.fleetFile); err != nil {
		return err
	}
	if tf.tfDir, err = expandPathFlag("tf-dir", tf.tfDir); err != nil {
		return err
	}
	if tf.workspaceDir, err = expandPathFlag("workspace", tf.workspaceDir); err != nil {
		return err
	}
	if tf.gitlabTokenFile, err = expandPathFlag("gitlab-token-file", tf.gitlabTokenFile); err != nil {
		return err
	}
	if tf.keyFile, err = expandPathFlag("key-file", tf.keyFile); err != nil {
		return err
	}
	if tf.passphraseFile, err = expandPathFlag("key-passphrase-file", tf.passphraseFile); err != nil {
		return err
	}
	if tf.knownHosts, err = expandPathFlag("known-hosts", tf.knownHosts); err != nil {
		return err
	}
	if tf.auditLog, err = expandPathFlag("audit-log", tf.auditLog); err != nil {
		return err
	}
	return nil
}

// expandPathFlag normalizes a CLI path flag via security.ExpandHomePath while
// preserving "-" stdin indicators and labeling errors with the flag name.
//
// # Parameters
//
//   - flagName: CLI flag name for error context.
//   - raw: Raw path flag value.
//
// # Returns
//
// Cleaned expanded path (or "" when blank), or an error wrapping
// security.ErrInvalidPath.
//
// # Example
//
//	p, err := expandPathFlag("key-file", "~/.ssh/id_ed25519")
//	_, _ = p, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_copy.go:90 (direct call)
//   - cmd/fleet/cmd_list.go:383 (direct call)
//   - cmd/fleet/cmd_run.go:96 (direct call)
//   - cmd/fleet/cmd_run.go:118 (direct call)
//   - cmd/fleet/flags.go:254 (direct call)
//   - cmd/fleet/flags.go:257 (direct call)
//   - cmd/fleet/flags.go:260 (direct call)
//   - cmd/fleet/flags.go:263 (direct call)
//   - cmd/fleet/flags.go:266 (direct call)
//   - cmd/fleet/flags.go:269 (direct call)
//   - cmd/fleet/flags.go:272 (direct call)
//   - cmd/fleet/flags.go:275 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func expandPathFlag(flagName, raw string) (string, error) {
	if strings.TrimSpace(raw) == "-" {
		return "-", nil
	}
	expanded, err := security.ExpandHomePath(raw)
	if err != nil {
		return "", fmt.Errorf("--%s %q: %w", flagName, raw, err)
	}
	return expanded, nil
}

// resolveTargetFleet resolves the target inventory source (@profile, --fleet,
// --hosts, --tf-dir, or --workspace) BEFORE SSH configuration so per-host
// KnownHostsPath values can be inspected first.
//
// # Parameters
//
//   - ctx: Context for inventory loading and optional GitLab token resolution.
//   - tf: Normalized targetFlags.
//   - stdin: Input reader for optional "-" GitLab token ingestion.
//   - traceFn: Optional verbose trace callback.
//
// # Returns
//
// Loaded and filtered inventory.Fleet, parsed FilterOptions, resolved GitLab
// secret (if any, for trace redaction), process exit code (2 on usage/input
// error, 1 on load/filter error), and any error.
//
// # Example
//
//	fl, filter, glTok, code, err := resolveTargetFleet(ctx, tf, stdin, nil)
//	_, _, _, _, _ = fl, filter, glTok, code, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_copy.go:121 (direct call)
//   - cmd/fleet/cmd_list.go:112 (direct call)
//   - cmd/fleet/cmd_ping.go:83 (direct call)
//   - cmd/fleet/cmd_run.go:150 (direct call)
//   - cmd/fleet/cmd_trust.go:112 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func resolveTargetFleet(ctx context.Context, tf targetFlags, stdin io.Reader, traceFn func(string)) (inventory.Fleet, app.FilterOptions, security.Secret, int, error) {
	if tf.port == 0 || tf.port > 65535 {
		return inventory.Fleet{}, app.FilterOptions{}, security.Secret{}, 2,
			fmt.Errorf("default port %d out of range 1..65535: %w", tf.port, inventory.ErrInvalidPort)
	}
	defaultPort := uint16(tf.port)

	var jumpOverride inventory.JumpHost
	if strings.TrimSpace(tf.jump) != "" {
		var err error
		jumpOverride, err = inventory.ParseJumpHost(tf.jump, defaultPort)
		if err != nil {
			return inventory.Fleet{}, app.FilterOptions{}, security.Secret{}, 2, err
		}
	}

	tagKey, tagVal, err := app.ParseTagFilter(tf.tag)
	if err != nil {
		return inventory.Fleet{}, app.FilterOptions{}, security.Secret{}, 2, err
	}
	filter := app.FilterOptions{
		Group:  strings.TrimSpace(tf.group),
		TagKey: tagKey,
		TagVal: tagVal,
	}

	sourcesSet := 0
	if tf.hasProfile {
		sourcesSet++
	}
	if strings.TrimSpace(tf.fleetFile) != "" {
		sourcesSet++
	}
	if strings.TrimSpace(tf.hostsCSV) != "" {
		sourcesSet++
	}
	if strings.TrimSpace(tf.tfDir) != "" {
		sourcesSet++
	}
	if strings.TrimSpace(tf.workspaceDir) != "" {
		sourcesSet++
	}
	if sourcesSet == 0 {
		return inventory.Fleet{}, app.FilterOptions{}, security.Secret{}, 2,
			errors.New("one target source is required: @profile, --fleet, --hosts, --tf-dir, or --workspace")
	}
	if sourcesSet > 1 {
		return inventory.Fleet{}, app.FilterOptions{}, security.Secret{}, 2,
			errors.New("specify only one of @profile, --fleet, --hosts, --tf-dir, or --workspace")
	}

	// Only inject --known-hosts as an inventory fallback when explicitly passed;
	// omitted --known-hosts lets per-host/profile paths take precedence first.
	fallbackKH := ""
	if tf.knownHostsExplicit {
		fallbackKH = tf.knownHosts
	}

	var src inventory.HostSource
	var glToken security.Secret

	switch {
	case tf.hasProfile:
		if traceFn != nil {
			traceFn(reporting.FormatTraceLine("profile", tf.profile, "loading stateless profile"))
		}
		src = profileHostSource{
			name:               tf.profile,
			fallbackUser:       tf.user,
			fallbackPort:       defaultPort,
			fallbackKey:        tf.keyFile,
			fallbackKnownHosts: fallbackKH,
			fallbackJump:       tf.jump,
		}

	case strings.TrimSpace(tf.fleetFile) != "":
		src = infrainv.YAMLSource{
			Path:              tf.fleetFile,
			DefaultUser:       tf.user,
			DefaultPort:       defaultPort,
			DefaultKeyPath:    tf.keyFile,
			DefaultKnownHosts: fallbackKH,
		}

	case strings.TrimSpace(tf.hostsCSV) != "":
		src = infrainv.CSVSource{
			RawCSV:         tf.hostsCSV,
			DefaultUser:    tf.user,
			DefaultPort:    defaultPort,
			KeyPath:        tf.keyFile,
			KnownHostsPath: fallbackKH,
		}

	case strings.TrimSpace(tf.tfDir) != "":
		if strings.TrimSpace(tf.gitlabAPI) != "" || tf.gitlabTokenFile != "" {
			provider := security.NewLocalSecretProvider(stdin)
			sec, secErr := provider.Resolve(ctx, security.SecretRequest{
				Name:       "gitlab-token",
				FilePath:   tf.gitlabTokenFile,
				EnvName:    "FLEET_GITLAB_TOKEN",
				AllowStdin: true,
			})
			if secErr != nil {
				return inventory.Fleet{}, app.FilterOptions{}, security.Secret{}, 2,
					fmt.Errorf("resolve GitLab token: %w", secErr)
			}
			glToken = sec
		}
		src = infrainv.TerraformSource{
			Dir:             tf.tfDir,
			OutputVar:       tf.tfVar,
			DefaultUser:     tf.user,
			DefaultPort:     defaultPort,
			KeyPath:         tf.keyFile,
			KnownHostsPath:  fallbackKH,
			GitLabAPI:       tf.gitlabAPI,
			GitLabProjectID: tf.gitlabProjectID,
			GitLabUsername:  tf.gitlabUser,
			GitLabToken:     glToken,
		}

	default:
		if traceFn != nil {
			traceFn(reporting.FormatTraceLine("discover", tf.workspaceDir, "scanning IaC workspace"))
		}
		src = discoveryHostSource{
			rootDir:     tf.workspaceDir,
			provider:    tf.provider,
			defaultUser: tf.user,
			defaultPort: defaultPort,
			keyFile:     tf.keyFile,
			knownHosts:  fallbackKH,
			jumpHost:    tf.jump,
		}
	}

	fl, err := app.LoadInventory(ctx, app.InventoryRequest{Source: src, Filter: filter})
	if err != nil {
		return inventory.Fleet{}, app.FilterOptions{}, glToken, 1, err
	}

	if !jumpOverride.IsZero() {
		fl, err = applyJumpOverride(fl, jumpOverride)
		if err != nil {
			return inventory.Fleet{}, app.FilterOptions{}, glToken, 1, err
		}
	}
	return fl, filter, glToken, 0, nil
}

// applyJumpOverride returns a Fleet copy with jump applied to every host.
//
// # Parameters
//
//   - fl: Validated Fleet aggregate.
//   - jump: Validated CLI --jump JumpHost override.
//
// # Returns
//
// Reconstructed inventory.Fleet with JumpHost updated on each host, or error.
//
// # Example
//
//	updated, err := applyJumpOverride(fl, jh)
//	_, _ = updated, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/flags.go:503 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func applyJumpOverride(fl inventory.Fleet, jump inventory.JumpHost) (inventory.Fleet, error) {
	orig := fl.Hosts()
	updated := make([]inventory.Host, 0, len(orig))
	for _, h := range orig {
		nh, err := inventory.NewHost(inventory.HostSpec{
			ID:             h.ID(),
			Endpoint:       h.Endpoint(),
			Username:       h.Username(),
			Groups:         h.Groups(),
			Tags:           h.Tags(),
			KeyPath:        h.KeyPath(),
			KnownHostsPath: h.KnownHostsPath(),
			JumpHost:       jump,
		})
		if err != nil {
			return inventory.Fleet{}, err
		}
		updated = append(updated, nh)
	}
	return inventory.NewFleet(fl.Name(), updated)
}

// resolveKnownHostsPolicy enforces inventory-first strict host-key policy
// precedence:
//   - Explicit --known-hosts uses that exact path (failing closed on "").
//   - Omitted --known-hosts checks resolved hosts first: if every host already
//     carries a non-empty KnownHostsPath, ~/.ssh/known_hosts is not required;
//     otherwise ~/.ssh/known_hosts is expanded and required when
//     requireFallbackFile is true.
//
// # Parameters
//
//   - fl: Resolved Fleet whose per-host KnownHostsPath values are inspected first.
//   - tf: Parsed targetFlags carrying knownHosts and knownHostsExplicit.
//   - requireFallbackFile: When true, fallback ~/.ssh/known_hosts must exist on disk.
//
// # Returns
//
// Strict security.HostKeyPolicy, or an error wrapping security.ErrHostKeyRequired
// or security.ErrInvalidPath.
//
// # Example
//
//	hk, err := resolveKnownHostsPolicy(fl, tf, true)
//	_, _ = hk, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/flags.go:663 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func resolveKnownHostsPolicy(fl inventory.Fleet, tf targetFlags, requireFallbackFile bool) (security.HostKeyPolicy, error) {
	if tf.knownHostsExplicit {
		return security.NewStrictHostKeyPolicy(tf.knownHosts)
	}

	allHaveKH := fl.Len() > 0
	firstKH := ""
	for _, h := range fl.Hosts() {
		if h.KnownHostsPath() == "" {
			allHaveKH = false
		} else if firstKH == "" {
			firstKH = h.KnownHostsPath()
		}
	}
	if allHaveKH && firstKH != "" {
		return security.NewStrictHostKeyPolicy(firstKH)
	}

	defaultKH, err := security.ExpandHomePath("~/.ssh/known_hosts")
	if err != nil {
		return security.HostKeyPolicy{}, fmt.Errorf("resolve default known_hosts: %w: %w", security.ErrHostKeyRequired, err)
	}
	if defaultKH == "" {
		return security.HostKeyPolicy{}, security.ErrHostKeyRequired
	}
	if requireFallbackFile {
		fi, statErr := os.Stat(defaultKH)
		if statErr != nil || fi.IsDir() {
			return security.HostKeyPolicy{}, fmt.Errorf("default known_hosts %q unavailable (run 'fleet trust' or pass --known-hosts): %w",
				defaultKH, security.ErrHostKeyRequired)
		}
	}
	return security.NewStrictHostKeyPolicy(defaultKH)
}

// buildSSHClient constructs a system-binary *fleetssh.Client after resolving
// inventory-first host-key policy, optional key passphrase, and trace/stream hooks.
//
// # Parameters
//
//   - ctx: Context for passphrase secret resolution.
//   - fl: Resolved target Fleet inspected for per-host known_hosts paths.
//   - tf: Normalized targetFlags.
//   - stdin: Reader for optional "-" passphrase input.
//   - dialTimeout: Per-host dial/handshake timeout.
//   - traceFn: Optional redacted stderr trace callback.
//   - streamSink: Optional incremental stdout/stderr OutputLineSink.
//
// # Returns
//
// Configured *fleetssh.Client, resolved passphrase Secret (for redaction),
// process exit code (2 on configuration/security error), and error.
//
// # Example
//
//	client, pass, code, err := buildSSHClient(ctx, fl, tf, stdin, 10*time.Second, nil, nil)
//	_, _, _, _ = client, pass, code, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_copy.go:147 (direct call)
//   - cmd/fleet/cmd_ping.go:100 (direct call)
//   - cmd/fleet/cmd_run.go:184 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func buildSSHClient(
	ctx context.Context,
	fl inventory.Fleet,
	tf targetFlags,
	stdin io.Reader,
	dialTimeout time.Duration,
	traceFn func(string),
	streamSink execution.OutputLineSink,
) (*fleetssh.Client, security.Secret, int, error) {
	hkPolicy, err := resolveKnownHostsPolicy(fl, tf, true)
	if err != nil {
		return nil, security.Secret{}, 2, fmt.Errorf("configure SSH host key verification: %w", err)
	}

	pass, err := resolvePassphrase(ctx, tf, stdin)
	if err != nil {
		return nil, security.Secret{}, 2, err
	}

	// traceFn already redacts all registered secrets longest-first; avoid
	// pre-scrubbing pass alone here so shorter pass substrings cannot break
	// longest-first redaction of longer secrets.
	client, err := fleetssh.NewClient(fleetssh.ClientConfig{
		HostKeyPolicy:  hkPolicy,
		DefaultKeyPath: tf.keyFile,
		Passphrase:     pass,
		UseAgent:       tf.useAgent,
		DialTimeout:    dialTimeout,
		TraceFunc:      traceFn,
		OutputLineSink: streamSink,
	})
	if err != nil {
		return nil, pass, 2, err
	}
	return client, pass, 0, nil
}

// resolvePassphrase resolves an optional SSH private-key passphrase from
// --key-passphrase-file, FLEET_SSH_PASSPHRASE_FILE, or FLEET_SSH_PASSPHRASE.
//
// # Parameters
//
//   - ctx: Context passed to LocalSecretProvider.Resolve.
//   - tf: Parsed targetFlags carrying passphraseFile.
//   - stdin: Input reader for optional "-" stdin passphrase ingestion.
//
// # Returns
//
// Resolved security.Secret (zero Secret when no passphrase source is set), or
// a secret-free validation error.
//
// # Example
//
//	pass, err := resolvePassphrase(ctx, tf, os.Stdin)
//	_, _ = pass, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_trust.go:119 (direct call)
//   - cmd/fleet/flags.go:668 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func resolvePassphrase(ctx context.Context, tf targetFlags, stdin io.Reader) (security.Secret, error) {
	if strings.TrimSpace(tf.passphraseFile) == "" &&
		os.Getenv("FLEET_SSH_PASSPHRASE_FILE") == "" &&
		os.Getenv("FLEET_SSH_PASSPHRASE") == "" {
		return security.Secret{}, nil
	}
	provider := security.NewLocalSecretProvider(stdin)
	sec, err := provider.Resolve(ctx, security.SecretRequest{
		Name:       "ssh-key-passphrase",
		FilePath:   tf.passphraseFile,
		EnvName:    "FLEET_SSH_PASSPHRASE",
		AllowStdin: true,
	})
	if err != nil {
		return security.Secret{}, fmt.Errorf("resolve SSH key passphrase: %w", err)
	}
	return sec, nil
}

// withOptionalTimeout derives a timeout child context when d > 0, or a
// cancellable child context when d <= 0.
//
// # Parameters
//
//   - parent: Root context.
//   - d: Optional positive overall timeout.
//
// # Returns
//
// Derived context and mandatory cancel function.
//
// # Example
//
//	c, cancel := withOptionalTimeout(ctx, time.Minute)
//	defer cancel()
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_copy.go:118 (direct call)
//   - cmd/fleet/cmd_ping.go:80 (direct call)
//   - cmd/fleet/cmd_run.go:147 (direct call)
//   - cmd/fleet/cmd_trust.go:109 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func withOptionalTimeout(parent context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if d > 0 {
		return context.WithTimeout(parent, d)
	}
	return context.WithCancel(parent)
}

type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

// newSyncWriter wraps w in a mutex-synchronized io.Writer so concurrent
// trace and stream callbacks sharing an underlying writer cannot race. If w
// is already a *syncWriter, it is returned unchanged so callers share the lock.
//
// # Parameters
//
//   - w: Underlying destination io.Writer, or nil.
//
// # Returns
//
// A *syncWriter serializing Write calls, or nil when w is nil.
//
// # Example
//
//	safeErr := newSyncWriter(os.Stderr)
//	_, _ = safeErr.Write([]byte("ok\n"))
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_run.go:144 (direct call)
//   - cmd/fleet/cmd_run.go:324 (direct call)
//   - cmd/fleet/flags.go:932 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func newSyncWriter(w io.Writer) *syncWriter {
	if w == nil {
		return nil
	}
	if sw, ok := w.(*syncWriter); ok {
		return sw
	}
	return &syncWriter{w: w}
}

// Write serializes p to the wrapped io.Writer under s.mu.
//
// # Parameters
//
//   - p: Byte slice to write.
//
// # Returns
//
// Number of bytes written and any underlying write error.
//
// # Example
//
//	n, err := newSyncWriter(os.Stderr).Write([]byte("line\n"))
//	_, _ = n, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - No statically resolvable in-repo references found in the stated scope.
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (s *syncWriter) Write(p []byte) (int, error) {
	if s == nil || s.w == nil {
		return len(p), nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

// redactSecretValues scrubs every non-zero secret from text in longest-first
// order so shorter secrets that are prefixes/substrings of longer secrets
// cannot leave unredacted fragments behind.
//
// # Parameters
//
//   - text: Input string to sanitize.
//   - secrets: Optional dynamic secret pointers whose values must be redacted.
//
// # Returns
//
// Sanitized string with all non-zero secret occurrences replaced by
// security.Placeholder.
//
// # Example
//
//	s1 := security.NewSecret("tok")
//	s2 := security.NewSecret("tok-longer")
//	fmt.Println(redactSecretValues("auth=tok-longer", &s1, &s2)) // auth=[REDACTED]
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_run.go:326 (direct call)
//   - cmd/fleet/flags.go:934 (direct call)
//   - cmd/fleet/main_test.go:1656 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func redactSecretValues(text string, secrets ...*security.Secret) string {
	if text == "" || len(secrets) == 0 {
		return text
	}
	raws := make([]string, 0, len(secrets))
	for _, sp := range secrets {
		if sp != nil && !sp.IsZero() {
			raws = append(raws, sp.Reveal())
		}
	}
	if len(raws) == 0 {
		return text
	}
	slices.SortFunc(raws, func(a, b string) int {
		return len(b) - len(a)
	})
	for _, raw := range raws {
		if raw != "" {
			text = strings.ReplaceAll(text, raw, security.Placeholder)
		}
	}
	return text
}

// newTraceWriter returns a mutex-synchronized trace callback when --verbose or
// --debug is enabled, scrubbing any registered secret values longest-first
// before writing to stderr.
//
// # Parameters
//
//   - tf: Parsed targetFlags controlling verbose/debug activation.
//   - stderr: Destination io.Writer for trace lines.
//   - secrets: Optional dynamic secret pointers whose values must be redacted.
//
// # Returns
//
// Thread-safe trace callback, or nil when neither --verbose nor --debug is set.
//
// # Example
//
//	traceFn := newTraceWriter(tf, os.Stderr, &glToken)
//	_ = traceFn
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_copy.go:116 (direct call)
//   - cmd/fleet/cmd_list.go:99 (direct call)
//   - cmd/fleet/cmd_list.go:330 (direct call)
//   - cmd/fleet/cmd_ping.go:78 (direct call)
//   - cmd/fleet/cmd_run.go:145 (direct call)
//   - cmd/fleet/cmd_trust.go:107 (direct call)
//   - cmd/fleet/main_test.go:1662 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func newTraceWriter(tf targetFlags, stderr io.Writer, secrets ...*security.Secret) func(string) {
	if (!tf.verbose && !tf.debug) || stderr == nil {
		return nil
	}
	safeStderr := newSyncWriter(stderr)
	return func(line string) {
		line = redactSecretValues(line, secrets...)
		_, _ = fmt.Fprintln(safeStderr, line)
	}
}

type auditLogWriter struct {
	mu     sync.Mutex
	path   string
	file   *os.File
	buf    *bufio.Writer
	closed bool
	err    error
}

// newAuditLogWriter opens or creates a regular 0600 JSONL audit log file at
// rawPath, rejecting symlinks and non-regular files via os.Lstat and f.Stat.
//
// # Parameters
//
//   - rawPath: Expanded or blank path from --audit-log. Empty returns (nil, nil).
//
// # Returns
//
// Initialized *auditLogWriter whose Close method must be checked, or an error
// wrapping security.ErrNotRegular or OS errors.
//
// # Example
//
//	aw, err := newAuditLogWriter("/tmp/fleet-audit.jsonl")
//	if err != nil {
//	    return err
//	}
//	defer aw.Close()
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_copy.go:128 (direct call)
//   - cmd/fleet/cmd_ping.go:90 (direct call)
//   - cmd/fleet/cmd_run.go:167 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func newAuditLogWriter(rawPath string) (*auditLogWriter, error) {
	cleanPath := strings.TrimSpace(rawPath)
	if cleanPath == "" {
		return nil, nil
	}

	lstatInfo, lstatErr := os.Lstat(cleanPath)
	if lstatErr == nil {
		if lstatInfo.Mode()&os.ModeSymlink != 0 || !lstatInfo.Mode().IsRegular() {
			return nil, fmt.Errorf("audit log %q must be a regular file (symlinks rejected): %w", cleanPath, security.ErrNotRegular)
		}
	} else if !errors.Is(lstatErr, os.ErrNotExist) {
		return nil, fmt.Errorf("stat audit log %q: %w", cleanPath, lstatErr)
	}

	if err := os.MkdirAll(filepath.Dir(cleanPath), 0o700); err != nil {
		return nil, fmt.Errorf("create audit log directory for %q: %w", cleanPath, err)
	}

	f, err := os.OpenFile(cleanPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open audit log %q: %w", cleanPath, err)
	}
	fi, statErr := f.Stat()
	if statErr != nil {
		_ = f.Close()
		return nil, fmt.Errorf("stat open audit log %q: %w", cleanPath, statErr)
	}
	if !fi.Mode().IsRegular() || (lstatErr == nil && !os.SameFile(lstatInfo, fi)) {
		_ = f.Close()
		return nil, fmt.Errorf("audit log %q changed or is not a regular file: %w", cleanPath, security.ErrNotRegular)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("chmod audit log %q: %w", cleanPath, err)
	}

	return &auditLogWriter{
		path: cleanPath,
		file: f,
		buf:  bufio.NewWriter(f),
	}, nil
}

// RecordEvent serializes ev as a single-line JSONL record (without secret
// payloads) and appends it under w.mu. Safe for concurrent calls from workers.
//
// # Parameters
//
//   - ev: Past-tense execution.DomainEvent emitted by Dispatcher or CopyDispatcher.
//
// # Returns
//
// None. Any write error is captured and surfaced by Close.
//
// # Example
//
//	aw.RecordEvent(ev)
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_copy.go:135 (function value)
//   - cmd/fleet/cmd_copy.go:135 (method value)
//   - cmd/fleet/cmd_ping.go:97 (function value)
//   - cmd/fleet/cmd_ping.go:97 (method value)
//   - cmd/fleet/cmd_run.go:174 (function value)
//   - cmd/fleet/cmd_run.go:174 (method value)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (w *auditLogWriter) RecordEvent(ev execution.DomainEvent) {
	if w == nil {
		return
	}
	data, err := json.Marshal(ev)
	if err != nil {
		w.mu.Lock()
		if w.err == nil {
			w.err = fmt.Errorf("marshal audit event %s: %w", ev.Kind, err)
		}
		w.mu.Unlock()
		return
	}
	data = append(data, '\n')

	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || w.err != nil {
		return
	}
	if _, err := w.buf.Write(data); err != nil {
		w.err = fmt.Errorf("write audit log %q: %w", w.path, err)
	}
}

// Close flushes buffered JSONL bytes, syncs the file descriptor to disk, and
// closes the underlying file, returning all joined errors. Idempotent.
//
// # Parameters
//
// None. Operates under w.mu.
//
// # Returns
//
// nil when buffered writes, Flush, Sync, and Close all succeed, or a joined error.
//
// # Example
//
//	if err := aw.Close(); err != nil {
//	    return err
//	}
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_copy.go:150 (direct call)
//   - cmd/fleet/cmd_copy.go:160 (direct call)
//   - cmd/fleet/cmd_copy.go:180 (direct call)
//   - cmd/fleet/cmd_ping.go:103 (direct call)
//   - cmd/fleet/cmd_ping.go:110 (direct call)
//   - cmd/fleet/cmd_ping.go:125 (direct call)
//   - cmd/fleet/cmd_run.go:187 (direct call)
//   - cmd/fleet/cmd_run.go:196 (direct call)
//   - cmd/fleet/cmd_run.go:215 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (w *auditLogWriter) Close() error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true

	var flushErr, syncErr, closeErr error
	if w.buf != nil {
		if err := w.buf.Flush(); err != nil {
			flushErr = fmt.Errorf("flush audit log %q: %w", w.path, err)
		}
	}
	if w.file != nil {
		if err := w.file.Sync(); err != nil {
			syncErr = fmt.Errorf("sync audit log %q: %w", w.path, err)
		}
		if err := w.file.Close(); err != nil {
			closeErr = fmt.Errorf("close audit log %q: %w", w.path, err)
		}
	}
	return errors.Join(w.err, flushErr, syncErr, closeErr)
}

type preloadedSource struct {
	fleet inventory.Fleet
}

// Load returns the already-resolved inventory.Fleet without re-invoking
// external inventory commands.
//
// # Parameters
//
//   - ctx: Cancellation context checked before returning.
//
// # Returns
//
// Preloaded inventory.Fleet or ctx.Err().
//
// # Example
//
//	fl, err := (preloadedSource{fleet: resolved}).Load(ctx)
//	_, _ = fl, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - No statically resolvable in-repo references found in the stated scope.
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (s preloadedSource) Load(ctx context.Context) (inventory.Fleet, error) {
	if err := ctx.Err(); err != nil {
		return inventory.Fleet{}, err
	}
	return s.fleet, nil
}

type profileHostSource struct {
	name               string
	fallbackUser       string
	fallbackPort       uint16
	fallbackKey        string
	fallbackKnownHosts string
	fallbackJump       string
}

// Load reads ~/.ssh/.fleet.<name> live and converts it into a validated Fleet.
//
// # Parameters
//
//   - ctx: Cancellation context checked before disk I/O.
//
// # Returns
//
// Validated inventory.Fleet or profile/OS error.
//
// # Example
//
//	fl, err := (profileHostSource{name: "prod", fallbackUser: "fleetop"}).Load(ctx)
//	_, _ = fl, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - No statically resolvable in-repo references found in the stated scope.
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (s profileHostSource) Load(ctx context.Context) (inventory.Fleet, error) {
	if err := ctx.Err(); err != nil {
		return inventory.Fleet{}, err
	}
	p, err := inventory.LoadProfile(s.name)
	if err != nil {
		return inventory.Fleet{}, err
	}
	return p.ToFleet(s.fallbackUser, s.fallbackPort, s.fallbackKey, s.fallbackKnownHosts, s.fallbackJump)
}

type discoveryHostSource struct {
	rootDir     string
	provider    string
	defaultUser string
	defaultPort uint16
	keyFile     string
	knownHosts  string
	jumpHost    string
}

// Load scans an IaC workspace via discovery.Discover and converts reachable
// hosts into a validated Fleet.
//
// # Parameters
//
//   - ctx: Context controlling directory walk and cancellation.
//
// # Returns
//
// Validated inventory.Fleet or discovery/inventory error.
//
// # Example
//
//	fl, err := (discoveryHostSource{rootDir: ".", defaultUser: "ubuntu"}).Load(ctx)
//	_, _ = fl, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - No statically resolvable in-repo references found in the stated scope.
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (s discoveryHostSource) Load(ctx context.Context) (inventory.Fleet, error) {
	rep, err := discovery.Discover(ctx, s.rootDir, discovery.DiscoverOptions{
		Provider:       s.provider,
		DefaultUser:    s.defaultUser,
		DefaultPort:    s.defaultPort,
		KeyFile:        s.keyFile,
		KnownHostsFile: s.knownHosts,
		JumpHost:       s.jumpHost,
	})
	if err != nil {
		return inventory.Fleet{}, err
	}
	return rep.ToFleet(s.defaultUser, s.defaultPort, s.keyFile, s.knownHosts, s.jumpHost)
}

type dryRunExecutor struct{}

// Exec returns a dry-run HostResult placeholder without opening SSH connections.
//
// # Parameters
//
//   - ctx: Unused context.
//   - host: Target host.
//   - spec: Validated CommandSpec.
//
// # Returns
//
// execution.HostResult with HostStatusDryRun.
//
// # Example
//
//	_ = (dryRunExecutor{}).Exec(ctx, host, spec)
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - No statically resolvable in-repo references found in the stated scope.
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (dryRunExecutor) Exec(_ context.Context, host inventory.Host, _ execution.CommandSpec) execution.HostResult {
	return execution.HostResult{
		HostID:   host.ID(),
		Address:  host.Endpoint().Address(),
		Username: host.Username().String(),
		Status:   execution.HostStatusDryRun,
	}
}

// Ping returns a dry-run HostResult placeholder for dry-run wiring completeness.
//
// # Parameters
//
//   - ctx: Unused context.
//   - host: Target host.
//
// # Returns
//
// execution.HostResult with HostStatusDryRun.
//
// # Example
//
//	_ = (dryRunExecutor{}).Ping(ctx, host)
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - No statically resolvable in-repo references found in the stated scope.
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (dryRunExecutor) Ping(_ context.Context, host inventory.Host) execution.HostResult {
	return execution.HostResult{
		HostID:   host.ID(),
		Address:  host.Endpoint().Address(),
		Username: host.Username().String(),
		Status:   execution.HostStatusDryRun,
	}
}

type dryRunCopier struct{}

// CopyFile returns a dry-run CopyResult placeholder without opening SFTP sessions.
//
// # Parameters
//
//   - ctx: Unused context.
//   - host: Target host.
//   - spec: Validated CopySpec.
//
// # Returns
//
// execution.CopyResult with HostStatusDryRun.
//
// # Example
//
//	_ = (dryRunCopier{}).CopyFile(ctx, host, spec)
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - No statically resolvable in-repo references found in the stated scope.
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (dryRunCopier) CopyFile(_ context.Context, host inventory.Host, spec execution.CopySpec) execution.CopyResult {
	return execution.CopyResult{
		HostID:     host.ID(),
		Address:    host.Endpoint().Address(),
		Username:   host.Username().String(),
		RemotePath: spec.RemotePath(),
		Status:     execution.HostStatusDryRun,
	}
}
