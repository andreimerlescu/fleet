// Package discovery implements pure Go standard-library, zero-index IaC
// workspace discovery across Terraform, Chef, Ansible, and CloudFormation.
// It inspects workspace files directly on every call without creating any
// database, cache, or hidden index files on disk.
package discovery

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/andreimerlescu/fleet/internal/inventory"
	"github.com/andreimerlescu/fleet/internal/security"
)

const (
	// maxWalkDepth caps directory recursion relative to the workspace root.
	maxWalkDepth = 8
	// maxFilesScanned caps the total number of regular files inspected per run.
	maxFilesScanned = 2000
	// maxFileBytes caps each inspected workspace file read via io.LimitReader.
	maxFileBytes int64 = 4 << 20 // 4 MiB
	// maxCommandOutputBytes caps stdout/stderr captured from optional --live CLIs.
	maxCommandOutputBytes int64 = 4 << 20 // 4 MiB
	// maxWarnings caps accumulated workspace warnings to prevent unbounded growth.
	maxWarnings = 200
)

// Sentinel errors returned by Discover, WorkspaceReport.ToFleet, and --live
// provider command invocations.
var (
	ErrInvalidWorkspace    = errors.New("invalid discovery workspace")
	ErrUnsupportedProvider = errors.New("unsupported IaC provider")
	ErrNoReachableHosts    = errors.New("no reachable SSH hosts discovered")
	ErrLiveCommandFailed   = errors.New("live provider command failed")
)

// Readiness describes whether a discovered host is only declared in IaC,
// provisioned with a reachable network endpoint, ready for SSH, or requires
// configuration management bootstrap before SSH can succeed.
type Readiness string

const (
	// ReadinessDeclared marks a compute resource declared in IaC without a provisioned endpoint.
	ReadinessDeclared Readiness = "declared"
	// ReadinessProvisioned marks a host with a provisioned network address awaiting SSH trust/config.
	ReadinessProvisioned Readiness = "provisioned"
	// ReadinessSSHReady marks a host with a network address and SSH connection details.
	ReadinessSSHReady Readiness = "ssh-ready"
	// ReadinessBootstrapRequired marks a host needing configuration convergence before SSH is available.
	ReadinessBootstrapRequired Readiness = "bootstrap-required"
)

// DiscoveredHost describes a single compute target or declared infrastructure
// host extracted from an IaC workspace.
type DiscoveredHost struct {
	Name       string            `json:"name"`
	Address    string            `json:"address,omitempty"`
	Port       uint16            `json:"port,omitempty"`
	User       string            `json:"user,omitempty"`
	KeyFile    string            `json:"key_file,omitempty"`
	JumpHost   string            `json:"jump_host,omitempty"`
	Groups     []string          `json:"groups,omitempty"`
	Tags       map[string]string `json:"tags,omitempty"`
	Provider   string            `json:"provider"`
	SourceFile string            `json:"source_file"`
	Readiness  Readiness         `json:"readiness"`
	NextAction string            `json:"next_action"`
}

// WorkspaceReport summarizes every provider detected and every host discovered
// during a single offline or --live Discover run.
type WorkspaceReport struct {
	RootDir   string           `json:"root_dir"`
	Providers []string         `json:"providers,omitempty"`
	Live      bool             `json:"live"`
	Hosts     []DiscoveredHost `json:"hosts,omitempty"`
	Warnings  []string         `json:"warnings,omitempty"`
}

// DiscoverOptions configures offline and optional --live workspace discovery.
type DiscoverOptions struct {
	Provider       string
	Live           bool
	DefaultUser    string
	DefaultPort    uint16
	KeyFile        string
	KnownHostsFile string
	JumpHost       string
	TerraformBin   string
	KnifeBin       string
	AWSBin         string
}

var hostIDInvalidCharPattern = regexp.MustCompile(`[^A-Za-z0-9._:@\[\]-]+`)

// Discover scans rootDir without writing any cache or index files and returns
// a deterministic WorkspaceReport across enabled IaC providers.
//
// # Parameters
//
//   - ctx: Controls cancellation and subprocess timeouts. Must be non-nil.
//   - rootDir: Workspace root directory (optionally prefixed with "~/").
//   - opts: Provider filter, --live flag, SSH fallback defaults, and optional
//     provider binary overrides for terraform, knife, and aws.
//
// # Returns
//
// A deterministic WorkspaceReport listing detected providers, discovered hosts,
// and non-fatal parse/limit warnings, or an error wrapping ErrInvalidWorkspace,
// ErrUnsupportedProvider, security.ErrInvalidPath, security.ErrMissingBinary,
// ErrLiveCommandFailed, or ctx.Err().
//
// # Example
//
//	rep, err := Discover(context.Background(), "./deploy/terraform/docker-cluster", DiscoverOptions{
//	    Provider:    "terraform",
//	    DefaultUser: "ubuntu",
//	})
//	if err != nil {
//	    return err
//	}
//	fmt.Println(len(rep.Hosts))
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_list.go:396 (direct call)
//   - cmd/fleet/flags.go:1243 (direct call)
//   - internal/infra/discovery/discovery_test.go:69 (direct call)
//   - internal/infra/discovery/discovery_test.go:120 (direct call)
//   - internal/infra/discovery/discovery_test.go:163 (direct call)
//   - internal/infra/discovery/discovery_test.go:233 (direct call)
//   - internal/infra/discovery/discovery_test.go:278 (direct call)
//   - internal/infra/discovery/discovery_test.go:355 (direct call)
//   - internal/infra/discovery/discovery_test.go:471 (direct call)
//   - internal/infra/discovery/discovery_test.go:514 (direct call)
//   - internal/infra/discovery/discovery_test.go:586 (direct call)
//   - internal/infra/discovery/discovery_test.go:607 (direct call)
//   - internal/infra/discovery/discovery_test.go:618 (direct call)
//   - internal/infra/discovery/discovery_test.go:621 (direct call)
//   - internal/infra/discovery/discovery_test.go:624 (direct call)
//   - internal/infra/discovery/discovery_test.go:629 (direct call)
//   - internal/infra/discovery/discovery_test.go:667 (direct call)
//   - internal/infra/discovery/discovery_test.go:678 (direct call)
//   - internal/infra/discovery/discovery_test.go:686 (direct call)
//   - internal/infra/discovery/discovery_test.go:742 (direct call)
//   - internal/infra/discovery/discovery_test.go:789 (direct call)
//   - internal/infra/discovery/discovery_test.go:1076 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func Discover(ctx context.Context, rootDir string, opts DiscoverOptions) (WorkspaceReport, error) {
	if ctx == nil {
		return WorkspaceReport{}, fmt.Errorf("discover workspace: nil context: %w", ErrInvalidWorkspace)
	}
	if err := ctx.Err(); err != nil {
		return WorkspaceReport{}, fmt.Errorf("discover workspace: %w", err)
	}

	expandedRoot, err := security.ExpandHomePath(rootDir)
	if err != nil {
		return WorkspaceReport{}, fmt.Errorf("discover root %q: %w: %w", rootDir, ErrInvalidWorkspace, err)
	}
	if expandedRoot == "" {
		return WorkspaceReport{}, fmt.Errorf("discover root is empty: %w", ErrInvalidWorkspace)
	}

	absRoot, err := filepath.Abs(expandedRoot)
	if err != nil {
		return WorkspaceReport{}, fmt.Errorf("resolve workspace root %q: %w: %w", expandedRoot, ErrInvalidWorkspace, err)
	}
	fi, err := os.Stat(absRoot)
	if err != nil || !fi.IsDir() {
		return WorkspaceReport{}, fmt.Errorf("workspace root %q is not a readable directory: %w", absRoot, ErrInvalidWorkspace)
	}

	normalizedOpts, err := normalizeDiscoverOptions(opts)
	if err != nil {
		return WorkspaceReport{}, err
	}

	enabledProviders, err := selectProviders(normalizedOpts.Provider)
	if err != nil {
		return WorkspaceReport{}, err
	}

	files, walkWarnings, err := walkWorkspace(ctx, absRoot)
	if err != nil {
		return WorkspaceReport{}, err
	}

	report := WorkspaceReport{
		RootDir:  absRoot,
		Live:     normalizedOpts.Live,
		Warnings: walkWarnings,
	}

	detected := make(map[string]bool, 4)

	if enabledProviders["terraform"] {
		tfRes, err := scanTerraform(ctx, absRoot, files, normalizedOpts)
		if err != nil {
			return WorkspaceReport{}, err
		}
		if tfRes.detected {
			detected["terraform"] = true
		}
		report.Hosts = append(report.Hosts, tfRes.hosts...)
		report.appendWarnings(tfRes.warnings...)
	}

	if enabledProviders["chef"] {
		chefRes, err := scanChef(ctx, absRoot, files, normalizedOpts)
		if err != nil {
			return WorkspaceReport{}, err
		}
		if chefRes.detected {
			detected["chef"] = true
		}
		report.Hosts = append(report.Hosts, chefRes.hosts...)
		report.appendWarnings(chefRes.warnings...)
	}

	if enabledProviders["ansible"] {
		ansRes := scanAnsible(ctx, absRoot, files, normalizedOpts)
		if ansRes.detected {
			detected["ansible"] = true
		}
		report.Hosts = append(report.Hosts, ansRes.hosts...)
		report.appendWarnings(ansRes.warnings...)
	}

	if enabledProviders["cloudformation"] {
		cfnRes, err := scanCloudFormation(ctx, absRoot, files, normalizedOpts)
		if err != nil {
			return WorkspaceReport{}, err
		}
		if cfnRes.detected {
			detected["cloudformation"] = true
		}
		report.Hosts = append(report.Hosts, cfnRes.hosts...)
		report.appendWarnings(cfnRes.warnings...)
	}

	for _, name := range []string{"terraform", "chef", "ansible", "cloudformation"} {
		if detected[name] {
			report.Providers = append(report.Providers, name)
		}
	}

	// Sort discovered hosts deterministically so repeated offline scans emit
	// stable output independent of map iteration or directory entry ordering.
	slices.SortFunc(report.Hosts, func(a, b DiscoveredHost) int {
		if c := cmp.Compare(a.Provider, b.Provider); c != 0 {
			return c
		}
		if c := cmp.Compare(a.SourceFile, b.SourceFile); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		return cmp.Compare(a.Address, b.Address)
	})

	return report, nil
}

// ToFleet translates reachable hosts (ReadinessProvisioned or ReadinessSSHReady
// with a non-empty Address) into an immutable inventory.Fleet. Hosts that are
// only declared or require bootstrap are excluded; if none remain, ToFleet
// returns an error wrapping ErrNoReachableHosts with a concrete next-step hint.
//
// # Parameters
//
//   - defaultUser: Fallback SSH username when a host lacks an explicit User.
//   - defaultPort: Fallback SSH TCP port when a host lacks Port (0 -> 22).
//   - keyFile: Fallback private key path (supports leading "~/").
//   - knownHosts: Fallback OpenSSH known_hosts path (supports leading "~/").
//   - jumpHost: Fallback ProxyJump specification ("[user@]host[:port]").
//
// # Returns
//
// A validated inventory.Fleet, or an error wrapping ErrNoReachableHosts,
// security.ErrInvalidPath, or inventory validation errors.
//
// # Example
//
//	rep, err := Discover(context.Background(), "./ansible-env", DiscoverOptions{Provider: "ansible"})
//	if err != nil {
//	    return err
//	}
//	fl, err := rep.ToFleet("fleetop", 22, "~/.ssh/id_ed25519", "~/.ssh/known_hosts", "")
//	_, _ = fl, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/flags.go:1254 (direct call)
//   - internal/infra/discovery/discovery_test.go:90 (direct call)
//   - internal/infra/discovery/discovery_test.go:153 (direct call)
//   - internal/infra/discovery/discovery_test.go:268 (direct call)
//   - internal/infra/discovery/discovery_test.go:391 (direct call)
//   - internal/infra/discovery/discovery_test.go:835 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (r WorkspaceReport) ToFleet(defaultUser string, defaultPort uint16, keyFile, knownHosts, jumpHost string) (inventory.Fleet, error) {
	expandedKey, err := security.ExpandHomePath(keyFile)
	if err != nil {
		return inventory.Fleet{}, fmt.Errorf("expand default key path %q: %w", keyFile, err)
	}
	expandedKH, err := security.ExpandHomePath(knownHosts)
	if err != nil {
		return inventory.Fleet{}, fmt.Errorf("expand known_hosts path %q: %w", knownHosts, err)
	}

	if defaultPort == 0 {
		defaultPort = inventory.DefaultSSHPort
	}

	var reachable []DiscoveredHost
	var hasBootstrap, hasDeclared bool
	for _, h := range r.Hosts {
		switch h.Readiness {
		case ReadinessBootstrapRequired:
			hasBootstrap = true
		case ReadinessDeclared:
			hasDeclared = true
		case ReadinessProvisioned, ReadinessSSHReady:
			if strings.TrimSpace(h.Address) != "" {
				reachable = append(reachable, h)
			} else {
				hasDeclared = true
			}
		}
	}

	if len(reachable) == 0 {
		switch {
		case hasBootstrap && hasDeclared:
			return inventory.Fleet{}, fmt.Errorf("no provisioned or ssh-ready hosts with addresses in %q (converge Chef/bootstrap hosts and apply declared resources, then run fleet trust): %w", r.RootDir, ErrNoReachableHosts)
		case hasBootstrap:
			return inventory.Fleet{}, fmt.Errorf("no provisioned or ssh-ready hosts with addresses in %q (converge Chef to install/configure sshd, then run fleet trust): %w", r.RootDir, ErrNoReachableHosts)
		case hasDeclared:
			return inventory.Fleet{}, fmt.Errorf("no provisioned or ssh-ready hosts with addresses in %q (only declared IaC resources found; apply/provision infrastructure or run with --live): %w", r.RootDir, ErrNoReachableHosts)
		default:
			return inventory.Fleet{}, fmt.Errorf("no reachable SSH hosts found in %q (verify IaC inventory files or supply --hosts): %w", r.RootDir, ErrNoReachableHosts)
		}
	}

	hosts := make([]inventory.Host, 0, len(reachable))
	usedIDs := make(map[string]int, len(reachable))
	for _, dh := range reachable {
		port := dh.Port
		if port == 0 {
			port = defaultPort
		}
		ep, err := inventory.ParseEndpoint(dh.Address, port)
		if err != nil {
			return inventory.Fleet{}, fmt.Errorf("host %q (%s) address %q: %w", dh.Name, dh.Provider, dh.Address, err)
		}

		userStr := firstNonEmpty(dh.User, defaultUser)
		user, err := inventory.ParseUsername(userStr)
		if err != nil {
			return inventory.Fleet{}, fmt.Errorf("host %q (%s) user %q: %w", dh.Name, dh.Provider, userStr, err)
		}

		hostKeyExpanded, err := security.ExpandHomePath(dh.KeyFile)
		if err != nil {
			return inventory.Fleet{}, fmt.Errorf("host %q (%s) key path %q: %w", dh.Name, dh.Provider, dh.KeyFile, err)
		}
		resolvedKey := firstNonEmpty(hostKeyExpanded, expandedKey)

		jumpRaw := firstNonEmpty(dh.JumpHost, jumpHost)
		jh, err := inventory.ParseJumpHost(jumpRaw, port)
		if err != nil {
			return inventory.Fleet{}, fmt.Errorf("host %q (%s) jump host %q: %w", dh.Name, dh.Provider, jumpRaw, err)
		}

		id := sanitizeHostID(dh.Name, ep.Address())
		if count := usedIDs[id]; count > 0 {
			id = fmt.Sprintf("%s-%d", id, count+1)
		}
		usedIDs[id]++

		h, err := inventory.NewHost(inventory.HostSpec{
			ID:             id,
			Endpoint:       ep,
			Username:       user,
			Groups:         dh.Groups,
			Tags:           dh.Tags,
			KeyPath:        resolvedKey,
			KnownHostsPath: expandedKH,
			JumpHost:       jh,
		})
		if err != nil {
			return inventory.Fleet{}, fmt.Errorf("construct host %q: %w", dh.Name, err)
		}
		hosts = append(hosts, h)
	}

	fleetName := filepath.Base(filepath.Clean(r.RootDir))
	if fleetName == "" || fleetName == "." || fleetName == string(filepath.Separator) {
		fleetName = "discovered"
	}
	return inventory.NewFleet(fleetName, hosts)
}

type providerScanResult struct {
	detected bool
	hosts    []DiscoveredHost
	warnings []string
}

// appendWarnings appends warnings up to maxWarnings so hostile workspaces cannot
// cause unbounded memory growth in WorkspaceReport.
//
// # Parameters
//
//   - msgs: Diagnostic warning messages to attach.
//
// # Returns
//
// None. Mutates the receiver WorkspaceReport.
//
// # Example
//
//	var r WorkspaceReport
//	r.appendWarnings("skipped malformed json")
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/discover.go:221 (direct call)
//   - internal/infra/discovery/discover.go:233 (direct call)
//   - internal/infra/discovery/discover.go:242 (direct call)
//   - internal/infra/discovery/discover.go:254 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (r *WorkspaceReport) appendWarnings(msgs ...string) {
	for _, m := range msgs {
		if m == "" {
			continue
		}
		if len(r.Warnings) >= maxWarnings {
			return
		}
		r.Warnings = append(r.Warnings, m)
	}
}

// normalizeDiscoverOptions expands "~/" paths on KeyFile and KnownHostsFile and
// trims option strings prior to scanning.
//
// # Parameters
//
//   - opts: Caller-supplied DiscoverOptions.
//
// # Returns
//
// Normalized DiscoverOptions, or security.ErrInvalidPath when path expansion fails.
//
// # Example
//
//	clean, err := normalizeDiscoverOptions(DiscoverOptions{KeyFile: "~/.ssh/id_ed25519"})
//	_, _ = clean, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/discover.go:189 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func normalizeDiscoverOptions(opts DiscoverOptions) (DiscoverOptions, error) {
	keyExpanded, err := security.ExpandHomePath(opts.KeyFile)
	if err != nil {
		return DiscoverOptions{}, fmt.Errorf("expand key file %q: %w", opts.KeyFile, err)
	}
	khExpanded, err := security.ExpandHomePath(opts.KnownHostsFile)
	if err != nil {
		return DiscoverOptions{}, fmt.Errorf("expand known_hosts file %q: %w", opts.KnownHostsFile, err)
	}
	opts.Provider = strings.ToLower(strings.TrimSpace(opts.Provider))
	opts.DefaultUser = strings.TrimSpace(opts.DefaultUser)
	opts.KeyFile = keyExpanded
	opts.KnownHostsFile = khExpanded
	opts.JumpHost = strings.TrimSpace(opts.JumpHost)
	opts.TerraformBin = strings.TrimSpace(opts.TerraformBin)
	opts.KnifeBin = strings.TrimSpace(opts.KnifeBin)
	opts.AWSBin = strings.TrimSpace(opts.AWSBin)
	return opts, nil
}

// selectProviders resolves opts.Provider into a set of active provider names.
// Empty or "all" enables all four built-in providers.
//
// # Parameters
//
//   - provider: Normalized lowercase provider filter.
//
// # Returns
//
// Map of enabled provider keys, or ErrUnsupportedProvider on unknown names.
//
// # Example
//
//	enabled, err := selectProviders("terraform")
//	_, _ = enabled, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/discover.go:194 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func selectProviders(provider string) (map[string]bool, error) {
	switch provider {
	case "", "all":
		return map[string]bool{
			"terraform":      true,
			"chef":           true,
			"ansible":        true,
			"cloudformation": true,
		}, nil
	case "terraform", "chef", "ansible", "cloudformation":
		return map[string]bool{provider: true}, nil
	default:
		return nil, fmt.Errorf("provider %q: %w", provider, ErrUnsupportedProvider)
	}
}

// walkWorkspace traverses absRoot up to maxWalkDepth and maxFilesScanned,
// skipping .git, node_modules, vendor, .terraform/providers, and non-regular
// entries without writing anything to disk.
//
// # Parameters
//
//   - ctx: Context checked on each directory entry to honor cancellation.
//   - absRoot: Verified absolute workspace root directory.
//
// # Returns
//
// Sorted workspace-relative slash paths of regular files, bounded warnings, or
// ctx.Err() / filesystem error.
//
// # Example
//
//	files, warnings, err := walkWorkspace(context.Background(), "/tmp/ws")
//	_, _, _ = files, warnings, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/discover.go:199 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func walkWorkspace(ctx context.Context, absRoot string) ([]string, []string, error) {
	// Resolve symlinks only on the workspace root itself so symlinked workspace
	// roots (such as temp dirs or mounted workdirs) traverse normally while
	// symlinks inside the workspace continue to be skipped.
	walkRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return nil, nil, fmt.Errorf("resolve workspace root %q: %w", absRoot, err)
	}

	var files []string
	var warnings []string
	scanned := 0
	depthWarned := false

	err = filepath.WalkDir(walkRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if walkErr != nil {
			if len(warnings) < maxWarnings {
				warnings = append(warnings, fmt.Sprintf("walk %q: %v", path, walkErr))
			}
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		rel, err := filepath.Rel(walkRoot, path)
		if err != nil {
			return nil
		}
		if rel == "." {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		depth := strings.Count(relSlash, "/") + 1

		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "node_modules" || name == "vendor" ||
				relSlash == ".terraform/providers" || strings.HasSuffix(relSlash, "/.terraform/providers") {
				return filepath.SkipDir
			}
			if depth > maxWalkDepth {
				if !depthWarned && len(warnings) < maxWarnings {
					warnings = append(warnings, fmt.Sprintf("skipped directories deeper than maxWalkDepth (%d), first at %q", maxWalkDepth, relSlash))
					depthWarned = true
				}
				return filepath.SkipDir
			}
			return nil
		}

		if depth > maxWalkDepth+1 {
			return nil
		}

		// Skip symlinks, sockets, and special files so discovery only reads regular files.
		if !d.Type().IsRegular() {
			return nil
		}

		scanned++
		if scanned > maxFilesScanned {
			if len(warnings) < maxWarnings {
				warnings = append(warnings, fmt.Sprintf("stopped workspace scan at maxFilesScanned (%d)", maxFilesScanned))
			}
			return filepath.SkipAll
		}
		files = append(files, relSlash)
		return nil
	})
	if err != nil {
		return nil, warnings, fmt.Errorf("walk workspace %q: %w", absRoot, err)
	}

	slices.Sort(files)
	return files, warnings, nil
}

// readBoundedFile opens relSlash under absRoot, verifies via f.Stat() that it
// is a regular file, and reads up to maxFileBytes using io.LimitReader.
//
// # Parameters
//
//   - absRoot: Absolute workspace root directory.
//   - relSlash: Slash-normalized relative file path produced by walkWorkspace.
//
// # Returns
//
// File bytes (nil if oversized), true if the file exceeded maxFileBytes, and
// any open/stat/read error.
//
// # Example
//
//	data, tooLarge, err := readBoundedFile("/tmp/ws", "main.tf")
//	_, _, _ = data, tooLarge, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/ansible.go:103 (direct call)
//   - internal/infra/discovery/ansible.go:147 (direct call)
//   - internal/infra/discovery/ansible.go:168 (direct call)
//   - internal/infra/discovery/ansible.go:786 (direct call)
//   - internal/infra/discovery/chef.go:127 (direct call)
//   - internal/infra/discovery/chef.go:174 (direct call)
//   - internal/infra/discovery/chef.go:200 (direct call)
//   - internal/infra/discovery/chef.go:225 (direct call)
//   - internal/infra/discovery/cloudformation.go:119 (direct call)
//   - internal/infra/discovery/cloudformation.go:145 (direct call)
//   - internal/infra/discovery/cloudformation.go:173 (direct call)
//   - internal/infra/discovery/terraform.go:139 (direct call)
//   - internal/infra/discovery/terraform.go:179 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func readBoundedFile(absRoot, relSlash string) ([]byte, bool, error) {
	fullPath := filepath.Join(absRoot, filepath.FromSlash(relSlash))
	f, err := os.Open(fullPath)
	if err != nil {
		return nil, false, err
	}
	defer f.Close() // Read-only handle; close error does not alter read bytes.

	fi, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	if !fi.Mode().IsRegular() {
		return nil, false, fmt.Errorf("%q is not a regular file", relSlash)
	}

	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > maxFileBytes {
		return nil, true, nil
	}
	return data, false, nil
}

// resolveBinary locates binOverride (or defaultName when empty) via
// exec.LookPath and wraps missing binaries in security.ErrMissingBinary.
//
// # Parameters
//
//   - binOverride: Optional caller-provided executable name or path.
//   - defaultName: Canonical provider CLI binary name ("terraform", "knife", "aws").
//
// # Returns
//
// Resolved executable path, or an error wrapping security.ErrInvalidPath or
// security.ErrMissingBinary.
//
// # Example
//
//	bin, err := resolveBinary("", "terraform")
//	_, _ = bin, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/chef.go:283 (direct call)
//   - internal/infra/discovery/cloudformation.go:263 (direct call)
//   - internal/infra/discovery/terraform.go:205 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func resolveBinary(binOverride, defaultName string) (string, error) {
	name := strings.TrimSpace(binOverride)
	if name == "" {
		name = defaultName
	}
	if strings.ContainsRune(name, '\x00') {
		return "", fmt.Errorf("binary path %q contains NUL byte: %w", name, security.ErrInvalidPath)
	}
	resolved, err := exec.LookPath(name)
	if err != nil {
		return "", fmt.Errorf("required binary %q not available: %w: %w", name, security.ErrMissingBinary, err)
	}
	return resolved, nil
}

// buildMinimalEnv constructs a minimal allowlisted subprocess environment
// containing only PATH, HOME, optional locale defaults (LANG, LC_ALL), and
// explicit caller-supplied key=value pairs so ambient credentials never leak.
//
// # Parameters
//
//   - extra: Optional explicit "KEY=VALUE" entries needed by the provider CLI.
//
// # Returns
//
// Slice of environment variable assignments suitable for exec.Cmd.Env.
//
// # Example
//
//	env := buildMinimalEnv("TF_IN_AUTOMATION=1")
//	_ = env
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/discover.go:840 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func buildMinimalEnv(extra ...string) []string {
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.Getenv("HOME"),
	}
	if v := os.Getenv("LANG"); v != "" {
		env = append(env, "LANG="+v)
	}
	if v := os.Getenv("LC_ALL"); v != "" {
		env = append(env, "LC_ALL="+v)
	}
	for _, entry := range extra {
		if strings.ContainsRune(entry, '\x00') {
			continue
		}
		if k, _, ok := strings.Cut(entry, "="); ok && k != "" {
			env = append(env, entry)
		}
	}
	return env
}

// runLiveCommand executes an allowlisted provider CLI binary with discrete
// arguments, buildMinimalEnv, bounded stdout/stderr, and a bounded WaitDelay.
//
// # Parameters
//
//   - ctx: Controls command timeout and cancellation. Must be non-nil.
//   - dir: Working directory for the subprocess.
//   - bin: Resolved executable path returned by resolveBinary.
//   - extraEnv: Explicit non-secret KEY=VALUE pairs passed to buildMinimalEnv.
//   - args: Discrete CLI arguments (never routed through a shell).
//
// # Returns
//
// Captured stdout bytes on zero exit, or an error wrapping ErrLiveCommandFailed
// or ctx.Err() on failure.
//
// # Example
//
//	out, err := runLiveCommand(ctx, dir, bin, []string{"TF_IN_AUTOMATION=1"}, "-chdir="+dir, "output", "-json")
//	_, _ = out, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/chef.go:297 (direct call)
//   - internal/infra/discovery/cloudformation.go:267 (direct call)
//   - internal/infra/discovery/terraform.go:221 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func runLiveCommand(ctx context.Context, dir, bin string, extraEnv []string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = dir
	cmd.Env = buildMinimalEnv(extraEnv...)
	cmd.WaitDelay = 2 * time.Second

	var stdout, stderr limitedBytesBuffer
	stdout.limit = maxCommandOutputBytes
	stderr.limit = maxCommandOutputBytes
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("%s %s: %w", filepath.Base(bin), strings.Join(args, " "), ctxErr)
		}
		errMsg := strings.TrimSpace(stderr.buf.String())
		if errMsg != "" {
			return nil, fmt.Errorf("%s %s: %w: %s", filepath.Base(bin), strings.Join(args, " "), ErrLiveCommandFailed, errMsg)
		}
		return nil, fmt.Errorf("%s %s: %w: %w", filepath.Base(bin), strings.Join(args, " "), ErrLiveCommandFailed, err)
	}
	return stdout.buf.Bytes(), nil
}

type limitedBytesBuffer struct {
	limit int64
	buf   bytes.Buffer
}

// Write appends up to limit bytes so hostile subprocess output cannot exhaust memory.
//
// # Parameters
//
//   - p: Byte chunk written by exec.Cmd stdout/stderr pipes.
//
// # Returns
//
// Always returns len(p), nil to satisfy io.Writer without breaking pipe writes.
//
// # Example
//
//	var b limitedBytesBuffer
//	b.limit = 1024
//	_, _ = b.Write([]byte("ok"))
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - No statically resolvable in-repo references found in the stated scope.
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (b *limitedBytesBuffer) Write(p []byte) (int, error) {
	rem := b.limit - int64(b.buf.Len())
	if rem <= 0 {
		return len(p), nil
	}
	if int64(len(p)) > rem {
		_, _ = b.buf.Write(p[:rem])
		return len(p), nil
	}
	_, _ = b.buf.Write(p)
	return len(p), nil
}

// firstNonEmpty returns the first trimmed non-empty string in values.
//
// # Parameters
//
//   - values: Candidate strings checked in priority order.
//
// # Returns
//
// First non-empty trimmed string, or "" if all values are blank.
//
// # Example
//
//	user := firstNonEmpty("", "ubuntu")
//	_ = user
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/ansible.go:242 (direct call)
//   - internal/infra/discovery/ansible.go:251 (direct call)
//   - internal/infra/discovery/ansible.go:258 (direct call)
//   - internal/infra/discovery/ansible.go:269 (direct call)
//   - internal/infra/discovery/chef.go:192 (direct call)
//   - internal/infra/discovery/chef.go:214 (direct call)
//   - internal/infra/discovery/chef.go:240 (direct call)
//   - internal/infra/discovery/chef.go:242 (direct call)
//   - internal/infra/discovery/chef.go:305 (direct call)
//   - internal/infra/discovery/chef.go:309 (direct call)
//   - internal/infra/discovery/chef.go:358 (direct call)
//   - internal/infra/discovery/chef.go:370 (direct call)
//   - internal/infra/discovery/chef.go:384 (direct call)
//   - internal/infra/discovery/chef.go:576 (direct call)
//   - internal/infra/discovery/cloudformation.go:368 (direct call)
//   - internal/infra/discovery/discover.go:376 (direct call)
//   - internal/infra/discovery/discover.go:386 (direct call)
//   - internal/infra/discovery/discover.go:388 (direct call)
//   - internal/infra/discovery/terraform.go:246 (direct call)
//   - internal/infra/discovery/terraform.go:251 (direct call)
//   - internal/infra/discovery/terraform.go:944 (direct call)
//   - internal/infra/discovery/terraform.go:949 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

// sanitizeHostID converts raw into a valid inventory.Host identifier matching
// inventory's hostIDPattern, falling back to fallback when raw contains no
// usable identifier characters.
//
// # Parameters
//
//   - raw: Discovered host or resource name.
//   - fallback: Validated Endpoint.Address() string used when raw is empty or invalid.
//
// # Returns
//
// Sanitized host ID string at most 128 bytes long.
//
// # Example
//
//	id := sanitizeHostID("aws_instance.web[0]", "10.0.0.1:22")
//	_ = id
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/discover.go:394 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func sanitizeHostID(raw, fallback string) string {
	cleaned := hostIDInvalidCharPattern.ReplaceAllString(strings.TrimSpace(raw), "-")
	cleaned = strings.TrimLeft(cleaned, "._:@-]")
	if cleaned == "" {
		cleaned = fallback
	}
	if len(cleaned) > 128 {
		cleaned = cleaned[:128]
	}
	return cleaned
}

// classifyHostReadiness computes Readiness and a concrete NextAction from
// whether address, user, keyFile, and knownHostsFile are populated.
//
// # Parameters
//
//   - address: Resolved IP address or hostname.
//   - user: Resolved SSH username.
//   - keyFile: Resolved SSH private key path.
//   - knownHostsFile: Configured known_hosts path from DiscoverOptions.
//
// # Returns
//
// ReadinessSSHReady or ReadinessProvisioned along with an actionable NextAction
// hint (or ReadinessDeclared when address is blank).
//
// # Example
//
//	r, next := classifyHostReadiness("10.0.0.1", "ubuntu", "~/.ssh/id_ed25519", "~/.ssh/known_hosts")
//	_, _ = r, next
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/ansible.go:301 (direct call)
//   - internal/infra/discovery/chef.go:534 (direct call)
//   - internal/infra/discovery/cloudformation.go:305 (direct call)
//   - internal/infra/discovery/cloudformation.go:358 (direct call)
//   - internal/infra/discovery/terraform.go:255 (direct call)
//   - internal/infra/discovery/terraform.go:967 (direct call)
//   - internal/infra/discovery/terraform.go:1008 (direct call)
//   - internal/infra/discovery/terraform.go:1085 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func classifyHostReadiness(address, user, keyFile, knownHostsFile string) (Readiness, string) {
	if strings.TrimSpace(address) == "" {
		return ReadinessDeclared, "provision infrastructure and run fleet trust"
	}
	if strings.TrimSpace(user) != "" && strings.TrimSpace(keyFile) != "" {
		if strings.TrimSpace(knownHostsFile) != "" {
			return ReadinessSSHReady, "run fleet ping"
		}
		return ReadinessSSHReady, "run fleet trust to verify host key, then run fleet ping"
	}
	return ReadinessProvisioned, "supply SSH user/key and run fleet trust"
}

// cloneTags returns a shallow copy of src, or nil if src is empty.
//
// # Parameters
//
//   - src: Optional tag map.
//
// # Returns
//
// New map[string]string copy or nil.
//
// # Example
//
//	t := cloneTags(map[string]string{"env": "prod"})
//	_ = t
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/cloudformation.go:203 (direct call)
//   - internal/infra/discovery/terraform.go:257 (direct call)
//   - internal/infra/discovery/terraform.go:951 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func cloneTags(src map[string]string) map[string]string {
	if len(src) == 0 {
		return nil
	}
	out := make(map[string]string, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}
