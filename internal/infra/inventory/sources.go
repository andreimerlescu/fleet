// Package inventory implements Infrastructure Anti-Corruption Layer (ACL)
// adapters that translate external fleet inventory sources (declarative YAML,
// inline CSV strings, and Terraform JSON outputs) into validated
// internal/inventory.Fleet aggregates.
package inventory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	domain "github.com/andreimerlescu/fleet/internal/inventory"
	"github.com/andreimerlescu/fleet/internal/security"
	"github.com/andreimerlescu/fleet/internal/strictyaml"
)

const (
	// maxInventoryFileBytes caps declarative YAML fleet files read from disk.
	maxInventoryFileBytes int64 = 1 << 20 // 1 MiB
	// maxTerraformOutputBytes caps stdout/stderr captured from terraform output.
	maxTerraformOutputBytes int64 = 1 << 20 // 1 MiB
)

// Sentinel errors returned by inventory adapters.
var (
	ErrInvalidInventory = errors.New("invalid inventory specification")
	ErrTerraformFailed  = errors.New("terraform output command failed")
)

var tfOutputVarPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]{0,63}$`)

// YAMLSource loads a Fleet from a strict declarative YAML inventory file.
// Unknown fields are rejected so typos or accidental inline secrets fail closed.
type YAMLSource struct {
	Path              string
	DefaultUser       string
	DefaultPort       uint16
	DefaultKeyPath    string
	DefaultKnownHosts string
}

type fleetYAML struct {
	Name     string
	Defaults defaultsYAML
	Hosts    []hostEntryYAML
}

type defaultsYAML struct {
	User           string
	Port           uint16
	KeyFile        string
	KnownHostsFile string
	JumpHost       string
}

type hostEntryYAML struct {
	ID             string
	Address        string
	User           string
	Port           uint16
	Groups         []string
	Tags           map[string]string
	KeyFile        string
	KnownHostsFile string
	JumpHost       string
}

// Load reads and strictly decodes s.Path into an immutable domain.Fleet.
//
// # Parameters
//
//   - ctx: Controls cancellation before file I/O. Must be non-nil.
//
// # Returns
//
// A validated domain.Fleet, or an error wrapping ErrInvalidInventory,
// domain validation sentinels, or OS I/O errors.
//
// # Example
//
//	src := YAMLSource{Path: "deploy/fleet.example.yaml"}
//	fl, err := src.Load(ctx)
//	_, _ = fl, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/inventory/sources_test.go:275 (direct call)
//   - internal/infra/inventory/sources_test.go:295 (direct call)
//   - internal/infra/inventory/sources_test.go:302 (direct call)
//   - internal/infra/inventory/sources_test.go:375 (direct call)
//   - internal/infra/inventory/sources_test.go:432 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (s YAMLSource) Load(ctx context.Context) (domain.Fleet, error) {
	if ctx == nil {
		return domain.Fleet{}, fmt.Errorf("load yaml inventory: nil context: %w", ErrInvalidInventory)
	}
	if err := ctx.Err(); err != nil {
		return domain.Fleet{}, fmt.Errorf("load yaml inventory: %w", err)
	}
	if strings.TrimSpace(s.Path) == "" {
		return domain.Fleet{}, fmt.Errorf("yaml inventory path is empty: %w", ErrInvalidInventory)
	}

	f, err := os.Open(s.Path)
	if err != nil {
		return domain.Fleet{}, fmt.Errorf("open yaml inventory %q: %w", s.Path, err)
	}
	defer f.Close() // Read-only handle; close error does not alter read contents.

	fi, err := f.Stat()
	if err != nil {
		return domain.Fleet{}, fmt.Errorf("stat yaml inventory %q: %w", s.Path, err)
	}
	// Reject directories, FIFOs, and device files before reading into memory.
	if !fi.Mode().IsRegular() {
		return domain.Fleet{}, fmt.Errorf("yaml inventory %q is not a regular file: %w", s.Path, ErrInvalidInventory)
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxInventoryFileBytes+1))
	if err != nil {
		return domain.Fleet{}, fmt.Errorf("read yaml inventory %q: %w", s.Path, err)
	}
	if int64(len(raw)) > maxInventoryFileBytes {
		return domain.Fleet{}, fmt.Errorf("yaml inventory %q exceeds %d bytes: %w", s.Path, maxInventoryFileBytes, ErrInvalidInventory)
	}

	return ParseYAMLBytes(raw, s.DefaultUser, s.DefaultPort, s.DefaultKeyPath, s.DefaultKnownHosts)
}

// ParseYAMLBytes decodes raw YAML inventory bytes with strictyaml and
// strictyaml.RejectUnknownKeys into a validated domain.Fleet, expanding "~/"
// key and known_hosts paths and parsing optional ProxyJump specifications.
//
// # Parameters
//
//   - raw: UTF-8 YAML document bytes.
//   - fallbackUser: Username applied when neither host nor YAML defaults specify one.
//   - fallbackPort: TCP port applied when neither host nor YAML defaults specify one.
//   - fallbackKeyPath: Key path applied when neither host nor YAML defaults specify one.
//   - fallbackKnownHosts: known_hosts path applied when neither host nor YAML defaults specify one.
//
// # Returns
//
// A validated domain.Fleet, or an error wrapping ErrInvalidInventory,
// security.ErrInvalidPath, or domain validation errors.
//
// # Example
//
//	fl, err := ParseYAMLBytes(data, "fleetop", 22, "", "")
//	_, _ = fl, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/inventory/sources.go:139 (direct call)
//   - internal/infra/inventory/sources_test.go:447 (direct call)
//   - internal/infra/inventory/sources_test.go:493 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func ParseYAMLBytes(raw []byte, fallbackUser string, fallbackPort uint16, fallbackKeyPath, fallbackKnownHosts string) (domain.Fleet, error) {
	doc, err := decodeYAMLInventory(raw)
	if err != nil {
		return domain.Fleet{}, err
	}

	defaultUser := firstNonEmpty(doc.Defaults.User, fallbackUser)
	defaultPort := doc.Defaults.Port
	if defaultPort == 0 {
		defaultPort = fallbackPort
	}
	if defaultPort == 0 {
		defaultPort = domain.DefaultSSHPort
	}

	// Expand defaults once up front so invalid "~user" paths fail closed even
	// if per-host overrides replace them, and shared defaults avoid repeated OS lookups.
	defaultKey, err := security.ExpandHomePath(firstNonEmpty(doc.Defaults.KeyFile, fallbackKeyPath))
	if err != nil {
		return domain.Fleet{}, fmt.Errorf("yaml defaults key_file: %w", err)
	}
	defaultKH, err := security.ExpandHomePath(firstNonEmpty(doc.Defaults.KnownHostsFile, fallbackKnownHosts))
	if err != nil {
		return domain.Fleet{}, fmt.Errorf("yaml defaults known_hosts_file: %w", err)
	}
	defaultJump := strings.TrimSpace(doc.Defaults.JumpHost)

	hosts := make([]domain.Host, 0, len(doc.Hosts))
	for i, entry := range doc.Hosts {
		port := entry.Port
		if port == 0 {
			port = defaultPort
		}
		ep, err := domain.ParseEndpoint(entry.Address, port)
		if err != nil {
			return domain.Fleet{}, fmt.Errorf("yaml host #%d address: %w", i+1, err)
		}
		userStr := firstNonEmpty(entry.User, defaultUser)
		user, err := domain.ParseUsername(userStr)
		if err != nil {
			return domain.Fleet{}, fmt.Errorf("yaml host #%d user: %w", i+1, err)
		}

		keyPath := defaultKey
		if trimmedKey := strings.TrimSpace(entry.KeyFile); trimmedKey != "" {
			keyPath, err = security.ExpandHomePath(trimmedKey)
			if err != nil {
				return domain.Fleet{}, fmt.Errorf("yaml host #%d key_file: %w", i+1, err)
			}
		}
		khPath := defaultKH
		if trimmedKH := strings.TrimSpace(entry.KnownHostsFile); trimmedKH != "" {
			khPath, err = security.ExpandHomePath(trimmedKH)
			if err != nil {
				return domain.Fleet{}, fmt.Errorf("yaml host #%d known_hosts_file: %w", i+1, err)
			}
		}

		jumpStr := firstNonEmpty(entry.JumpHost, defaultJump)
		jh, err := domain.ParseJumpHost(jumpStr, defaultPort)
		if err != nil {
			return domain.Fleet{}, fmt.Errorf("yaml host #%d jump: %w", i+1, err)
		}

		h, err := domain.NewHost(domain.HostSpec{
			ID:             entry.ID,
			Endpoint:       ep,
			Username:       user,
			Groups:         entry.Groups,
			Tags:           entry.Tags,
			KeyPath:        keyPath,
			KnownHostsPath: khPath,
			JumpHost:       jh,
		})
		if err != nil {
			return domain.Fleet{}, fmt.Errorf("yaml host #%d: %w", i+1, err)
		}
		hosts = append(hosts, h)
	}
	return domain.NewFleet(doc.Name, hosts)
}

// decodeYAMLInventory parses raw bytes with strictyaml and validates the exact
// allowed fleet inventory schema, failing closed on unknown keys, duplicate
// keys, tabs, anchors, aliases, tags, and type mismatches.
//
// # Parameters
//
//   - raw: UTF-8 YAML document bytes.
//
// # Returns
//
// Decoded fleetYAML struct, or zero fleetYAML and an error wrapping
// ErrInvalidInventory.
//
// # Example
//
//	doc, err := decodeYAMLInventory([]byte("name: prod\nhosts:\n  - address: 127.0.0.1:22\n"))
//	_, _ = doc, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/inventory/sources.go:174 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func decodeYAMLInventory(raw []byte) (fleetYAML, error) {
	root, err := strictyaml.Parse(raw)
	if err != nil {
		return fleetYAML{}, fmt.Errorf("decode yaml inventory: %w: %w", ErrInvalidInventory, err)
	}
	if err := strictyaml.RejectUnknownKeys(root, "name", "defaults", "hosts"); err != nil {
		return fleetYAML{}, fmt.Errorf("decode yaml inventory: %w: %w", ErrInvalidInventory, err)
	}
	if root == nil || root.Kind == strictyaml.KindNull {
		return fleetYAML{}, nil
	}

	var doc fleetYAML
	doc.Name, err = yamlOptionalString(root, "name")
	if err != nil {
		return fleetYAML{}, err
	}

	if defNode, ok := root.Map["defaults"]; ok && defNode != nil && defNode.Kind != strictyaml.KindNull {
		if err := strictyaml.RejectUnknownKeys(defNode, "user", "port", "key_file", "known_hosts_file", "jump"); err != nil {
			return fleetYAML{}, fmt.Errorf("decode yaml inventory defaults: %w: %w", ErrInvalidInventory, err)
		}
		if doc.Defaults.User, err = yamlOptionalString(defNode, "user"); err != nil {
			return fleetYAML{}, err
		}
		if doc.Defaults.Port, err = yamlOptionalUint16(defNode, "port"); err != nil {
			return fleetYAML{}, err
		}
		if doc.Defaults.KeyFile, err = yamlOptionalString(defNode, "key_file"); err != nil {
			return fleetYAML{}, err
		}
		if doc.Defaults.KnownHostsFile, err = yamlOptionalString(defNode, "known_hosts_file"); err != nil {
			return fleetYAML{}, err
		}
		if doc.Defaults.JumpHost, err = yamlOptionalString(defNode, "jump"); err != nil {
			return fleetYAML{}, err
		}
	}

	if hostsNode, ok := root.Map["hosts"]; ok && hostsNode != nil && hostsNode.Kind != strictyaml.KindNull {
		if hostsNode.Kind != strictyaml.KindSeq {
			return fleetYAML{}, fmt.Errorf("line %d: key \"hosts\" expected sequence, got %s: %w", hostsNode.Line, hostsNode.Kind, ErrInvalidInventory)
		}
		doc.Hosts = make([]hostEntryYAML, 0, len(hostsNode.Seq))
		for i, item := range hostsNode.Seq {
			if item == nil || item.Kind != strictyaml.KindMap {
				line := hostsNode.Line
				kind := strictyaml.KindNull
				if item != nil {
					line = item.Line
					kind = item.Kind
				}
				return fleetYAML{}, fmt.Errorf("line %d: yaml host #%d expected mapping, got %s: %w", line, i+1, kind, ErrInvalidInventory)
			}
			if err := strictyaml.RejectUnknownKeys(item, "id", "address", "user", "port", "groups", "tags", "key_file", "known_hosts_file", "jump"); err != nil {
				return fleetYAML{}, fmt.Errorf("decode yaml inventory host #%d: %w: %w", i+1, ErrInvalidInventory, err)
			}

			var entry hostEntryYAML
			if entry.ID, err = yamlOptionalString(item, "id"); err != nil {
				return fleetYAML{}, err
			}
			if entry.Address, err = yamlOptionalString(item, "address"); err != nil {
				return fleetYAML{}, err
			}
			if entry.User, err = yamlOptionalString(item, "user"); err != nil {
				return fleetYAML{}, err
			}
			if entry.Port, err = yamlOptionalUint16(item, "port"); err != nil {
				return fleetYAML{}, err
			}
			if gNode, ok := item.Map["groups"]; ok && gNode != nil && gNode.Kind != strictyaml.KindNull {
				groups, gErr := gNode.StringSlice()
				if gErr != nil {
					return fleetYAML{}, fmt.Errorf("yaml host #%d groups: %w: %w", i+1, ErrInvalidInventory, gErr)
				}
				entry.Groups = groups
			}
			if tNode, ok := item.Map["tags"]; ok && tNode != nil && tNode.Kind != strictyaml.KindNull {
				tags, tErr := tNode.StringMap()
				if tErr != nil {
					return fleetYAML{}, fmt.Errorf("yaml host #%d tags: %w: %w", i+1, ErrInvalidInventory, tErr)
				}
				entry.Tags = tags
			}
			if entry.KeyFile, err = yamlOptionalString(item, "key_file"); err != nil {
				return fleetYAML{}, err
			}
			if entry.KnownHostsFile, err = yamlOptionalString(item, "known_hosts_file"); err != nil {
				return fleetYAML{}, err
			}
			if entry.JumpHost, err = yamlOptionalString(item, "jump"); err != nil {
				return fleetYAML{}, err
			}
			doc.Hosts = append(doc.Hosts, entry)
		}
	}

	return doc, nil
}

// yamlOptionalString extracts an optional scalar string field from parent[key].
// Missing or KindNull keys return ("", nil); non-scalar values fail closed.
//
// # Parameters
//
//   - parent: Mapping *strictyaml.Node containing key.
//   - key: Mapping key name to read.
//
// # Returns
//
// Extracted scalar string (or "" when absent/null), or an error wrapping
// ErrInvalidInventory.
//
// # Example
//
//	name, err := yamlOptionalString(root, "name")
//	_, _ = name, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/inventory/sources.go:293 (direct call)
//   - internal/infra/inventory/sources.go:302 (direct call)
//   - internal/infra/inventory/sources.go:308 (direct call)
//   - internal/infra/inventory/sources.go:311 (direct call)
//   - internal/infra/inventory/sources.go:314 (direct call)
//   - internal/infra/inventory/sources.go:339 (direct call)
//   - internal/infra/inventory/sources.go:342 (direct call)
//   - internal/infra/inventory/sources.go:345 (direct call)
//   - internal/infra/inventory/sources.go:365 (direct call)
//   - internal/infra/inventory/sources.go:368 (direct call)
//   - internal/infra/inventory/sources.go:371 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func yamlOptionalString(parent *strictyaml.Node, key string) (string, error) {
	child, ok := parent.Map[key]
	if !ok || child == nil || child.Kind == strictyaml.KindNull {
		return "", nil
	}
	s, ok := child.String()
	if !ok {
		return "", fmt.Errorf("line %d: key %q expected scalar, got %s: %w", child.Line, key, child.Kind, ErrInvalidInventory)
	}
	return s, nil
}

// yamlOptionalUint16 extracts an optional uint16 scalar field from parent[key].
// Missing or KindNull keys return (0, nil); invalid or non-scalar values fail closed.
//
// # Parameters
//
//   - parent: Mapping *strictyaml.Node containing key.
//   - key: Mapping key name to read.
//
// # Returns
//
// Parsed uint16 value (or 0 when absent/null), or an error wrapping
// ErrInvalidInventory.
//
// # Example
//
//	port, err := yamlOptionalUint16(defaultsNode, "port")
//	_, _ = port, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/inventory/sources.go:305 (direct call)
//   - internal/infra/inventory/sources.go:348 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func yamlOptionalUint16(parent *strictyaml.Node, key string) (uint16, error) {
	child, ok := parent.Map[key]
	if !ok || child == nil || child.Kind == strictyaml.KindNull {
		return 0, nil
	}
	v, err := child.Uint16()
	if err != nil {
		return 0, fmt.Errorf("key %q: %w: %w", key, ErrInvalidInventory, err)
	}
	return v, nil
}

// CSVSource parses a comma-separated list of target host specifications
// ("host", "host:port", "user@host:port", "[::1]:2222") into a domain.Fleet.
type CSVSource struct {
	FleetName      string
	RawCSV         string
	DefaultUser    string
	DefaultPort    uint16
	KeyPath        string
	KnownHostsPath string
}

// Load parses s.RawCSV into a validated domain.Fleet, expanding "~/" in
// s.KeyPath and s.KnownHostsPath via security.ExpandHomePath.
//
// # Parameters
//
//   - ctx: Controls cancellation prior to parsing. Must be non-nil.
//
// # Returns
//
// A validated domain.Fleet, or an error wrapping ErrInvalidInventory,
// security.ErrInvalidPath, or domain validation errors.
//
// # Example
//
//	src := CSVSource{RawCSV: "127.0.0.1:2201,127.0.0.1:2202", DefaultUser: "fleetop"}
//	fl, err := src.Load(ctx)
//	_, _ = fl, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/inventory/sources_test.go:465 (direct call)
//   - internal/infra/inventory/sources_test.go:503 (direct call)
//   - internal/infra/inventory/sources_test.go:544 (direct call)
//   - internal/infra/inventory/sources_test.go:559 (direct call)
//   - internal/infra/inventory/sources_test.go:900 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (s CSVSource) Load(ctx context.Context) (domain.Fleet, error) {
	if ctx == nil {
		return domain.Fleet{}, fmt.Errorf("load csv inventory: nil context: %w", ErrInvalidInventory)
	}
	if err := ctx.Err(); err != nil {
		return domain.Fleet{}, fmt.Errorf("load csv inventory: %w", err)
	}
	trimmed := strings.TrimSpace(s.RawCSV)
	if trimmed == "" {
		return domain.Fleet{}, domain.ErrEmptyFleet
	}

	keyPath, err := security.ExpandHomePath(s.KeyPath)
	if err != nil {
		return domain.Fleet{}, fmt.Errorf("csv inventory key path: %w", err)
	}
	khPath, err := security.ExpandHomePath(s.KnownHostsPath)
	if err != nil {
		return domain.Fleet{}, fmt.Errorf("csv inventory known_hosts path: %w", err)
	}

	parts := strings.Split(trimmed, ",")
	hosts := make([]domain.Host, 0, len(parts))
	for i, part := range parts {
		token := strings.TrimSpace(part)
		if token == "" {
			continue
		}
		userStr := s.DefaultUser
		addrStr := token
		if at := strings.LastIndex(token, "@"); at >= 0 {
			userStr = token[:at]
			addrStr = token[at+1:]
		}
		ep, err := domain.ParseEndpoint(addrStr, s.DefaultPort)
		if err != nil {
			return domain.Fleet{}, fmt.Errorf("csv target #%d (%q): %w", i+1, token, err)
		}
		user, err := domain.ParseUsername(userStr)
		if err != nil {
			return domain.Fleet{}, fmt.Errorf("csv target #%d user (%q): %w", i+1, token, err)
		}
		h, err := domain.NewHost(domain.HostSpec{
			ID:             ep.Address(),
			Endpoint:       ep,
			Username:       user,
			KeyPath:        keyPath,
			KnownHostsPath: khPath,
		})
		if err != nil {
			return domain.Fleet{}, fmt.Errorf("csv target #%d: %w", i+1, err)
		}
		hosts = append(hosts, h)
	}

	name := s.FleetName
	if name == "" {
		name = "inline-csv"
	}
	return domain.NewFleet(name, hosts)
}

// TerraformSource loads target hosts from a Terraform module's JSON output
// variable ("public_ips" list or "public_ip" string). When GitLabAPI is set,
// GitLab HTTP backend credentials are injected via minimal explicit child env
// using a redacting security.Secret rather than CLI argv or ambient env leakage.
type TerraformSource struct {
	Dir             string
	OutputVar       string
	DefaultUser     string
	DefaultPort     uint16
	KeyPath         string
	KnownHostsPath  string
	GitLabAPI       string
	GitLabProjectID int
	GitLabUsername  string
	GitLabToken     security.Secret
	Binary          string
}

// Load invokes `terraform -chdir=<dir> output -json <outputVar>` with a
// minimal explicit environment and translates the JSON output into a Fleet.
// Missing terraform binaries fail closed wrapping security.ErrMissingBinary,
// and KeyPath/KnownHostsPath are expanded via security.ExpandHomePath.
//
// # Parameters
//
//   - ctx: Controls subprocess timeout and cancellation. Must be non-nil.
//
// # Returns
//
// A validated domain.Fleet, or an error wrapping ErrInvalidInventory,
// security.ErrMissingBinary, security.ErrInvalidPath, ErrTerraformFailed, or
// domain validation errors.
//
// # Example
//
//	src := TerraformSource{Dir: "deploy/terraform/docker-cluster", OutputVar: "public_ips", DefaultUser: "ubuntu"}
//	fl, err := src.Load(ctx)
//	_, _ = fl, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/inventory/sources_test.go:483 (direct call)
//   - internal/infra/inventory/sources_test.go:511 (direct call)
//   - internal/infra/inventory/sources_test.go:632 (direct call)
//   - internal/infra/inventory/sources_test.go:669 (direct call)
//   - internal/infra/inventory/sources_test.go:694 (direct call)
//   - internal/infra/inventory/sources_test.go:710 (direct call)
//   - internal/infra/inventory/sources_test.go:724 (direct call)
//   - internal/infra/inventory/sources_test.go:758 (direct call)
//   - internal/infra/inventory/sources_test.go:816 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (s TerraformSource) Load(ctx context.Context) (domain.Fleet, error) {
	if ctx == nil {
		return domain.Fleet{}, fmt.Errorf("load terraform inventory: nil context: %w", ErrInvalidInventory)
	}
	if err := ctx.Err(); err != nil {
		return domain.Fleet{}, fmt.Errorf("load terraform inventory: %w", err)
	}

	dir := strings.TrimSpace(s.Dir)
	if dir == "" {
		return domain.Fleet{}, fmt.Errorf("terraform directory is empty: %w", ErrInvalidInventory)
	}
	fi, err := os.Stat(dir)
	if err != nil || !fi.IsDir() {
		return domain.Fleet{}, fmt.Errorf("terraform directory %q is not a readable directory: %w", dir, ErrInvalidInventory)
	}

	outVar := strings.TrimSpace(s.OutputVar)
	if outVar == "" {
		outVar = "public_ips"
	}
	if !tfOutputVarPattern.MatchString(outVar) {
		return domain.Fleet{}, fmt.Errorf("terraform output var %q: %w", outVar, ErrInvalidInventory)
	}

	keyPath, err := security.ExpandHomePath(s.KeyPath)
	if err != nil {
		return domain.Fleet{}, fmt.Errorf("terraform inventory key path: %w", err)
	}
	khPath, err := security.ExpandHomePath(s.KnownHostsPath)
	if err != nil {
		return domain.Fleet{}, fmt.Errorf("terraform inventory known_hosts path: %w", err)
	}

	bin := strings.TrimSpace(s.Binary)
	if bin == "" {
		bin = "terraform"
	}
	// Resolve the runtime binary up front so missing host tooling fails with
	// ErrMissingBinary rather than an opaque OS exec error.
	resolvedBin, err := exec.LookPath(bin)
	if err != nil {
		return domain.Fleet{}, fmt.Errorf("resolve terraform binary %q: %w: %w", bin, security.ErrMissingBinary, err)
	}

	// Pass arguments as a discrete slice—never through a shell—and supply only
	// minimal explicit environment variables to the subprocess.
	cmd := exec.CommandContext(ctx, resolvedBin, "-chdir="+dir, "output", "-json", outVar)
	cmd.Env = s.buildMinimalEnv(dir)
	cmd.WaitDelay = 2 * time.Second

	var stdout, stderr limitedBytesBuffer
	stdout.limit = maxTerraformOutputBytes
	stderr.limit = maxTerraformOutputBytes
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		return domain.Fleet{}, fmt.Errorf("terraform output %q in %q: %w: %s", outVar, dir, ErrTerraformFailed, strings.TrimSpace(stderr.buf.String()))
	}

	return ParseTerraformOutputJSON(filepath.Base(filepath.Clean(dir)), stdout.buf.Bytes(), s.DefaultUser, s.DefaultPort, keyPath, khPath)
}

// buildMinimalEnv constructs a clean child environment for terraform so
// unrelated ambient credentials are never leaked to the subprocess.
//
// # Parameters
//
//   - dir: Verified Terraform working directory used to derive default state name.
//
// # Returns
//
// Slice of KEY=VALUE environment entries.
//
// # Example
//
//	env := src.buildMinimalEnv("./deploy/terraform/docker-cluster")
//	_ = env
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/inventory/sources.go:670 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (s TerraformSource) buildMinimalEnv(dir string) []string {
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.Getenv("HOME"),
		"TF_IN_AUTOMATION=1",
	}
	if strings.TrimSpace(s.GitLabAPI) != "" && s.GitLabProjectID > 0 {
		stateName := filepath.Base(filepath.Clean(dir)) + "-tfstate"
		address := fmt.Sprintf("%s/projects/%d/terraform/state/%s",
			strings.TrimRight(strings.TrimSpace(s.GitLabAPI), "/"), s.GitLabProjectID, stateName)
		env = append(env,
			"TF_STATE_NAME="+stateName,
			"TF_HTTP_ADDRESS="+address,
			"TF_HTTP_LOCK_ADDRESS="+address+"/lock",
			"TF_HTTP_UNLOCK_ADDRESS="+address+"/lock",
			"TF_HTTP_LOCK_METHOD=POST",
			"TF_HTTP_UNLOCK_METHOD=DELETE",
			"TF_HTTP_RETRY_WAIT_MIN=5",
		)
		if u := strings.TrimSpace(s.GitLabUsername); u != "" {
			env = append(env, "TF_HTTP_USERNAME="+u)
		}
		if !s.GitLabToken.IsZero() {
			// Single point of use for GitLab HTTP backend secret.
			env = append(env, "TF_HTTP_PASSWORD="+s.GitLabToken.Reveal())
		}
	}
	return env
}

// ParseTerraformOutputJSON decodes either a JSON string array (e.g. public_ips)
// or a single JSON string (e.g. public_ip) into a validated domain.Fleet,
// expanding "~/" in keyPath and knownHostsPath via security.ExpandHomePath.
//
// # Parameters
//
//   - fleetName: Logical name assigned to the Fleet.
//   - raw: JSON bytes produced by `terraform output -json <var>`.
//   - defaultUser: SSH username applied to each discovered address.
//   - defaultPort: SSH port applied to each discovered address.
//   - keyPath: Optional default SSH key path.
//   - knownHostsPath: Optional default known_hosts path.
//
// # Returns
//
// A validated domain.Fleet, or an error wrapping ErrInvalidInventory,
// security.ErrInvalidPath, or domain validation errors.
//
// # Example
//
//	fl, err := ParseTerraformOutputJSON("cluster", []byte(`["10.0.0.1","10.0.0.2"]`), "ubuntu", 22, "", "")
//	_, _ = fl, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/inventory/sources.go:683 (direct call)
//   - internal/infra/inventory/sources_test.go:514 (direct call)
//   - internal/infra/inventory/sources_test.go:584 (direct call)
//   - internal/infra/inventory/sources_test.go:588 (direct call)
//   - internal/infra/inventory/sources_test.go:592 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func ParseTerraformOutputJSON(fleetName string, raw []byte, defaultUser string, defaultPort uint16, keyPath, knownHostsPath string) (domain.Fleet, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return domain.Fleet{}, domain.ErrEmptyFleet
	}

	expandedKey, err := security.ExpandHomePath(keyPath)
	if err != nil {
		return domain.Fleet{}, fmt.Errorf("terraform output key path: %w", err)
	}
	expandedKH, err := security.ExpandHomePath(knownHostsPath)
	if err != nil {
		return domain.Fleet{}, fmt.Errorf("terraform output known_hosts path: %w", err)
	}

	var addrs []string
	if err := json.Unmarshal(trimmed, &addrs); err != nil {
		var single string
		if sErr := json.Unmarshal(trimmed, &single); sErr != nil {
			return domain.Fleet{}, fmt.Errorf("decode terraform output JSON: %w: %w", ErrInvalidInventory, err)
		}
		if strings.TrimSpace(single) != "" {
			addrs = []string{single}
		}
	}
	if len(addrs) == 0 {
		return domain.Fleet{}, domain.ErrEmptyFleet
	}

	user, err := domain.ParseUsername(defaultUser)
	if err != nil {
		return domain.Fleet{}, err
	}
	hosts := make([]domain.Host, 0, len(addrs))
	for i, a := range addrs {
		ep, err := domain.ParseEndpoint(a, defaultPort)
		if err != nil {
			return domain.Fleet{}, fmt.Errorf("terraform host #%d (%q): %w", i+1, a, err)
		}
		h, err := domain.NewHost(domain.HostSpec{
			ID:             fmt.Sprintf("tf-%d", i+1),
			Endpoint:       ep,
			Username:       user,
			KeyPath:        expandedKey,
			KnownHostsPath: expandedKH,
		})
		if err != nil {
			return domain.Fleet{}, err
		}
		hosts = append(hosts, h)
	}
	return domain.NewFleet(fleetName, hosts)
}

type limitedBytesBuffer struct {
	limit int64
	buf   bytes.Buffer
}

// Write appends bytes up to limit so hostile subprocess output cannot exhaust memory.
//
// # Parameters
//
//   - p: Subprocess output chunk.
//
// # Returns
//
// len(p) and nil error per io.Writer contract.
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

// firstNonEmpty returns the first trimmed non-empty string among candidates.
//
// # Parameters
//
//   - values: Candidate strings checked in priority order.
//
// # Returns
//
// First non-blank trimmed string, or empty string if all are blank.
//
// # Example
//
//	v := firstNonEmpty("", "fallback")
//	_ = v
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/inventory/sources.go:179 (direct call)
//   - internal/infra/inventory/sources.go:190 (direct call)
//   - internal/infra/inventory/sources.go:194 (direct call)
//   - internal/infra/inventory/sources.go:210 (direct call)
//   - internal/infra/inventory/sources.go:231 (direct call)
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
