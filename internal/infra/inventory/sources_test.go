package inventory_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	infrainv "github.com/andreimerlescu/fleet/internal/infra/inventory"
	domain "github.com/andreimerlescu/fleet/internal/inventory"
	"github.com/andreimerlescu/fleet/internal/security"
	"github.com/andreimerlescu/fleet/internal/strictyaml"
)

// fakeTerraformBin holds the path to the compiled cross-platform fake
// terraform binary built once in TestMain before any tests execute.
var fakeTerraformBin string

type fakeTerraformBehavior struct {
	Stdout        string `json:"stdout"`
	Stderr        string `json:"stderr"`
	ExitCode      int    `json:"exit_code"`
	WriteEnvPath  string `json:"write_env_path,omitempty"`
	WriteArgsPath string `json:"write_args_path,omitempty"`
}

// TestMain compiles a cross-platform Go fake-terraform test double once into a
// temporary directory before executing the package test suite and removes it on exit.
//
// # Parameters
//
//   - m: Go test runner coordinator provided by `testing`.
//
// # Example
//
//	go test -race -count=1 ./internal/infra/inventory
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestMain(m *testing.M) {
	binPath, cleanup, err := buildFakeTerraformBinary()
	if err != nil {
		fmt.Fprintf(os.Stderr, "build fake terraform binary: %v\n", err)
		os.Exit(1)
	}
	fakeTerraformBin = binPath
	code := m.Run()
	cleanup()
	os.Exit(code)
}

// buildFakeTerraformBinary compiles a standalone stdlib-only Go helper binary
// in a temporary directory so TerraformSource tests run identically on POSIX
// and Windows without shell-script dependencies or global PATH mutation.
//
// # Parameters
//
// None. Uses `go build` from the active toolchain.
//
// # Returns
//
// Compiled binary path, cleanup function removing the temp directory, and any
// build error.
//
// # Example
//
//	bin, cleanup, err := buildFakeTerraformBinary()
//	if err != nil {
//	    return err
//	}
//	defer cleanup()
//	_ = bin
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/inventory/sources_test.go:53 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func buildFakeTerraformBinary() (string, func(), error) {
	tmpDir, err := os.MkdirTemp("", "fleet-fake-terraform-*")
	if err != nil {
		return "", nil, fmt.Errorf("create temp dir: %w", err)
	}
	cleanup := func() {
		_ = os.RemoveAll(tmpDir)
	}

	const fakeSrc = `package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type behavior struct {
	Stdout        string ` + "`json:\"stdout\"`" + `
	Stderr        string ` + "`json:\"stderr\"`" + `
	ExitCode      int    ` + "`json:\"exit_code\"`" + `
	WriteEnvPath  string ` + "`json:\"write_env_path,omitempty\"`" + `
	WriteArgsPath string ` + "`json:\"write_args_path,omitempty\"`" + `
}

func main() {
	var chdir string
	for i := 1; i < len(os.Args); i++ {
		arg := os.Args[i]
		if v, ok := strings.CutPrefix(arg, "-chdir="); ok {
			chdir = v
			break
		}
	}
	if chdir == "" {
		fmt.Fprintln(os.Stderr, "missing -chdir flag")
		os.Exit(2)
	}
	raw, err := os.ReadFile(filepath.Join(chdir, "fake_tf.json"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "read fake_tf.json: %v\n", err)
		os.Exit(2)
	}
	var b behavior
	if err := json.Unmarshal(raw, &b); err != nil {
		fmt.Fprintf(os.Stderr, "decode fake_tf.json: %v\n", err)
		os.Exit(2)
	}
	if b.WriteEnvPath != "" {
		envBytes, err := json.Marshal(os.Environ())
		if err != nil {
			fmt.Fprintf(os.Stderr, "marshal env: %v\n", err)
			os.Exit(2)
		}
		if err := os.WriteFile(b.WriteEnvPath, envBytes, 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "write env: %v\n", err)
			os.Exit(2)
		}
	}
	if b.WriteArgsPath != "" {
		argsBytes, err := json.Marshal(os.Args[1:])
		if err != nil {
			fmt.Fprintf(os.Stderr, "marshal args: %v\n", err)
			os.Exit(2)
		}
		if err := os.WriteFile(b.WriteArgsPath, argsBytes, 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "write args: %v\n", err)
			os.Exit(2)
		}
	}
	if b.Stdout != "" {
		_, _ = os.Stdout.WriteString(b.Stdout)
	}
	if b.Stderr != "" {
		_, _ = os.Stderr.WriteString(b.Stderr)
	}
	os.Exit(b.ExitCode)
}
`
	srcPath := filepath.Join(tmpDir, "main.go")
	if err := os.WriteFile(srcPath, []byte(fakeSrc), 0o600); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("write fake terraform source: %w", err)
	}

	binName := "terraform"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(tmpDir, binName)

	cmd := exec.Command("go", "build", "-o", binPath, srcPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		cleanup()
		return "", nil, fmt.Errorf("compile fake terraform binary: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return binPath, cleanup, nil
}

// writeFakeTerraformBehavior writes fake_tf.json into dir for the fake
// terraform binary to execute during a test.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//   - dir: Per-test Terraform working directory.
//   - b: Behavior fixture defining stdout, stderr, exit code, and capture paths.
//
// # Example
//
//	writeFakeTerraformBehavior(t, dir, fakeTerraformBehavior{Stdout: `["10.0.0.1"]`})
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/inventory/sources_test.go:476 (direct call)
//   - internal/infra/inventory/sources_test.go:623 (direct call)
//   - internal/infra/inventory/sources_test.go:660 (direct call)
//   - internal/infra/inventory/sources_test.go:682 (direct call)
//   - internal/infra/inventory/sources_test.go:797 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func writeFakeTerraformBehavior(t *testing.T, dir string, b fakeTerraformBehavior) {
	t.Helper()
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatalf("marshal fake behavior: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "fake_tf.json"), raw, 0o600); err != nil {
		t.Fatalf("write fake_tf.json: %v", err)
	}
}

// TestYAMLSource_StrictDecoding verifies valid strictyaml decoding, default and
// ProxyJump inheritance/overrides, and fail-closed rejection of unknown keys,
// duplicate keys, tabs, anchors, aliases, tags, and invalid inputs.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestYAMLSource_StrictDecoding$' ./internal/infra/inventory
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestYAMLSource_StrictDecoding(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	validPath := filepath.Join(dir, "fleet.yaml")
	validYAML := `name: local-e2e
defaults:
  user: fleetop
  port: 2222
  key_file: /tmp/id_ed25519
  known_hosts_file: /tmp/known_hosts
  jump: bastion@127.0.0.1:2209
hosts:
  - id: node-1
    address: 127.0.0.1:2201
    groups: [e2e, primary]
    tags:
      role: worker
  - id: node-2
    address: 127.0.0.1:2202
    jump: ops@10.0.0.2
    groups: [e2e]
`
	if err := os.WriteFile(validPath, []byte(validYAML), 0o600); err != nil {
		t.Fatalf("write fleet.yaml: %v", err)
	}

	fl, err := (infrainv.YAMLSource{Path: validPath}).Load(t.Context())
	if err != nil {
		t.Fatalf("Load(valid): %v", err)
	}
	if fl.Name() != "local-e2e" || fl.Len() != 2 {
		t.Fatalf("Fleet = name:%q len:%d, want local-e2e / 2", fl.Name(), fl.Len())
	}
	h0 := fl.Hosts()[0]
	if h0.Endpoint().Address() != "127.0.0.1:2201" || h0.Username().String() != "fleetop" {
		t.Errorf("unexpected host[0]: %+v", h0)
	}
	if got := h0.JumpHost().String(); got != "bastion@127.0.0.1:2209" {
		t.Errorf("host[0] JumpHost = %q, want bastion@127.0.0.1:2209", got)
	}
	h1 := fl.Hosts()[1]
	if got := h1.JumpHost().String(); got != "ops@10.0.0.2:2222" {
		t.Errorf("host[1] JumpHost = %q, want ops@10.0.0.2:2222", got)
	}

	// Reject directories rather than regular files.
	if _, err := (infrainv.YAMLSource{Path: dir}).Load(t.Context()); !errors.Is(err, infrainv.ErrInvalidInventory) {
		t.Fatalf("Load(dir) = %v, want ErrInvalidInventory", err)
	}

	// Reject cancelled context.
	cancelledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := (infrainv.YAMLSource{Path: validPath}).Load(cancelledCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Load(cancelled) = %v, want context.Canceled", err)
	}

	invalidCases := []struct {
		name     string
		content  string
		wantErrs []error
	}{
		{
			name:     "unknown key in defaults (inline secret)",
			content:  "name: bad\ndefaults:\n  password: secret-value\nhosts:\n  - address: 127.0.0.1:2201\n",
			wantErrs: []error{infrainv.ErrInvalidInventory, strictyaml.ErrInvalidYAML},
		},
		{
			name:     "unknown top-level key",
			content:  "name: bad\nextra: 1\nhosts:\n  - address: 127.0.0.1:2201\n",
			wantErrs: []error{infrainv.ErrInvalidInventory, strictyaml.ErrInvalidYAML},
		},
		{
			name:     "unknown host key",
			content:  "name: bad\nhosts:\n  - address: 127.0.0.1:2201\n    token: secret\n",
			wantErrs: []error{infrainv.ErrInvalidInventory, strictyaml.ErrInvalidYAML},
		},
		{
			name:     "duplicate top-level key",
			content:  "name: one\nname: two\nhosts:\n  - address: 127.0.0.1:2201\n",
			wantErrs: []error{infrainv.ErrInvalidInventory, strictyaml.ErrDuplicateKey},
		},
		{
			name:     "duplicate host key",
			content:  "name: dup-host-key\nhosts:\n  - address: 127.0.0.1:2201\n    address: 127.0.0.1:2202\n",
			wantErrs: []error{infrainv.ErrInvalidInventory, strictyaml.ErrDuplicateKey},
		},
		{
			name:     "tab indentation rejected",
			content:  "name: tabs\nhosts:\n\t- address: 127.0.0.1:2201\n",
			wantErrs: []error{infrainv.ErrInvalidInventory, strictyaml.ErrUnsupportedYAML},
		},
		{
			name:     "anchor and alias rejected",
			content:  "name: anchors\ndefaults: &def\n  user: fleetop\nhosts:\n  - address: 127.0.0.1:2201\n",
			wantErrs: []error{infrainv.ErrInvalidInventory, strictyaml.ErrUnsupportedYAML},
		},
		{
			name:     "alias scalar rejected",
			content:  "name: *alias\nhosts:\n  - address: 127.0.0.1:2201\n",
			wantErrs: []error{infrainv.ErrInvalidInventory, strictyaml.ErrUnsupportedYAML},
		},
		{
			name:     "explicit tag rejected",
			content:  "name: !custom bad\nhosts:\n  - address: 127.0.0.1:2201\n",
			wantErrs: []error{infrainv.ErrInvalidInventory, strictyaml.ErrUnsupportedYAML},
		},
		{
			name:     "invalid jump host rejected",
			content:  "name: bad-jump\ndefaults:\n  user: fleetop\n  jump: -bad-jump\nhosts:\n  - address: 127.0.0.1:2201\n",
			wantErrs: []error{domain.ErrInvalidEndpoint},
		},
		{
			name:     "hosts non-sequence rejected",
			content:  "name: bad-hosts\nhosts: not-a-list\n",
			wantErrs: []error{infrainv.ErrInvalidInventory},
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := filepath.Join(t.TempDir(), "fleet.yaml")
			if err := os.WriteFile(p, []byte(tc.content), 0o600); err != nil {
				t.Fatalf("write %s: %v", tc.name, err)
			}
			_, err := (infrainv.YAMLSource{Path: p}).Load(t.Context())
			for _, want := range tc.wantErrs {
				if !errors.Is(err, want) {
					t.Fatalf("Load(%s) = %v, want %v", tc.name, err, want)
				}
			}
		})
	}
}

// TestSources_ExpandHomePath verifies uniform "~/" path expansion and
// fail-closed "~user" rejection across YAMLSource, CSVSource, TerraformSource,
// and ParseTerraformOutputJSON.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestSources_ExpandHomePath$' ./internal/infra/inventory
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestSources_ExpandHomePath(t *testing.T) {
	// Sequential: mutates HOME/USERPROFILE via t.Setenv.
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	t.Setenv("USERPROFILE", fakeHome)

	wantKey := filepath.Join(fakeHome, ".ssh", "fleet_ed25519")
	wantKH := filepath.Join(fakeHome, ".ssh", "known_hosts")
	wantHostKey := filepath.Join(fakeHome, ".ssh", "host_key")

	// 1. YAMLSource expands defaults, per-host overrides, and fallback paths.
	yamlDir := t.TempDir()
	yamlPath := filepath.Join(yamlDir, "fleet.yaml")
	yamlContent := `name: home-expand
defaults:
  user: fleetop
  key_file: ~/.ssh/fleet_ed25519
  known_hosts_file: ~/.ssh/known_hosts
hosts:
  - id: n1
    address: 127.0.0.1:2201
  - id: n2
    address: 127.0.0.1:2202
    key_file: ~/.ssh/host_key
`
	if err := os.WriteFile(yamlPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatalf("write yaml: %v", err)
	}
	yamlFleet, err := (infrainv.YAMLSource{Path: yamlPath}).Load(t.Context())
	if err != nil {
		t.Fatalf("YAMLSource.Load: %v", err)
	}
	if got := yamlFleet.Hosts()[0].KeyPath(); got != wantKey {
		t.Errorf("YAML host[0] KeyPath = %q, want %q", got, wantKey)
	}
	if got := yamlFleet.Hosts()[0].KnownHostsPath(); got != wantKH {
		t.Errorf("YAML host[0] KnownHostsPath = %q, want %q", got, wantKH)
	}
	if got := yamlFleet.Hosts()[1].KeyPath(); got != wantHostKey {
		t.Errorf("YAML host[1] KeyPath = %q, want %q", got, wantHostKey)
	}

	// YAMLSource fallbacks also expand "~/".
	fallbackFleet, err := infrainv.ParseYAMLBytes(
		[]byte("name: fb\nhosts:\n  - address: 127.0.0.1:2201\n"),
		"fleetop", 22, "~/.ssh/fleet_ed25519", "~/.ssh/known_hosts",
	)
	if err != nil {
		t.Fatalf("ParseYAMLBytes(fallback ~/): %v", err)
	}
	if fallbackFleet.Hosts()[0].KeyPath() != wantKey || fallbackFleet.Hosts()[0].KnownHostsPath() != wantKH {
		t.Errorf("ParseYAMLBytes fallbacks = (%q, %q), want (%q, %q)",
			fallbackFleet.Hosts()[0].KeyPath(), fallbackFleet.Hosts()[0].KnownHostsPath(), wantKey, wantKH)
	}

	// 2. CSVSource expands "~/".
	csvFleet, err := (infrainv.CSVSource{
		RawCSV:         "127.0.0.1:2201",
		DefaultUser:    "fleetop",
		KeyPath:        "~/.ssh/fleet_ed25519",
		KnownHostsPath: "~/.ssh/known_hosts",
	}).Load(t.Context())
	if err != nil {
		t.Fatalf("CSVSource.Load: %v", err)
	}
	if csvFleet.Hosts()[0].KeyPath() != wantKey || csvFleet.Hosts()[0].KnownHostsPath() != wantKH {
		t.Errorf("CSVSource paths = (%q, %q), want (%q, %q)",
			csvFleet.Hosts()[0].KeyPath(), csvFleet.Hosts()[0].KnownHostsPath(), wantKey, wantKH)
	}

	// 3. TerraformSource and ParseTerraformOutputJSON expand "~/".
	tfDir := t.TempDir()
	writeFakeTerraformBehavior(t, tfDir, fakeTerraformBehavior{Stdout: `["10.0.0.1"]`})
	tfFleet, err := (infrainv.TerraformSource{
		Dir:            tfDir,
		DefaultUser:    "ubuntu",
		KeyPath:        "~/.ssh/fleet_ed25519",
		KnownHostsPath: "~/.ssh/known_hosts",
		Binary:         fakeTerraformBin,
	}).Load(t.Context())
	if err != nil {
		t.Fatalf("TerraformSource.Load: %v", err)
	}
	if tfFleet.Hosts()[0].KeyPath() != wantKey || tfFleet.Hosts()[0].KnownHostsPath() != wantKH {
		t.Errorf("TerraformSource paths = (%q, %q), want (%q, %q)",
			tfFleet.Hosts()[0].KeyPath(), tfFleet.Hosts()[0].KnownHostsPath(), wantKey, wantKH)
	}

	// 4. Reject "~other/" tilde user prefix across all three sources.
	if _, err := infrainv.ParseYAMLBytes(
		[]byte("name: bad\ndefaults:\n  key_file: ~other/.ssh/id\nhosts:\n  - address: 127.0.0.1:2201\n"),
		"fleetop", 22, "", "",
	); !errors.Is(err, security.ErrInvalidPath) {
		t.Errorf("ParseYAMLBytes(~other) = %v, want ErrInvalidPath", err)
	}
	if _, err := (infrainv.CSVSource{
		RawCSV:      "127.0.0.1:2201",
		DefaultUser: "fleetop",
		KeyPath:     "~other/.ssh/id",
	}).Load(t.Context()); !errors.Is(err, security.ErrInvalidPath) {
		t.Errorf("CSVSource(~other) = %v, want ErrInvalidPath", err)
	}
	if _, err := (infrainv.TerraformSource{
		Dir:            tfDir,
		DefaultUser:    "ubuntu",
		KnownHostsPath: "~other/.ssh/known_hosts",
		Binary:         fakeTerraformBin,
	}).Load(t.Context()); !errors.Is(err, security.ErrInvalidPath) {
		t.Errorf("TerraformSource(~other) = %v, want ErrInvalidPath", err)
	}
	if _, err := infrainv.ParseTerraformOutputJSON("bad", []byte(`["10.0.0.1"]`), "ubuntu", 22, "~other/.ssh/id", ""); !errors.Is(err, security.ErrInvalidPath) {
		t.Errorf("ParseTerraformOutputJSON(~other) = %v, want ErrInvalidPath", err)
	}
}

// TestCSVSource_ParseAndUserOverride verifies inline CSV parsing including
// per-host user@host:port overrides and duplicate rejection.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestCSVSource_ParseAndUserOverride$' ./internal/infra/inventory
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestCSVSource_ParseAndUserOverride(t *testing.T) {
	t.Parallel()
	src := infrainv.CSVSource{
		RawCSV:      "127.0.0.1:2201, admin@127.0.0.1:2202 , [::1]:2203",
		DefaultUser: "fleetop",
		DefaultPort: 22,
	}
	fl, err := src.Load(t.Context())
	if err != nil {
		t.Fatalf("CSVSource.Load: %v", err)
	}
	if fl.Len() != 3 {
		t.Fatalf("Len() = %d, want 3", fl.Len())
	}
	if fl.Hosts()[1].Username().String() != "admin" {
		t.Errorf("host[1] user = %q, want admin", fl.Hosts()[1].Username())
	}
	if fl.Hosts()[2].Endpoint().Address() != "[::1]:2203" {
		t.Errorf("host[2] addr = %q, want [::1]:2203", fl.Hosts()[2].Endpoint())
	}

	dup := infrainv.CSVSource{RawCSV: "127.0.0.1:2201,127.0.0.1:2201", DefaultUser: "fleetop"}
	if _, err := dup.Load(t.Context()); !errors.Is(err, domain.ErrDuplicateHostID) {
		t.Fatalf("duplicate CSV = %v, want ErrDuplicateHostID", err)
	}
}

// TestParseTerraformOutputJSON verifies both JSON array (public_ips) and
// single JSON string (public_ip) decoding.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestParseTerraformOutputJSON$' ./internal/infra/inventory
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestParseTerraformOutputJSON(t *testing.T) {
	t.Parallel()
	fl, err := infrainv.ParseTerraformOutputJSON("cluster", []byte(`["10.0.0.1","10.0.0.2"]`), "ubuntu", 22, "", "")
	if err != nil || fl.Len() != 2 {
		t.Fatalf("array parse = (%d, %v), want 2", fl.Len(), err)
	}
	single, err := infrainv.ParseTerraformOutputJSON("single", []byte(`"10.0.0.9"`), "ubuntu", 2222, "", "")
	if err != nil || single.Len() != 1 || single.Hosts()[0].Endpoint().Port() != 2222 {
		t.Fatalf("single parse = (%d, %v)", single.Len(), err)
	}
	if _, err := infrainv.ParseTerraformOutputJSON("bad", []byte(`{invalid`), "ubuntu", 22, "", ""); !errors.Is(err, infrainv.ErrInvalidInventory) {
		t.Fatalf("invalid JSON = %v, want ErrInvalidInventory", err)
	}
}

// TestTerraformSource_Load verifies TerraformSource.Load against a compiled
// cross-platform fake binary for array outputs, single outputs, non-zero exit
// handling, invalid inputs, and explicit missing-binary errors.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestTerraformSource_Load$' ./internal/infra/inventory
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestTerraformSource_Load(t *testing.T) {
	t.Parallel()

	t.Run("array output", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		argsPath := filepath.Join(dir, "args.json")
		writeFakeTerraformBehavior(t, dir, fakeTerraformBehavior{
			Stdout:        `["10.10.0.1","10.10.0.2:2222"]`,
			WriteArgsPath: argsPath,
		})
		fl, err := (infrainv.TerraformSource{
			Dir:         dir,
			DefaultUser: "ubuntu",
			DefaultPort: 22,
			Binary:      fakeTerraformBin,
		}).Load(t.Context())
		if err != nil {
			t.Fatalf("Load(array): %v", err)
		}
		if fl.Len() != 2 {
			t.Fatalf("Len() = %d, want 2", fl.Len())
		}
		if fl.Hosts()[0].Endpoint().Address() != "10.10.0.1:22" || fl.Hosts()[1].Endpoint().Address() != "10.10.0.2:2222" {
			t.Errorf("unexpected hosts: %+v", fl.Hosts())
		}

		argsRaw, err := os.ReadFile(argsPath)
		if err != nil {
			t.Fatalf("read args.json: %v", err)
		}
		var args []string
		if err := json.Unmarshal(argsRaw, &args); err != nil {
			t.Fatalf("decode args.json: %v", err)
		}
		wantArgs := []string{"-chdir=" + dir, "output", "-json", "public_ips"}
		if !slices.Equal(args, wantArgs) {
			t.Errorf("argv = %v, want %v", args, wantArgs)
		}
	})

	t.Run("single string output", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		writeFakeTerraformBehavior(t, dir, fakeTerraformBehavior{
			Stdout: `"192.0.2.50"`,
		})
		fl, err := (infrainv.TerraformSource{
			Dir:         dir,
			OutputVar:   "public_ip",
			DefaultUser: "fleetop",
			DefaultPort: 2222,
			Binary:      fakeTerraformBin,
		}).Load(t.Context())
		if err != nil {
			t.Fatalf("Load(single): %v", err)
		}
		if fl.Len() != 1 || fl.Hosts()[0].Endpoint().Address() != "192.0.2.50:2222" {
			t.Fatalf("unexpected fleet: len=%d hosts=%+v", fl.Len(), fl.Hosts())
		}
	})

	t.Run("non-zero exit wraps ErrTerraformFailed without leaking secret", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		const fixtureMarker = "test-backend-" + "fixture-sentinel"
		writeFakeTerraformBehavior(t, dir, fakeTerraformBehavior{
			Stderr:   "Error: No outputs found",
			ExitCode: 1,
		})
		_, err := (infrainv.TerraformSource{
			Dir:             dir,
			DefaultUser:     "ubuntu",
			GitLabAPI:       "https://gitlab.example.invalid/api/v4",
			GitLabProjectID: 7,
			GitLabUsername:  "ci",
			GitLabToken:     security.NewSecret(fixtureMarker),
			Binary:          fakeTerraformBin,
		}).Load(t.Context())
		if !errors.Is(err, infrainv.ErrTerraformFailed) {
			t.Fatalf("Load(non-zero) = %v, want ErrTerraformFailed", err)
		}
		if strings.Contains(err.Error(), fixtureMarker) {
			t.Fatalf("Load error leaked secret value")
		}
	})

	t.Run("missing binary wraps ErrMissingBinary", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		_, err := (infrainv.TerraformSource{
			Dir:         dir,
			DefaultUser: "ubuntu",
			Binary:      "fleet-nonexistent-terraform-binary-xyz",
		}).Load(t.Context())
		if !errors.Is(err, security.ErrMissingBinary) {
			t.Fatalf("Load(missing binary) = %v, want security.ErrMissingBinary", err)
		}
	})

	t.Run("invalid output var rejected", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		_, err := (infrainv.TerraformSource{
			Dir:         dir,
			OutputVar:   "bad;var",
			DefaultUser: "ubuntu",
			Binary:      fakeTerraformBin,
		}).Load(t.Context())
		if !errors.Is(err, infrainv.ErrInvalidInventory) {
			t.Fatalf("Load(bad output var) = %v, want ErrInvalidInventory", err)
		}
	})
}

// TestTerraformSource_Load_MissingBinaryInPATH verifies that an empty
// TerraformSource.Binary resolves "terraform" via exec.LookPath and fails
// closed with security.ErrMissingBinary when absent from PATH.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestTerraformSource_Load_MissingBinaryInPATH$' ./internal/infra/inventory
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestTerraformSource_Load_MissingBinaryInPATH(t *testing.T) {
	// Sequential: mutates global PATH via t.Setenv.
	t.Setenv("PATH", t.TempDir())
	dir := t.TempDir()

	_, err := (infrainv.TerraformSource{
		Dir:         dir,
		DefaultUser: "ubuntu",
	}).Load(t.Context())
	if !errors.Is(err, security.ErrMissingBinary) {
		t.Fatalf("Load(empty PATH) = %v, want security.ErrMissingBinary", err)
	}
}

// TestTerraformSource_BuildMinimalEnv verifies child environment isolation
// (stripping ambient credentials) and explicit GitLab HTTP backend injection
// from a redacting security.Secret without leaking secrets into argv.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestTerraformSource_BuildMinimalEnv$' ./internal/infra/inventory
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestTerraformSource_BuildMinimalEnv(t *testing.T) {
	// Sequential: mutates ambient environment via t.Setenv.
	const ambientKey = "FLEET_TEST_AMBIENT_SECRET"
	const ambientVal = "ambient-secret-must-not-leak"
	const fixtureInput = "test-backend-" + "fixture-token"
	fakeHome := t.TempDir()

	t.Setenv("HOME", fakeHome)
	t.Setenv(ambientKey, ambientVal)
	t.Setenv("AWS_SECRET_ACCESS_KEY", "aws-ambient-not-real")

	dir := t.TempDir()
	envPath := filepath.Join(dir, "observed_env.json")
	argsPath := filepath.Join(dir, "observed_args.json")
	writeFakeTerraformBehavior(t, dir, fakeTerraformBehavior{
		Stdout:        `["10.20.30.40"]`,
		WriteEnvPath:  envPath,
		WriteArgsPath: argsPath,
	})

	src := infrainv.TerraformSource{
		Dir:             dir,
		DefaultUser:     "ubuntu",
		GitLabAPI:       "https://gitlab.example.invalid/api/v4/",
		GitLabProjectID: 42,
		GitLabUsername:  "gitlab-ci-token",
		GitLabToken:     security.NewSecret(fixtureInput),
		Binary:          fakeTerraformBin,
	}
	if strings.Contains(src.GitLabToken.String(), fixtureInput) {
		t.Fatal("GitLabToken.String() failed to redact secret")
	}

	if _, err := src.Load(t.Context()); err != nil {
		t.Fatalf("Load(gitlab env): %v", err)
	}

	rawEnv, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatalf("read observed_env.json: %v", err)
	}
	var envList []string
	if err := json.Unmarshal(rawEnv, &envList); err != nil {
		t.Fatalf("decode observed_env.json: %v", err)
	}
	envMap := make(map[string]string, len(envList))
	for _, entry := range envList {
		k, v, ok := strings.Cut(entry, "=")
		if ok {
			envMap[k] = v
		}
	}

	if _, leaked := envMap[ambientKey]; leaked {
		t.Errorf("child environment leaked ambient var %s", ambientKey)
	}
	if _, leaked := envMap["AWS_SECRET_ACCESS_KEY"]; leaked {
		t.Errorf("child environment leaked AWS_SECRET_ACCESS_KEY")
	}

	stateName := filepath.Base(filepath.Clean(dir)) + "-tfstate"
	wantAddr := "https://gitlab.example.invalid/api/v4/projects/42/terraform/state/" + stateName
	wantEnv := map[string]string{
		"HOME":                   fakeHome,
		"TF_IN_AUTOMATION":       "1",
		"TF_STATE_NAME":          stateName,
		"TF_HTTP_ADDRESS":        wantAddr,
		"TF_HTTP_LOCK_ADDRESS":   wantAddr + "/lock",
		"TF_HTTP_UNLOCK_ADDRESS": wantAddr + "/lock",
		"TF_HTTP_LOCK_METHOD":    "POST",
		"TF_HTTP_UNLOCK_METHOD":  "DELETE",
		"TF_HTTP_RETRY_WAIT_MIN": "5",
		"TF_HTTP_USERNAME":       "gitlab-ci-token",
		"TF_HTTP_PASSWORD":       fixtureInput,
	}
	for k, want := range wantEnv {
		if got := envMap[k]; got != want {
			t.Errorf("child env[%q] = %q, want %q", k, got, want)
		}
	}

	// Verify the secret never passed through command-line arguments.
	rawArgs, err := os.ReadFile(argsPath)
	if err != nil {
		t.Fatalf("read observed_args.json: %v", err)
	}
	if strings.Contains(string(rawArgs), fixtureInput) {
		t.Fatalf("GitLabToken leaked into subprocess argv")
	}
}

// FuzzCSVSource ensures CSVSource.Load never panics on untrusted strings and
// guarantees every accepted host has a valid non-empty endpoint and username.
//
// # Parameters
//
//   - f: Fuzz handle provided by `go test -fuzz`.
//
// # Example
//
//	go test -run '^$' -fuzz '^FuzzCSVSource$' -fuzztime=5s ./internal/infra/inventory
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func FuzzCSVSource(f *testing.F) {
	for _, seed := range []string{"127.0.0.1:2201,127.0.0.1:2202", "user@host:22", "", ",,,", "-bad@host"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 8192 {
			return
		}
		fl, err := (infrainv.CSVSource{RawCSV: raw, DefaultUser: "fleetop", DefaultPort: 22}).Load(t.Context())
		if err != nil {
			return
		}
		if fl.Len() == 0 {
			t.Fatal("accepted empty fleet")
		}
		for _, h := range fl.Hosts() {
			if h.Endpoint().Port() == 0 || h.Username().String() == "" {
				t.Fatalf("invalid accepted host: %+v", h)
			}
		}
	})
}
