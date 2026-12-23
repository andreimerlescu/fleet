package inventory_test

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/andreimerlescu/fleet/internal/inventory"
	"github.com/andreimerlescu/fleet/internal/security"
	"github.com/andreimerlescu/fleet/internal/strictyaml"
)

// ExampleProfile_ToFleet demonstrates parsing a minimal profile YAML payload
// and converting it into an immutable Fleet aggregate.
//
// # Parameters
//
// None. Executed by `go test ./internal/inventory`.
//
// # Example
//
//	go test -run '^ExampleProfile_ToFleet$' ./internal/inventory
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func ExampleProfile_ToFleet() {
	raw := []byte("user: fleetop\nport: 2222\njump: bastion.internal\nhosts:\n  - 10.0.1.10\n  - \"[::1]:2222\"\n")
	prof, err := inventory.ParseProfileBytes("staging", raw)
	if err != nil {
		panic(err)
	}
	fl, err := prof.ToFleet("", inventory.DefaultSSHPort, "", "", "")
	if err != nil {
		panic(err)
	}
	fmt.Println(fl.Name(), fl.Len(), fl.Hosts()[1].JumpHost().String())
	// Output:
	// staging 2 bastion.internal:2222
}

// TestValidateProfileName verifies profile slug validation and path-traversal
// rejection across invalid separators, dots, NUL bytes, and length bounds.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestValidateProfileName$' ./internal/inventory
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestValidateProfileName(t *testing.T) {
	t.Parallel()
	valid := []string{"a", "prod", "stage-1.eu_west", strings.Repeat("z", 64)}
	for _, name := range valid {
		if err := inventory.ValidateProfileName(name); err != nil {
			t.Errorf("ValidateProfileName(%q) unexpected error: %v", name, err)
		}
	}

	invalid := []string{
		"",
		"../evil",
		"a..b",
		"a/b",
		`a\b`,
		".hidden",
		"-leading-dash",
		"Upper",
		"has space",
		"nul\x00byte",
		strings.Repeat("a", 65),
	}
	for _, name := range invalid {
		if err := inventory.ValidateProfileName(name); !errors.Is(err, inventory.ErrInvalidProfile) {
			t.Errorf("ValidateProfileName(%q) = %v, want ErrInvalidProfile", name, err)
		}
	}
}

// TestProfile_RoundTripAndPermissions verifies atomic 0600/0700 writes,
// zero-comment ultra-lean YAML output, IPv6 scalar quoting, tilde intent
// preservation, and strict fail-closed YAML parsing.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestProfile_RoundTripAndPermissions$' ./internal/inventory
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestProfile_RoundTripAndPermissions(t *testing.T) {
	t.Parallel()
	baseDir := t.TempDir()
	sshDir := filepath.Join(baseDir, "nested", ".ssh")

	path, err := inventory.ProfilePathInDir(sshDir, "prod")
	if err != nil {
		t.Fatalf("ProfilePathInDir: %v", err)
	}

	want := inventory.Profile{
		Name:       "prod",
		User:       "fleetop",
		Port:       2222,
		KeyFile:    "~/.ssh/id_ed25519",
		KnownHosts: "~/.ssh/known_hosts",
		Jump:       "bastion@[::1]:2209",
		Groups:     []string{"web", "edge"},
		Tags:       map[string]string{"env": "prod", "tier": "core"},
		Hosts:      []string{"127.0.0.1:2201", "[::1]:2222", "deploy@10.0.0.5"},
	}

	if err := inventory.WriteProfileToPath(want, path); err != nil {
		t.Fatalf("WriteProfileToPath: %v", err)
	}

	if runtime.GOOS != "windows" {
		dirInfo, err := os.Stat(sshDir)
		if err != nil {
			t.Fatalf("Stat(%q): %v", sshDir, err)
		}
		if perm := dirInfo.Mode().Perm(); perm != 0o700 {
			t.Errorf("sshDir perm = %04o, want 0700", perm)
		}
		fileInfo, err := os.Stat(path)
		if err != nil {
			t.Fatalf("Stat(%q): %v", path, err)
		}
		if perm := fileInfo.Mode().Perm(); perm != 0o600 {
			t.Errorf("profile file perm = %04o, want 0600", perm)
		}
	}

	rawBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile(%q): %v", path, err)
	}
	rawText := string(rawBytes)
	if strings.Contains(rawText, "#") {
		t.Fatalf("profile YAML unexpectedly contains comments:\n%s", rawText)
	}
	if !strings.Contains(rawText, `"[::1]:2222"`) {
		t.Fatalf("expected IPv6 host to be double-quoted in YAML:\n%s", rawText)
	}
	if !strings.Contains(rawText, "~/.ssh/id_ed25519") {
		t.Fatalf("expected tilde key path preserved in YAML:\n%s", rawText)
	}
	if strings.Contains(rawText, "allowlisted") || strings.Contains(rawText, "1 2 3 5 8 hosts") {
		t.Fatalf("leaked internal jargon in profile YAML:\n%s", rawText)
	}

	got, err := inventory.LoadProfileFromPath("prod", path)
	if err != nil {
		t.Fatalf("LoadProfileFromPath: %v", err)
	}
	if got.Name != want.Name || got.User != want.User || got.Port != want.Port ||
		got.KeyFile != want.KeyFile || got.KnownHosts != want.KnownHosts || got.Jump != want.Jump ||
		!slices.Equal(got.Groups, want.Groups) || !maps.Equal(got.Tags, want.Tags) || !slices.Equal(got.Hosts, want.Hosts) {
		t.Fatalf("round-trip mismatch:\n got: %+v\nwant: %+v", got, want)
	}

	fl, err := got.ToFleet("", inventory.DefaultSSHPort, "", "", "")
	if err != nil {
		t.Fatalf("ToFleet: %v", err)
	}
	if fl.Len() != 3 {
		t.Fatalf("fl.Len() = %d, want 3", fl.Len())
	}
	hosts := fl.Hosts()
	if hosts[1].Endpoint().Address() != "[::1]:2222" {
		t.Errorf("hosts[1].Endpoint() = %s, want [::1]:2222", hosts[1].Endpoint())
	}
	if hosts[2].Username().String() != "deploy" || hosts[2].Endpoint().Address() != "10.0.0.5:2222" {
		t.Errorf("hosts[2] = %s@%s, want deploy@10.0.0.5:2222", hosts[2].Username(), hosts[2].Endpoint())
	}
	if strings.HasPrefix(hosts[0].KeyPath(), "~/") {
		t.Errorf("expected ToFleet to expand ~/ key path, got %q", hosts[0].KeyPath())
	}
	if hosts[0].JumpHost().String() != "bastion@[::1]:2209" {
		t.Errorf("hosts[0].JumpHost() = %q, want bastion@[::1]:2209", hosts[0].JumpHost().String())
	}

	// Verify directory is rejected as non-regular file.
	if _, err := inventory.LoadProfileFromPath("prod", sshDir); !errors.Is(err, inventory.ErrInvalidProfile) {
		t.Fatalf("LoadProfileFromPath(dir) = %v, want ErrInvalidProfile", err)
	}
}

// TestParseProfileBytes_Rejections verifies strict YAML rejection of unknown
// keys, duplicate keys, anchors, zero ports, and unsupported tilde prefixes.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestParseProfileBytes_Rejections$' ./internal/inventory
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestParseProfileBytes_Rejections(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		raw     string
		wantErr error
	}{
		{name: "unknown key", raw: "unknown: 1\n", wantErr: inventory.ErrInvalidProfile},
		{name: "duplicate key", raw: "user: a\nuser: b\n", wantErr: strictyaml.ErrDuplicateKey},
		{name: "anchor rejected", raw: "user: &x fleetop\n", wantErr: strictyaml.ErrUnsupportedYAML},
		{name: "port zero rejected", raw: "port: 0\n", wantErr: inventory.ErrInvalidPort},
		{name: "tilde other user rejected", raw: "key: ~other/.ssh/id\n", wantErr: security.ErrInvalidPath},
		{name: "bad jump host rejected", raw: "jump: -oProxyCommand=id\n", wantErr: inventory.ErrInvalidEndpoint},
		{name: "bad host entry rejected", raw: "hosts:\n  - bad host\n", wantErr: inventory.ErrInvalidEndpoint},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := inventory.ParseProfileBytes("prod", []byte(tc.raw))
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ParseProfileBytes(%q) err = %v, want %v", tc.name, err, tc.wantErr)
			}
		})
	}
}

// TestListProfilesInDir verifies live directory scanning without caches,
// sorting by Name, and filtering out non-regular or invalid entries.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestListProfilesInDir$' ./internal/inventory
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestListProfilesInDir(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	// Missing directory yields empty slice without error.
	missing, err := inventory.ListProfilesInDir(filepath.Join(dir, "absent"))
	if err != nil || len(missing) != 0 {
		t.Fatalf("ListProfilesInDir(absent) = (%v, %v), want empty nil", missing, err)
	}

	// Non-profile and invalid entries must be ignored.
	if err := os.WriteFile(filepath.Join(dir, "known_hosts"), []byte("127.0.0.1 ssh-ed25519 AAAA\n"), 0o600); err != nil {
		t.Fatalf("WriteFile known_hosts: %v", err)
	}
	if err := os.Mkdir(filepath.Join(dir, ".fleet.dir"), 0o700); err != nil {
		t.Fatalf("Mkdir .fleet.dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".fleet.bad..name"), []byte("user: fleetop\n"), 0o600); err != nil {
		t.Fatalf("WriteFile .fleet.bad..name: %v", err)
	}

	pBetaPath, _ := inventory.ProfilePathInDir(dir, "beta")
	pAlphaPath, _ := inventory.ProfilePathInDir(dir, "alpha")
	if err := inventory.WriteProfileToPath(inventory.Profile{Name: "beta", User: "op", Hosts: []string{"10.0.0.2"}}, pBetaPath); err != nil {
		t.Fatalf("WriteProfileToPath(beta): %v", err)
	}
	if err := inventory.WriteProfileToPath(inventory.Profile{Name: "alpha", User: "fleetop", Jump: "bastion", Hosts: []string{"10.0.0.1", "10.0.0.3"}}, pAlphaPath); err != nil {
		t.Fatalf("WriteProfileToPath(alpha): %v", err)
	}

	list, err := inventory.ListProfilesInDir(dir)
	if err != nil {
		t.Fatalf("ListProfilesInDir: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("got %d profiles, want 2: %+v", len(list), list)
	}
	if list[0].Name != "alpha" || list[0].HostCount != 2 || list[0].Jump != "bastion" {
		t.Errorf("list[0] = %+v, want alpha with 2 hosts", list[0])
	}
	if list[1].Name != "beta" || list[1].HostCount != 1 {
		t.Errorf("list[1] = %+v, want beta with 1 host", list[1])
	}

	// Removing a file on disk must reflect immediately on the next scan.
	if err := os.Remove(pBetaPath); err != nil {
		t.Fatalf("Remove(%q): %v", pBetaPath, err)
	}
	list2, err := inventory.ListProfilesInDir(dir)
	if err != nil {
		t.Fatalf("ListProfilesInDir after remove: %v", err)
	}
	if len(list2) != 1 || list2[0].Name != "alpha" {
		t.Fatalf("expected live scan after remove to show [alpha], got %+v", list2)
	}
}

// FuzzProfileYAML asserts that ParseProfileBytes never panics on hostile bytes
// and that any accepted Profile round-trips through WriteProfileToPath and
// LoadProfileFromPath with identical fields.
//
// # Parameters
//
//   - f: Fuzz handle provided by `go test -fuzz`.
//
// # Example
//
//	go test -run '^$' -fuzz '^FuzzProfileYAML$' -fuzztime=3s ./internal/inventory
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func FuzzProfileYAML(f *testing.F) {
	seeds := []string{
		"user: fleetop\nport: 2222\nhosts:\n  - 127.0.0.1:2201\n",
		"user: op\nkey: ~/.ssh/id_ed25519\njump: bastion@[::1]:2209\ngroups:\n  - web\ntags:\n  env: prod\nhosts:\n  - \"[::1]:2222\"\n",
		"unknown: 1\n",
		"user: &a fleetop\nhosts:\n  - *a\n",
		"port: 0\n",
		"\tuser: fleetop\n",
		"{}\n",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	dir := f.TempDir()
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 64<<10 {
			return
		}
		prof, err := inventory.ParseProfileBytes("fuzz", raw)
		if err != nil {
			return
		}
		outPath := filepath.Join(dir, ".fleet.fuzz")
		if err := inventory.WriteProfileToPath(prof, outPath); err != nil {
			t.Fatalf("WriteProfileToPath failed for accepted profile %+v: %v", prof, err)
		}
		rt, err := inventory.LoadProfileFromPath("fuzz", outPath)
		if err != nil {
			t.Fatalf("LoadProfileFromPath failed after WriteProfileToPath: %v", err)
		}
		if rt.Name != prof.Name || rt.User != prof.User || rt.Port != prof.Port ||
			rt.KeyFile != prof.KeyFile || rt.KnownHosts != prof.KnownHosts || rt.Jump != prof.Jump ||
			!slices.Equal(rt.Groups, prof.Groups) || !maps.Equal(rt.Tags, prof.Tags) || !slices.Equal(rt.Hosts, prof.Hosts) {
			t.Fatalf("round-trip mismatch:\n got: %+v\nwant: %+v", rt, prof)
		}
	})
}

// TestLoadProfileFromPath_RejectsSymlink verifies that LoadProfileFromPath fails
// closed with ErrInvalidProfile when the profile path is a symbolic link to a
// regular file, matching ListProfilesInDir and fleet init symlink rejection.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestLoadProfileFromPath_RejectsSymlink$' ./internal/inventory
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestLoadProfileFromPath_RejectsSymlink(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	target := filepath.Join(dir, "outside.yaml")
	if err := os.WriteFile(target, []byte("user: fleetop\nhosts:\n  - 10.0.0.1\n"), 0o600); err != nil {
		t.Fatalf("WriteFile target: %v", err)
	}
	sym := filepath.Join(dir, ".fleet.sym")
	if err := os.Symlink(target, sym); err != nil {
		t.Skipf("symlink unsupported in environment: %v", err)
	}
	if _, err := inventory.LoadProfileFromPath("sym", sym); !errors.Is(err, inventory.ErrInvalidProfile) {
		t.Fatalf("LoadProfileFromPath(symlink) = %v, want ErrInvalidProfile", err)
	}
}
