package inventory_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/andreimerlescu/fleet/internal/inventory"
	"github.com/andreimerlescu/fleet/internal/security"
)

// ExampleParseEndpoint demonstrates parsing IPv4, IPv6, and hostname endpoints
// into canonical host:port addresses.
//
// # Parameters
//
// None. Executed by `go test ./internal/inventory`.
//
// # Example
//
//	go test -run '^ExampleParseEndpoint$' ./internal/inventory
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func ExampleParseEndpoint() {
	ep1, _ := inventory.ParseEndpoint("127.0.0.1:2201", inventory.DefaultSSHPort)
	ep2, _ := inventory.ParseEndpoint("web-01.internal", 2222)
	ep3, _ := inventory.ParseEndpoint("::1", 22)
	fmt.Println(ep1.Address())
	fmt.Println(ep2.Address())
	fmt.Println(ep3.Address())
	// Output:
	// 127.0.0.1:2201
	// web-01.internal:2222
	// [::1]:22
}

// TestParseEndpoint verifies valid host/IP/port inputs and fail-closed
// rejection of malformed hosts, injection characters, and out-of-range ports.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestParseEndpoint$' ./internal/inventory
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestParseEndpoint(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		raw         string
		defaultPort uint16
		wantAddr    string
		wantErr     error
	}{
		{name: "ipv4 with port", raw: "127.0.0.1:2201", defaultPort: 22, wantAddr: "127.0.0.1:2201"},
		{name: "ipv4 default port", raw: "10.0.0.5", defaultPort: 2222, wantAddr: "10.0.0.5:2222"},
		{name: "ipv6 bare", raw: "::1", defaultPort: 22, wantAddr: "[::1]:22"},
		{name: "ipv6 bracketed with port", raw: "[::1]:2208", defaultPort: 22, wantAddr: "[::1]:2208"},
		{name: "hostname default port", raw: "fleet-node-1.local", defaultPort: 0, wantAddr: "fleet-node-1.local:22"},
		{name: "empty rejected", raw: "   ", defaultPort: 22, wantErr: inventory.ErrInvalidEndpoint},
		{name: "leading dash option injection rejected", raw: "-oProxyCommand=sh", defaultPort: 22, wantErr: inventory.ErrInvalidEndpoint},
		{name: "spaces rejected", raw: "host name:22", defaultPort: 22, wantErr: inventory.ErrInvalidEndpoint},
		{name: "port zero rejected", raw: "127.0.0.1:0", defaultPort: 22, wantErr: inventory.ErrInvalidPort},
		{name: "port overflow rejected", raw: "127.0.0.1:70000", defaultPort: 22, wantErr: inventory.ErrInvalidPort},
		{name: "double dot hostname rejected", raw: "bad..host", defaultPort: 22, wantErr: inventory.ErrInvalidEndpoint},
		{name: "ipv6 bracket injection in zone rejected", raw: "::%eth0]bad", defaultPort: 22, wantErr: inventory.ErrInvalidEndpoint},
		{name: "ipv6 valid zone accepted", raw: "fe80::1%en0", defaultPort: 22, wantAddr: "[fe80::1%en0]:22"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := inventory.ParseEndpoint(tc.raw, tc.defaultPort)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ParseEndpoint(%q) err = %v, want %v", tc.raw, err, tc.wantErr)
			}
			if err == nil && got.Address() != tc.wantAddr {
				t.Errorf("ParseEndpoint(%q).Address() = %q, want %q", tc.raw, got.Address(), tc.wantAddr)
			}
		})
	}
}

// TestFleet_InvariantsAndFiltering verifies duplicate rejection, defensive
// copying, and group/tag filtering invariants on the Fleet aggregate.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestFleet_InvariantsAndFiltering$' ./internal/inventory
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestFleet_InvariantsAndFiltering(t *testing.T) {
	t.Parallel()
	user, err := inventory.ParseUsername("fleetop")
	if err != nil {
		t.Fatalf("ParseUsername: %v", err)
	}
	ep1, _ := inventory.ParseEndpoint("127.0.0.1:2201", 22)
	ep2, _ := inventory.ParseEndpoint("127.0.0.1:2202", 22)

	h1, err := inventory.NewHost(inventory.HostSpec{
		ID:       "node-1",
		Endpoint: ep1,
		Username: user,
		Groups:   []string{"web", "canary"},
		Tags:     map[string]string{"tier": "edge"},
	})
	if err != nil {
		t.Fatalf("NewHost(node-1): %v", err)
	}
	h2, err := inventory.NewHost(inventory.HostSpec{
		ID:       "node-2",
		Endpoint: ep2,
		Username: user,
		Groups:   []string{"db"},
		Tags:     map[string]string{"tier": "core"},
	})
	if err != nil {
		t.Fatalf("NewHost(node-2): %v", err)
	}

	if _, err := inventory.NewFleet("empty", nil); !errors.Is(err, inventory.ErrEmptyFleet) {
		t.Fatalf("NewFleet(nil) = %v, want ErrEmptyFleet", err)
	}
	if _, err := inventory.NewFleet("dup-id", []inventory.Host{h1, h1}); !errors.Is(err, inventory.ErrDuplicateHostID) {
		t.Fatalf("NewFleet(dup id) = %v, want ErrDuplicateHostID", err)
	}

	h1DupAddr, _ := inventory.NewHost(inventory.HostSpec{ID: "node-1-alias", Endpoint: ep1, Username: user})
	if _, err := inventory.NewFleet("dup-addr", []inventory.Host{h1, h1DupAddr}); !errors.Is(err, inventory.ErrDuplicateAddress) {
		t.Fatalf("NewFleet(dup addr) = %v, want ErrDuplicateAddress", err)
	}

	fl, err := inventory.NewFleet("prod", []inventory.Host{h1, h2})
	if err != nil {
		t.Fatalf("NewFleet(prod): %v", err)
	}

	// Mutating returned slice must not mutate the aggregate snapshot.
	hosts := fl.Hosts()
	hosts[0] = h2
	if fl.Hosts()[0].ID() != "node-1" {
		t.Fatal("Fleet.Hosts() leaked internal slice backing array")
	}

	webOnly, err := fl.Filter("web", "", "")
	if err != nil || webOnly.Len() != 1 || webOnly.Hosts()[0].ID() != "node-1" {
		t.Fatalf("Filter(web) = (%d, %v), want 1 host node-1", webOnly.Len(), err)
	}

	coreOnly, err := fl.Filter("", "tier", "core")
	if err != nil || coreOnly.Len() != 1 || coreOnly.Hosts()[0].ID() != "node-2" {
		t.Fatalf("Filter(tier=core) = (%d, %v), want 1 host node-2", coreOnly.Len(), err)
	}

	if _, err := fl.Filter("missing", "", ""); !errors.Is(err, inventory.ErrEmptyFleet) {
		t.Fatalf("Filter(missing) = %v, want ErrEmptyFleet", err)
	}
}

// TestParseUsername_Rejection verifies option-injection and malformed
// usernames are rejected.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestParseUsername_Rejection$' ./internal/inventory
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestParseUsername_Rejection(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{"", "-root", "bad user", "Upper", "root;id", strings.Repeat("a", 40)} {
		if _, err := inventory.ParseUsername(bad); !errors.Is(err, inventory.ErrInvalidUsername) {
			t.Errorf("ParseUsername(%q) = %v, want ErrInvalidUsername", bad, err)
		}
	}
}

// BenchmarkParseEndpoint measures endpoint parsing throughput and allocations.
//
// # Parameters
//
//   - b: Benchmark handle provided by `go test -bench`.
//
// # Example
//
//	go test -run '^$' -bench '^BenchmarkParseEndpoint$' -benchmem ./internal/inventory
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func BenchmarkParseEndpoint(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		ep, err := inventory.ParseEndpoint("127.0.0.1:2208", inventory.DefaultSSHPort)
		if err != nil || ep.Port() != 2208 {
			b.Fatalf("ParseEndpoint failed: %v", err)
		}
	}
}

// FuzzParseEndpoint asserts that every accepted Endpoint round-trips through
// ParseEndpoint(ep.Address(), 0) to the exact same host and port and rejects
// leading dashes or whitespace.
//
// # Parameters
//
//   - f: Fuzz handle provided by `go test -fuzz`.
//
// # Example
//
//	go test -run '^$' -fuzz '^FuzzParseEndpoint$' -fuzztime=5s ./internal/inventory
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func FuzzParseEndpoint(f *testing.F) {
	for _, seed := range []string{"127.0.0.1:2201", "localhost", "::1", "[::1]:2222", "-bad", "a b", "host:99999"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		ep, err := inventory.ParseEndpoint(raw, inventory.DefaultSSHPort)
		if err != nil {
			return
		}
		if ep.Port() == 0 {
			t.Fatalf("accepted zero port for %q", raw)
		}
		if strings.HasPrefix(ep.Host(), "-") {
			t.Fatalf("accepted leading-dash host %q from %q", ep.Host(), raw)
		}
		roundTrip, err := inventory.ParseEndpoint(ep.Address(), 0)
		if err != nil {
			t.Fatalf("round-trip ParseEndpoint(%q) failed: %v", ep.Address(), err)
		}
		if roundTrip != ep {
			t.Fatalf("round-trip mismatch: got %+v, want %+v", roundTrip, ep)
		}
	})
}

// TestJumpHost verifies ParseJumpHost, NewJumpHost, accessors, and Host.JumpHost
// preservation including IPv6 bastions and invalid input rejection.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestJumpHost$' ./internal/inventory
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestJumpHost(t *testing.T) {
	t.Parallel()

	empty, err := inventory.ParseJumpHost("   ", inventory.DefaultSSHPort)
	if err != nil || !empty.IsZero() || empty.String() != "" {
		t.Fatalf("ParseJumpHost(blank) = (%+v, %v), want zero JumpHost", empty, err)
	}

	jhUser, err := inventory.ParseJumpHost("fleetop@127.0.0.1:2209", inventory.DefaultSSHPort)
	if err != nil {
		t.Fatalf("ParseJumpHost(user@host:port): %v", err)
	}
	if jhUser.IsZero() || jhUser.String() != "fleetop@127.0.0.1:2209" {
		t.Fatalf("unexpected jhUser: %q", jhUser.String())
	}
	if jhUser.Endpoint().Address() != "127.0.0.1:2209" || jhUser.Username().String() != "fleetop" {
		t.Fatalf("unexpected jhUser fields: ep=%s user=%s", jhUser.Endpoint(), jhUser.Username())
	}

	jhIPv6, err := inventory.ParseJumpHost("bastion@[::1]:2222", inventory.DefaultSSHPort)
	if err != nil {
		t.Fatalf("ParseJumpHost(ipv6): %v", err)
	}
	if jhIPv6.String() != "bastion@[::1]:2222" {
		t.Fatalf("jhIPv6.String() = %q, want bastion@[::1]:2222", jhIPv6.String())
	}

	jhHostOnly, err := inventory.ParseJumpHost("bastion.internal", 2222)
	if err != nil {
		t.Fatalf("ParseJumpHost(host only): %v", err)
	}
	if jhHostOnly.String() != "bastion.internal:2222" || jhHostOnly.Username().String() != "" {
		t.Fatalf("unexpected jhHostOnly: str=%q user=%q", jhHostOnly.String(), jhHostOnly.Username())
	}

	for _, bad := range []string{"-bad@host", "fleetop@", "bad\x00host", "fleetop@host:99999"} {
		if _, err := inventory.ParseJumpHost(bad, inventory.DefaultSSHPort); err == nil {
			t.Errorf("ParseJumpHost(%q) succeeded unexpectedly", bad)
		}
	}

	if _, err := inventory.NewJumpHost(inventory.Endpoint{}, inventory.Username{}, "", ""); !errors.Is(err, inventory.ErrInvalidEndpoint) {
		t.Fatalf("NewJumpHost(zero endpoint) = %v, want ErrInvalidEndpoint", err)
	}
	ep, _ := inventory.ParseEndpoint("127.0.0.1:2209", inventory.DefaultSSHPort)
	u, _ := inventory.ParseUsername("fleetop")
	if _, err := inventory.NewJumpHost(ep, u, "bad\x00key", ""); !errors.Is(err, security.ErrInvalidPath) {
		t.Fatalf("NewJumpHost(NUL keyPath) = %v, want ErrInvalidPath", err)
	}

	jhFull, err := inventory.NewJumpHost(ep, u, " ~/.ssh/bastion_key ", " ~/.ssh/bastion_kh ")
	if err != nil {
		t.Fatalf("NewJumpHost(valid): %v", err)
	}
	if jhFull.KeyPath() != "~/.ssh/bastion_key" || jhFull.KnownHostsPath() != "~/.ssh/bastion_kh" {
		t.Fatalf("unexpected paths: key=%q kh=%q", jhFull.KeyPath(), jhFull.KnownHostsPath())
	}

	targetEP, _ := inventory.ParseEndpoint("10.0.0.10:22", inventory.DefaultSSHPort)
	h, err := inventory.NewHost(inventory.HostSpec{
		ID:       "internal-1",
		Endpoint: targetEP,
		Username: u,
		JumpHost: jhFull,
	})
	if err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	if h.JumpHost().String() != "fleetop@127.0.0.1:2209" || h.JumpHost().KeyPath() != "~/.ssh/bastion_key" {
		t.Fatalf("Host.JumpHost() mismatch: %+v", h.JumpHost())
	}
}

// TestNewHost_IPv6ZoneIDDefaultID verifies that an IPv6 link-local endpoint
// accepted by ParseEndpoint (with a validated zone ID) can construct a Host
// when ID defaults to Endpoint.Address().
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestNewHost_IPv6ZoneIDDefaultID$' ./internal/inventory
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestNewHost_IPv6ZoneIDDefaultID(t *testing.T) {
	t.Parallel()
	ep, err := inventory.ParseEndpoint("[fe80::1%eth0]:2222", inventory.DefaultSSHPort)
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}
	u, err := inventory.ParseUsername("fleetop")
	if err != nil {
		t.Fatalf("ParseUsername: %v", err)
	}
	h, err := inventory.NewHost(inventory.HostSpec{
		Endpoint: ep,
		Username: u,
	})
	if err != nil {
		t.Fatalf("NewHost with default ID %q failed: %v", ep.Address(), err)
	}
	if h.ID() != "[fe80::1%eth0]:2222" {
		t.Fatalf("Host.ID() = %q, want [fe80::1%%eth0]:2222", h.ID())
	}
}
