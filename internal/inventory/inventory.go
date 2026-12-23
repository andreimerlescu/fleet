// Package inventory defines the Inventory bounded context for fleet targeting.
// It owns validated host endpoints, POSIX usernames, host entities, immutable
// Fleet aggregates, and the HostSource port implemented by infrastructure ACLs.
package inventory

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/andreimerlescu/fleet/internal/security"
)

// DefaultSSHPort is the standard TCP port assigned when an Endpoint string
// omits an explicit port.
const DefaultSSHPort uint16 = 22

// Sentinel errors emitted by the Inventory domain model.
var (
	ErrInvalidEndpoint  = errors.New("invalid host endpoint")
	ErrInvalidPort      = errors.New("invalid TCP port")
	ErrInvalidUsername  = errors.New("invalid SSH username")
	ErrInvalidHostID    = errors.New("invalid host ID")
	ErrEmptyFleet       = errors.New("fleet contains no hosts")
	ErrDuplicateHostID  = errors.New("duplicate host ID in fleet")
	ErrDuplicateAddress = errors.New("duplicate host endpoint address in fleet")
)

var (
	// usernamePattern enforces safe POSIX account names and blocks option
	// injection such as leading dashes or whitespace.
	usernamePattern = regexp.MustCompile(`^[a-z_][a-z0-9._-]{0,31}$`)
	// hostnamePattern permits standard DNS labels and underscores in container
	// service names while rejecting leading hyphens, spaces, and shell chars.
	hostnamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$`)
	// hostIDPattern restricts stable entity identifiers to printable slugs,
	// including bracketed IPv6 host:port addresses such as "[::1]:22" and
	// zone-qualified addresses such as "[fe80::1%eth0]:2222".
	hostIDPattern = regexp.MustCompile(`^[A-Za-z0-9\[][A-Za-z0-9._:@%\[\]-]{0,127}$`)
	// ipv6ZonePattern restricts IPv6 scope/interface zone IDs to safe interface
	// tokens so brackets, colons, spaces, and control characters cannot break
	// net.JoinHostPort / SplitHostPort round-trips or known_hosts formatting.
	ipv6ZonePattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
)

// Endpoint is an immutable value object identifying a network host and TCP port.
type Endpoint struct {
	host string
	port uint16
}

// ParseEndpoint parses raw as a host/IP with optional port (supporting "host",
// "host:port", bare IPv6, and "[ipv6]:port"). When raw omits a port,
// defaultPort is used (or DefaultSSHPort when defaultPort == 0).
//
// # Parameters
//
//   - raw: Host or host:port specification. Leading/trailing spaces are trimmed;
//     internal whitespace, leading dashes, and control bytes are rejected.
//   - defaultPort: Fallback TCP port in [1, 65535], or 0 to use DefaultSSHPort.
//
// # Returns
//
// A validated Endpoint, or zero Endpoint and an error matching
// ErrInvalidEndpoint or ErrInvalidPort.
//
// # Example
//
//	ep, err := ParseEndpoint("127.0.0.1:2201", DefaultSSHPort)
//	if err != nil {
//	    return err
//	}
//	fmt.Println(ep.Address()) // 127.0.0.1:2201
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/execution/execution_test.go:120 (direct call)
//   - internal/infra/discovery/ansible.go:1134 (direct call)
//   - internal/infra/discovery/discover.go:371 (direct call)
//   - internal/infra/inventory/sources.go:206 (direct call)
//   - internal/infra/inventory/sources.go:540 (direct call)
//   - internal/infra/inventory/sources.go:808 (direct call)
//   - internal/infra/ssh/client_test.go:1105 (direct call)
//   - internal/infra/ssh/client_test.go:1566 (direct call)
//   - internal/infra/ssh/client_test.go:1780 (direct call)
//   - internal/inventory/inventory.go:614 (direct call)
//   - internal/inventory/inventory_test.go:32 (direct call)
//   - internal/inventory/inventory_test.go:33 (direct call)
//   - internal/inventory/inventory_test.go:34 (direct call)
//   - internal/inventory/inventory_test.go:88 (direct call)
//   - internal/inventory/inventory_test.go:123 (direct call)
//   - internal/inventory/inventory_test.go:124 (direct call)
//   - internal/inventory/inventory_test.go:233 (direct call)
//   - internal/inventory/inventory_test.go:264 (direct call)
//   - internal/inventory/inventory_test.go:274 (direct call)
//   - internal/inventory/inventory_test.go:346 (direct call)
//   - internal/inventory/inventory_test.go:360 (direct call)
//   - internal/inventory/inventory_test.go:396 (direct call)
//   - internal/inventory/profile.go:487 (direct call)
//   - internal/reporting/reporting_test.go:184 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func ParseEndpoint(raw string, defaultPort uint16) (Endpoint, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return Endpoint{}, fmt.Errorf("empty endpoint: %w", ErrInvalidEndpoint)
	}
	if defaultPort == 0 {
		defaultPort = DefaultSSHPort
	}

	var host string
	port := defaultPort

	if strings.HasPrefix(trimmed, "[") {
		h, pStr, err := net.SplitHostPort(trimmed)
		if err != nil {
			// Also allow bracketed IPv6 without port such as "[::1]".
			if strings.HasSuffix(trimmed, "]") {
				host = strings.TrimSuffix(strings.TrimPrefix(trimmed, "["), "]")
			} else {
				return Endpoint{}, fmt.Errorf("split bracketed endpoint %q: %w", raw, ErrInvalidEndpoint)
			}
		} else {
			host = h
			parsedPort, err := parsePort(pStr)
			if err != nil {
				return Endpoint{}, err
			}
			port = parsedPort
		}
	} else if addr, err := netip.ParseAddr(trimmed); err == nil {
		// Bare IPv4 or IPv6 literal without port.
		host = addr.String()
	} else if strings.Contains(trimmed, ":") {
		h, pStr, err := net.SplitHostPort(trimmed)
		if err != nil {
			return Endpoint{}, fmt.Errorf("parse host:port %q: %w", raw, ErrInvalidEndpoint)
		}
		host = h
		parsedPort, err := parsePort(pStr)
		if err != nil {
			return Endpoint{}, err
		}
		port = parsedPort
	} else {
		host = trimmed
	}

	if err := validateHost(host); err != nil {
		return Endpoint{}, err
	}
	return Endpoint{host: host, port: port}, nil
}

// parsePort validates a decimal TCP port string in [1, 65535].
//
// # Parameters
//
//   - raw: Base-10 TCP port string without whitespace.
//
// # Returns
//
// Validated uint16 port or ErrInvalidPort.
//
// # Example
//
//	port, err := parsePort("2222")
//	_, _ = port, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/inventory/inventory.go:135 (direct call)
//   - internal/inventory/inventory.go:150 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func parsePort(raw string) (uint16, error) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return 0, fmt.Errorf("port %q: %w", raw, ErrInvalidPort)
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("port %q out of range 1..65535: %w", raw, ErrInvalidPort)
	}
	return uint16(n), nil
}

// validateHost checks that host is either a valid IP literal or a safe DNS /
// container hostname free of whitespace, shell metacharacters, or leading dashes.
//
// # Parameters
//
//   - host: Hostname or IP literal extracted by ParseEndpoint.
//
// # Returns
//
// nil if valid, or ErrInvalidEndpoint.
//
// # Example
//
//	err := validateHost("127.0.0.1")
//	_ = err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/inventory/inventory.go:159 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func validateHost(host string) error {
	if host == "" {
		return fmt.Errorf("missing host: %w", ErrInvalidEndpoint)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if zone := addr.Zone(); zone != "" && !ipv6ZonePattern.MatchString(zone) {
			return fmt.Errorf("invalid IPv6 zone in %q: %w", host, ErrInvalidEndpoint)
		}
		return nil
	}
	if !hostnamePattern.MatchString(host) || strings.Contains(host, "..") {
		return fmt.Errorf("host %q: %w", host, ErrInvalidEndpoint)
	}
	return nil
}

// Host returns the validated hostname or IP literal without port or brackets.
//
// # Parameters
//
// None. Operates on the immutable Endpoint value.
//
// # Returns
//
// Hostname or IP address string.
//
// # Example
//
//	ep, _ := ParseEndpoint("127.0.0.1:2201", 22)
//	_ = ep.Host() // "127.0.0.1"
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/ansible.go:1136 (direct call)
//   - internal/infra/discovery/ansible.go:1138 (direct call)
//   - internal/infra/ssh/client.go:738 (direct call)
//   - internal/infra/ssh/client.go:740 (direct call)
//   - internal/infra/ssh/client.go:753 (direct call)
//   - internal/infra/ssh/client.go:937 (direct call)
//   - internal/infra/ssh/client.go:1379 (direct call)
//   - internal/infra/ssh/client.go:2031 (direct call)
//   - internal/infra/ssh/client.go:2081 (direct call)
//   - internal/infra/ssh/client.go:2157 (direct call)
//   - internal/infra/ssh/client.go:2236 (direct call)
//   - internal/infra/ssh/client.go:2241 (direct call)
//   - internal/inventory/inventory_test.go:271 (direct call)
//   - internal/inventory/inventory_test.go:272 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (e Endpoint) Host() string {
	return e.host
}

// Port returns the validated TCP port number.
//
// # Parameters
//
// None. Operates on the immutable Endpoint value.
//
// # Returns
//
// TCP port in [1, 65535].
//
// # Example
//
//	ep, _ := ParseEndpoint("127.0.0.1:2201", 22)
//	_ = ep.Port() // 2201
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/ansible.go:1136 (direct call)
//   - internal/infra/inventory/sources_test.go:589 (direct call)
//   - internal/infra/inventory/sources_test.go:908 (direct call)
//   - internal/infra/ssh/client.go:736 (direct call)
//   - internal/infra/ssh/client.go:740 (direct call)
//   - internal/infra/ssh/client.go:753 (direct call)
//   - internal/infra/ssh/client.go:937 (direct call)
//   - internal/infra/ssh/client.go:999 (direct call)
//   - internal/infra/ssh/client.go:1355 (direct call)
//   - internal/infra/ssh/client.go:1420 (direct call)
//   - internal/infra/ssh/client.go:2082 (direct call)
//   - internal/infra/ssh/client.go:2158 (direct call)
//   - internal/infra/ssh/client.go:2236 (direct call)
//   - internal/infra/ssh/client.go:2240 (direct call)
//   - internal/inventory/inventory_test.go:234 (direct call)
//   - internal/inventory/inventory_test.go:268 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (e Endpoint) Port() uint16 {
	return e.port
}

// Address returns the normalized "host:port" network address formatted with
// net.JoinHostPort so IPv6 literals are bracketed correctly.
//
// # Parameters
//
// None. Operates on the immutable Endpoint value.
//
// # Returns
//
// Address string suitable for net.Dialer.DialContext and known_hosts matching.
//
// # Example
//
//	ep, _ := ParseEndpoint("::1", 2222)
//	fmt.Println(ep.Address()) // [::1]:2222
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_trust.go:173 (direct call)
//   - cmd/fleet/cmd_trust.go:181 (direct call)
//   - cmd/fleet/flags.go:1285 (direct call)
//   - cmd/fleet/flags.go:1316 (direct call)
//   - cmd/fleet/flags.go:1350 (direct call)
//   - internal/app/service_test.go:44 (direct call)
//   - internal/app/service_test.go:77 (direct call)
//   - internal/app/service_test.go:183 (direct call)
//   - internal/execution/execution.go:1029 (direct call)
//   - internal/execution/execution.go:1197 (direct call)
//   - internal/execution/execution.go:1262 (direct call)
//   - internal/execution/execution.go:2210 (direct call)
//   - internal/execution/execution.go:2260 (direct call)
//   - internal/execution/execution.go:2278 (direct call)
//   - internal/infra/discovery/discover.go:394 (direct call)
//   - internal/infra/discovery/discovery_test.go:839 (direct call)
//   - internal/infra/inventory/sources.go:549 (direct call)
//   - internal/infra/inventory/sources_test.go:283 (direct call)
//   - internal/infra/inventory/sources_test.go:554 (direct call)
//   - internal/infra/inventory/sources_test.go:639 (direct call)
//   - internal/infra/inventory/sources_test.go:673 (direct call)
//   - internal/infra/ssh/client.go:374 (direct call)
//   - internal/infra/ssh/client.go:455 (direct call)
//   - internal/infra/ssh/client.go:458 (direct call)
//   - internal/infra/ssh/client.go:463 (direct call)
//   - internal/infra/ssh/client.go:477 (direct call)
//   - internal/infra/ssh/client.go:484 (direct call)
//   - internal/infra/ssh/client.go:494 (direct call)
//   - internal/infra/ssh/client.go:740 (direct call)
//   - internal/infra/ssh/client.go:759 (direct call)
//   - internal/infra/ssh/client.go:761 (direct call)
//   - internal/infra/ssh/client.go:851 (direct call)
//   - internal/infra/ssh/client.go:904 (direct call)
//   - internal/infra/ssh/client.go:905 (direct call)
//   - internal/infra/ssh/client.go:943 (direct call)
//   - internal/infra/ssh/client.go:945 (direct call)
//   - internal/infra/ssh/client.go:983 (direct call)
//   - internal/infra/ssh/client.go:999 (direct call)
//   - internal/infra/ssh/client.go:1021 (direct call)
//   - internal/infra/ssh/client.go:1029 (direct call)
//   - internal/infra/ssh/client.go:1035 (direct call)
//   - internal/infra/ssh/client.go:1046 (direct call)
//   - internal/infra/ssh/client.go:1051 (direct call)
//   - internal/infra/ssh/client.go:1199 (direct call)
//   - internal/infra/ssh/client.go:1208 (direct call)
//   - internal/infra/ssh/client.go:1218 (direct call)
//   - internal/infra/ssh/client.go:1222 (direct call)
//   - internal/infra/ssh/client.go:1232 (direct call)
//   - internal/infra/ssh/client.go:1255 (direct call)
//   - internal/infra/ssh/client.go:2233 (direct call)
//   - internal/inventory/inventory.go:435 (direct call)
//   - internal/inventory/inventory.go:871 (direct call)
//   - internal/inventory/inventory.go:873 (direct call)
//   - internal/inventory/inventory.go:952 (direct call)
//   - internal/inventory/inventory.go:1478 (direct call)
//   - internal/inventory/inventory_test.go:35 (direct call)
//   - internal/inventory/inventory_test.go:36 (direct call)
//   - internal/inventory/inventory_test.go:37 (direct call)
//   - internal/inventory/inventory_test.go:92 (direct call)
//   - internal/inventory/inventory_test.go:93 (direct call)
//   - internal/inventory/inventory_test.go:274 (direct call)
//   - internal/inventory/inventory_test.go:276 (direct call)
//   - internal/inventory/inventory_test.go:317 (direct call)
//   - internal/inventory/inventory_test.go:409 (direct call)
//   - internal/inventory/profile.go:1129 (direct call)
//   - internal/inventory/profile_test.go:197 (direct call)
//   - internal/inventory/profile_test.go:200 (direct call)
//   - internal/reporting/renderer.go:927 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (e Endpoint) Address() string {
	return net.JoinHostPort(e.host, strconv.Itoa(int(e.port)))
}

// String implements fmt.Stringer by returning Address().
//
// # Parameters
//
// None. Operates on the immutable Endpoint value.
//
// # Returns
//
// Normalized "host:port" string.
//
// # Example
//
//	ep, _ := ParseEndpoint("127.0.0.1:2201", 22)
//	fmt.Println(ep.String())
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - No statically resolvable in-repo references found in the stated scope.
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (e Endpoint) String() string {
	return e.Address()
}

// Username is an immutable value object representing a validated remote SSH
// account name.
type Username struct {
	v string
}

// ParseUsername validates raw against strict POSIX username rules to block
// whitespace, control characters, and flag-like prefixes.
//
// # Parameters
//
//   - raw: Candidate remote username. Surrounding whitespace is trimmed.
//
// # Returns
//
// A validated Username, or zero Username and ErrInvalidUsername.
//
// # Example
//
//	u, err := ParseUsername("fleetop")
//	if err != nil {
//	    return err
//	}
//	fmt.Println(u.String()) // fleetop
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/execution/execution_test.go:114 (direct call)
//   - internal/infra/discovery/discover.go:377 (direct call)
//   - internal/infra/inventory/sources.go:211 (direct call)
//   - internal/infra/inventory/sources.go:544 (direct call)
//   - internal/infra/inventory/sources.go:802 (direct call)
//   - internal/infra/ssh/client_test.go:1109 (direct call)
//   - internal/infra/ssh/client_test.go:1567 (direct call)
//   - internal/infra/ssh/client_test.go:1781 (direct call)
//   - internal/inventory/inventory.go:607 (direct call)
//   - internal/inventory/inventory_test.go:119 (direct call)
//   - internal/inventory/inventory_test.go:207 (direct call)
//   - internal/inventory/inventory_test.go:347 (direct call)
//   - internal/inventory/inventory_test.go:400 (direct call)
//   - internal/inventory/profile.go:321 (direct call)
//   - internal/inventory/profile.go:480 (direct call)
//   - internal/inventory/profile.go:1123 (direct call)
//   - internal/reporting/reporting_test.go:185 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func ParseUsername(raw string) (Username, error) {
	trimmed := strings.TrimSpace(raw)
	if !usernamePattern.MatchString(trimmed) {
		return Username{}, fmt.Errorf("username %q: %w", raw, ErrInvalidUsername)
	}
	return Username{v: trimmed}, nil
}

// String returns the validated remote username string.
//
// # Parameters
//
// None. Operates on the immutable Username value.
//
// # Returns
//
// Validated username string.
//
// # Example
//
//	u, _ := ParseUsername("fleetop")
//	_ = u.String()
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/flags.go:1286 (direct call)
//   - cmd/fleet/flags.go:1317 (direct call)
//   - cmd/fleet/flags.go:1351 (direct call)
//   - internal/app/service_test.go:45 (direct call)
//   - internal/app/service_test.go:78 (direct call)
//   - internal/app/service_test.go:184 (direct call)
//   - internal/execution/execution.go:1030 (direct call)
//   - internal/execution/execution.go:1198 (direct call)
//   - internal/execution/execution.go:1265 (direct call)
//   - internal/execution/execution.go:2211 (direct call)
//   - internal/execution/execution.go:2261 (direct call)
//   - internal/execution/execution.go:2281 (direct call)
//   - internal/infra/inventory/sources_test.go:283 (direct call)
//   - internal/infra/inventory/sources_test.go:551 (direct call)
//   - internal/infra/inventory/sources_test.go:908 (direct call)
//   - internal/infra/ssh/client.go:375 (direct call)
//   - internal/infra/ssh/client.go:984 (direct call)
//   - internal/infra/ssh/client.go:999 (direct call)
//   - internal/infra/ssh/client.go:1356 (direct call)
//   - internal/infra/ssh/client.go:2035 (direct call)
//   - internal/infra/ssh/client.go:2083 (direct call)
//   - internal/infra/ssh/client.go:2084 (direct call)
//   - internal/infra/ssh/client.go:2159 (direct call)
//   - internal/inventory/inventory_test.go:317 (direct call)
//   - internal/inventory/inventory_test.go:333 (direct call)
//   - internal/inventory/profile_test.go:200 (direct call)
//   - internal/reporting/renderer.go:928 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (u Username) String() string {
	return u.v
}

// JumpHost is an immutable value object identifying an optional SSH ProxyJump
// bastion host and optional per-bastion key/known_hosts path overrides.
type JumpHost struct {
	endpoint       Endpoint
	username       Username
	keyPath        string
	knownHostsPath string
}

// ParseJumpHost parses raw as "[user@]host[:port]" into a JumpHost value.
// Empty or whitespace-only inputs return the zero JumpHost with nil error.
//
// # Parameters
//
//   - raw: Optional jump target specification (e.g. "bastion.internal:22",
//     "fleetop@10.0.0.10:2222", or "fleetop@[::1]:2222").
//   - defaultPort: Fallback TCP port in [1, 65535], or 0 to use DefaultSSHPort.
//
// # Returns
//
// Zero JumpHost and nil when raw is empty; otherwise a validated JumpHost, or
// an error wrapping ErrInvalidEndpoint, ErrInvalidPort, or ErrInvalidUsername.
//
// # Example
//
//	jh, err := ParseJumpHost("fleetop@127.0.0.1:2209", DefaultSSHPort)
//	if err != nil {
//	    return err
//	}
//	fmt.Println(jh.String()) // fleetop@127.0.0.1:2209
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/flags.go:371 (direct call)
//   - internal/infra/discovery/discover.go:389 (direct call)
//   - internal/infra/inventory/sources.go:232 (direct call)
//   - internal/infra/ssh/client_test.go:1445 (direct call)
//   - internal/infra/ssh/client_test.go:1613 (direct call)
//   - internal/infra/ssh/client_test.go:2067 (direct call)
//   - internal/inventory/inventory_test.go:305 (direct call)
//   - internal/inventory/inventory_test.go:310 (direct call)
//   - internal/inventory/inventory_test.go:321 (direct call)
//   - internal/inventory/inventory_test.go:329 (direct call)
//   - internal/inventory/inventory_test.go:338 (direct call)
//   - internal/inventory/profile.go:349 (direct call)
//   - internal/inventory/profile.go:1110 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func ParseJumpHost(raw string, defaultPort uint16) (JumpHost, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return JumpHost{}, nil
	}
	if strings.ContainsRune(trimmed, '\x00') {
		return JumpHost{}, fmt.Errorf("jump host contains NUL byte: %w", ErrInvalidEndpoint)
	}
	var user Username
	hostPart := trimmed
	if userRaw, rest, hasAt := strings.Cut(trimmed, "@"); hasAt {
		parsedUser, err := ParseUsername(userRaw)
		if err != nil {
			return JumpHost{}, err
		}
		user = parsedUser
		hostPart = rest
	}
	ep, err := ParseEndpoint(hostPart, defaultPort)
	if err != nil {
		return JumpHost{}, err
	}
	return JumpHost{
		endpoint: ep,
		username: user,
	}, nil
}

// NewJumpHost constructs a JumpHost from validated endpoint, optional username,
// and optional bastion-specific key and known_hosts paths.
//
// # Parameters
//
//   - endpoint: Validated network endpoint of the bastion host.
//   - username: Optional validated SSH username (zero value omits user prefix).
//   - keyPath: Optional path to the bastion private key; NUL bytes rejected.
//   - knownHostsPath: Optional path to the bastion known_hosts file; NUL bytes rejected.
//
// # Returns
//
// A validated JumpHost, or an error wrapping ErrInvalidEndpoint or
// security.ErrInvalidPath.
//
// # Example
//
//	ep, _ := ParseEndpoint("127.0.0.1:2209", DefaultSSHPort)
//	u, _ := ParseUsername("fleetop")
//	jh, err := NewJumpHost(ep, u, "", "")
//	_, _ = jh, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client_test.go:1568 (direct call)
//   - internal/inventory/inventory_test.go:343 (direct call)
//   - internal/inventory/inventory_test.go:348 (direct call)
//   - internal/inventory/inventory_test.go:352 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func NewJumpHost(endpoint Endpoint, username Username, keyPath, knownHostsPath string) (JumpHost, error) {
	if endpoint.host == "" || endpoint.port == 0 {
		return JumpHost{}, fmt.Errorf("jump host missing endpoint: %w", ErrInvalidEndpoint)
	}
	if strings.ContainsRune(keyPath, '\x00') || strings.ContainsRune(knownHostsPath, '\x00') {
		return JumpHost{}, fmt.Errorf("jump host path contains NUL byte: %w", security.ErrInvalidPath)
	}
	return JumpHost{
		endpoint:       endpoint,
		username:       username,
		keyPath:        strings.TrimSpace(keyPath),
		knownHostsPath: strings.TrimSpace(knownHostsPath),
	}, nil
}

// IsZero reports whether the JumpHost is unset (no bastion endpoint).
//
// # Parameters
//
// None. Operates on the immutable JumpHost value.
//
// # Returns
//
// true when no bastion endpoint is configured.
//
// # Example
//
//	var jh JumpHost
//	fmt.Println(jh.IsZero()) // true
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/flags.go:502 (direct call)
//   - internal/infra/ssh/client.go:576 (direct call)
//   - internal/infra/ssh/client.go:1157 (direct call)
//   - internal/infra/ssh/client.go:1178 (direct call)
//   - internal/infra/ssh/client.go:1196 (direct call)
//   - internal/infra/ssh/client.go:1270 (direct call)
//   - internal/inventory/inventory.go:867 (direct call)
//   - internal/inventory/inventory_test.go:306 (direct call)
//   - internal/inventory/inventory_test.go:314 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (j JumpHost) IsZero() bool {
	return j.endpoint.host == "" || j.endpoint.port == 0
}

// Endpoint returns the bastion host's validated network endpoint.
//
// # Parameters
//
// None. Operates on the immutable JumpHost value.
//
// # Returns
//
// Bastion Endpoint value object.
//
// # Example
//
//	_ = jh.Endpoint().Address()
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:851 (direct call)
//   - internal/infra/ssh/client.go:905 (direct call)
//   - internal/infra/ssh/client.go:1220 (direct call)
//   - internal/infra/ssh/client.go:1222 (direct call)
//   - internal/infra/ssh/client.go:1225 (direct call)
//   - internal/infra/ssh/client.go:1232 (direct call)
//   - internal/infra/ssh/client.go:2081 (direct call)
//   - internal/infra/ssh/client.go:2082 (direct call)
//   - internal/inventory/inventory_test.go:317 (direct call)
//   - internal/inventory/inventory_test.go:318 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (j JumpHost) Endpoint() Endpoint {
	return j.endpoint
}

// Username returns the optional bastion SSH username (zero value if unset).
//
// # Parameters
//
// None. Operates on the immutable JumpHost value.
//
// # Returns
//
// Bastion Username value object.
//
// # Example
//
//	_ = jh.Username().String()
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:2083 (direct call)
//   - internal/infra/ssh/client.go:2084 (direct call)
//   - internal/inventory/inventory_test.go:317 (direct call)
//   - internal/inventory/inventory_test.go:318 (direct call)
//   - internal/inventory/inventory_test.go:333 (direct call)
//   - internal/inventory/inventory_test.go:334 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (j JumpHost) Username() Username {
	return j.username
}

// KeyPath returns the optional bastion-specific SSH private key path override.
//
// # Parameters
//
// None. Operates on the immutable JumpHost value.
//
// # Returns
//
// Bastion key file path, or empty string when inheriting target/default key.
//
// # Example
//
//	_ = jh.KeyPath()
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:854 (direct call)
//   - internal/infra/ssh/client.go:1157 (direct call)
//   - internal/infra/ssh/client.go:1159 (direct call)
//   - internal/inventory/inventory_test.go:356 (direct call)
//   - internal/inventory/inventory_test.go:357 (direct call)
//   - internal/inventory/inventory_test.go:370 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (j JumpHost) KeyPath() string {
	return j.keyPath
}

// KnownHostsPath returns the optional bastion-specific known_hosts file path override.
//
// # Parameters
//
// None. Operates on the immutable JumpHost value.
//
// # Returns
//
// Bastion known_hosts path, or empty string when inheriting target/default path.
//
// # Example
//
//	_ = jh.KnownHostsPath()
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:844 (direct call)
//   - internal/infra/ssh/client.go:1178 (direct call)
//   - internal/infra/ssh/client.go:1179 (direct call)
//   - internal/inventory/inventory_test.go:356 (direct call)
//   - internal/inventory/inventory_test.go:357 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (j JumpHost) KnownHostsPath() string {
	return j.knownHostsPath
}

// String formats the JumpHost as "user@host:port" when Username is set,
// "host:port" when Username is empty, or "" when IsZero is true.
//
// # Parameters
//
// None. Operates on the immutable JumpHost value.
//
// # Returns
//
// Formatted ProxyJump target string suitable for `ssh -J`.
//
// # Example
//
//	jh, _ := ParseJumpHost("fleetop@127.0.0.1:2209", DefaultSSHPort)
//	fmt.Println(jh.String()) // fleetop@127.0.0.1:2209
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/discovery_test.go:399 (direct call)
//   - internal/infra/discovery/discovery_test.go:400 (direct call)
//   - internal/infra/inventory/sources_test.go:286 (direct call)
//   - internal/infra/inventory/sources_test.go:290 (direct call)
//   - internal/infra/ssh/client.go:999 (direct call)
//   - internal/inventory/inventory_test.go:306 (direct call)
//   - internal/inventory/inventory_test.go:314 (direct call)
//   - internal/inventory/inventory_test.go:315 (direct call)
//   - internal/inventory/inventory_test.go:325 (direct call)
//   - internal/inventory/inventory_test.go:326 (direct call)
//   - internal/inventory/inventory_test.go:333 (direct call)
//   - internal/inventory/inventory_test.go:334 (direct call)
//   - internal/inventory/inventory_test.go:370 (direct call)
//   - internal/inventory/profile_test.go:47 (direct call)
//   - internal/inventory/profile_test.go:206 (direct call)
//   - internal/inventory/profile_test.go:207 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (j JumpHost) String() string {
	if j.IsZero() {
		return ""
	}
	if j.username.v != "" {
		return j.username.v + "@" + j.endpoint.Address()
	}
	return j.endpoint.Address()
}

// HostSpec carries construction attributes for a Host entity.
type HostSpec struct {
	ID             string
	Endpoint       Endpoint
	Username       Username
	Groups         []string
	Tags           map[string]string
	KeyPath        string
	KnownHostsPath string
	JumpHost       JumpHost
}

// Host is an immutable entity representing a single SSH-reachable member of a
// Fleet. Collections returned by accessors are defensive copies.
type Host struct {
	id             string
	endpoint       Endpoint
	username       Username
	groups         []string
	tags           map[string]string
	keyPath        string
	knownHostsPath string
	jumpHost       JumpHost
}

// NewHost validates spec and constructs a Host entity. If spec.ID is empty,
// spec.Endpoint.Address() is used as the stable entity identifier.
//
// # Parameters
//
//   - spec: Construction attributes; Endpoint and Username must be valid.
//     Groups and Tags are defensively cloned so later caller mutations cannot
//     affect the entity.
//
// # Returns
//
// A valid Host entity, or zero Host and an error matching ErrInvalidEndpoint,
// ErrInvalidUsername, or ErrInvalidHostID.
//
// # Example
//
//	ep, _ := ParseEndpoint("127.0.0.1:2201", 22)
//	user, _ := ParseUsername("fleetop")
//	h, err := NewHost(HostSpec{ID: "node-1", Endpoint: ep, Username: user})
//	_, _ = h, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/flags.go:538 (direct call)
//   - internal/execution/execution_test.go:124 (direct call)
//   - internal/infra/discovery/discover.go:400 (direct call)
//   - internal/infra/inventory/sources.go:237 (direct call)
//   - internal/infra/inventory/sources.go:548 (direct call)
//   - internal/infra/inventory/sources.go:812 (direct call)
//   - internal/infra/ssh/client_test.go:1113 (direct call)
//   - internal/infra/ssh/client_test.go:1782 (direct call)
//   - internal/inventory/inventory_test.go:126 (direct call)
//   - internal/inventory/inventory_test.go:136 (direct call)
//   - internal/inventory/inventory_test.go:154 (direct call)
//   - internal/inventory/inventory_test.go:361 (direct call)
//   - internal/inventory/inventory_test.go:404 (direct call)
//   - internal/inventory/profile.go:1128 (direct call)
//   - internal/reporting/reporting_test.go:186 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func NewHost(spec HostSpec) (Host, error) {
	if spec.Endpoint.host == "" || spec.Endpoint.port == 0 {
		return Host{}, fmt.Errorf("host spec missing endpoint: %w", ErrInvalidEndpoint)
	}
	if spec.Username.v == "" {
		return Host{}, fmt.Errorf("host spec missing username: %w", ErrInvalidUsername)
	}
	id := strings.TrimSpace(spec.ID)
	if id == "" {
		id = spec.Endpoint.Address()
	}
	if !hostIDPattern.MatchString(id) {
		return Host{}, fmt.Errorf("host id %q: %w", id, ErrInvalidHostID)
	}

	var groups []string
	if len(spec.Groups) > 0 {
		seen := make(map[string]struct{}, len(spec.Groups))
		groups = make([]string, 0, len(spec.Groups))
		for _, g := range spec.Groups {
			gt := strings.TrimSpace(g)
			if gt == "" {
				continue
			}
			if _, ok := seen[gt]; !ok {
				seen[gt] = struct{}{}
				groups = append(groups, gt)
			}
		}
		slices.Sort(groups)
	}

	var tags map[string]string
	if len(spec.Tags) > 0 {
		tags = make(map[string]string, len(spec.Tags))
		for k, v := range spec.Tags {
			kt := strings.TrimSpace(k)
			if kt != "" {
				tags[kt] = strings.TrimSpace(v)
			}
		}
	}

	return Host{
		id:             id,
		endpoint:       spec.Endpoint,
		username:       spec.Username,
		groups:         groups,
		tags:           tags,
		keyPath:        strings.TrimSpace(spec.KeyPath),
		knownHostsPath: strings.TrimSpace(spec.KnownHostsPath),
		jumpHost:       spec.JumpHost,
	}, nil
}

// ID returns the unique identifier for this host within its Fleet.
//
// # Parameters
//
// None. Operates on the immutable Host entity.
//
// # Returns
//
// Stable host identifier string.
//
// # Example
//
//	_ = host.ID()
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/flags.go:539 (direct call)
//   - cmd/fleet/flags.go:1284 (direct call)
//   - cmd/fleet/flags.go:1315 (direct call)
//   - cmd/fleet/flags.go:1349 (direct call)
//   - internal/app/service_test.go:43 (direct call)
//   - internal/app/service_test.go:76 (direct call)
//   - internal/app/service_test.go:182 (direct call)
//   - internal/execution/execution.go:1028 (direct call)
//   - internal/execution/execution.go:1196 (direct call)
//   - internal/execution/execution.go:1259 (direct call)
//   - internal/execution/execution.go:2209 (direct call)
//   - internal/execution/execution.go:2259 (direct call)
//   - internal/execution/execution.go:2275 (direct call)
//   - internal/execution/execution_test.go:229 (direct call)
//   - internal/infra/discovery/discovery_test.go:272 (direct call)
//   - internal/infra/discovery/discovery_test.go:399 (direct call)
//   - internal/infra/ssh/client.go:373 (direct call)
//   - internal/infra/ssh/client.go:982 (direct call)
//   - internal/infra/ssh/client.go:1005 (direct call)
//   - internal/infra/ssh/client.go:1006 (direct call)
//   - internal/inventory/inventory_test.go:167 (direct call)
//   - internal/inventory/inventory_test.go:172 (direct call)
//   - internal/inventory/inventory_test.go:177 (direct call)
//   - internal/inventory/inventory_test.go:411 (direct call)
//   - internal/inventory/inventory_test.go:412 (direct call)
//   - internal/reporting/renderer.go:926 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (h Host) ID() string { return h.id }

// Endpoint returns the host's validated network endpoint.
//
// # Parameters
//
// None. Operates on the immutable Host entity.
//
// # Returns
//
// Endpoint value object.
//
// # Example
//
//	_ = host.Endpoint().Address()
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_trust.go:173 (direct call)
//   - cmd/fleet/cmd_trust.go:181 (direct call)
//   - cmd/fleet/flags.go:540 (direct call)
//   - cmd/fleet/flags.go:1285 (direct call)
//   - cmd/fleet/flags.go:1316 (direct call)
//   - cmd/fleet/flags.go:1350 (direct call)
//   - internal/app/service_test.go:44 (direct call)
//   - internal/app/service_test.go:77 (direct call)
//   - internal/app/service_test.go:183 (direct call)
//   - internal/execution/execution.go:1029 (direct call)
//   - internal/execution/execution.go:1032 (direct call)
//   - internal/execution/execution.go:1197 (direct call)
//   - internal/execution/execution.go:1262 (direct call)
//   - internal/execution/execution.go:2210 (direct call)
//   - internal/execution/execution.go:2260 (direct call)
//   - internal/execution/execution.go:2278 (direct call)
//   - internal/infra/discovery/discovery_test.go:839 (direct call)
//   - internal/infra/inventory/sources_test.go:283 (direct call)
//   - internal/infra/inventory/sources_test.go:554 (direct call)
//   - internal/infra/inventory/sources_test.go:555 (direct call)
//   - internal/infra/inventory/sources_test.go:589 (direct call)
//   - internal/infra/inventory/sources_test.go:639 (direct call)
//   - internal/infra/inventory/sources_test.go:673 (direct call)
//   - internal/infra/inventory/sources_test.go:908 (direct call)
//   - internal/infra/ssh/client.go:374 (direct call)
//   - internal/infra/ssh/client.go:455 (direct call)
//   - internal/infra/ssh/client.go:458 (direct call)
//   - internal/infra/ssh/client.go:463 (direct call)
//   - internal/infra/ssh/client.go:477 (direct call)
//   - internal/infra/ssh/client.go:484 (direct call)
//   - internal/infra/ssh/client.go:494 (direct call)
//   - internal/infra/ssh/client.go:577 (direct call)
//   - internal/infra/ssh/client.go:904 (direct call)
//   - internal/infra/ssh/client.go:905 (direct call)
//   - internal/infra/ssh/client.go:937 (direct call)
//   - internal/infra/ssh/client.go:943 (direct call)
//   - internal/infra/ssh/client.go:945 (direct call)
//   - internal/infra/ssh/client.go:983 (direct call)
//   - internal/infra/ssh/client.go:999 (direct call)
//   - internal/infra/ssh/client.go:1021 (direct call)
//   - internal/infra/ssh/client.go:1029 (direct call)
//   - internal/infra/ssh/client.go:1035 (direct call)
//   - internal/infra/ssh/client.go:1046 (direct call)
//   - internal/infra/ssh/client.go:1051 (direct call)
//   - internal/infra/ssh/client.go:1197 (direct call)
//   - internal/infra/ssh/client.go:1199 (direct call)
//   - internal/infra/ssh/client.go:1201 (direct call)
//   - internal/infra/ssh/client.go:1208 (direct call)
//   - internal/infra/ssh/client.go:1216 (direct call)
//   - internal/infra/ssh/client.go:1218 (direct call)
//   - internal/infra/ssh/client.go:1255 (direct call)
//   - internal/infra/ssh/client.go:1355 (direct call)
//   - internal/infra/ssh/client.go:1379 (direct call)
//   - internal/infra/ssh/client.go:1420 (direct call)
//   - internal/infra/ssh/client.go:2031 (direct call)
//   - internal/infra/ssh/client.go:2157 (direct call)
//   - internal/infra/ssh/client.go:2158 (direct call)
//   - internal/inventory/profile_test.go:197 (direct call)
//   - internal/inventory/profile_test.go:198 (direct call)
//   - internal/inventory/profile_test.go:200 (direct call)
//   - internal/inventory/profile_test.go:201 (direct call)
//   - internal/reporting/renderer.go:927 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (h Host) Endpoint() Endpoint { return h.endpoint }

// Username returns the host's validated remote SSH username.
//
// # Parameters
//
// None. Operates on the immutable Host entity.
//
// # Returns
//
// Username value object.
//
// # Example
//
//	_ = host.Username().String()
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/flags.go:541 (direct call)
//   - cmd/fleet/flags.go:1286 (direct call)
//   - cmd/fleet/flags.go:1317 (direct call)
//   - cmd/fleet/flags.go:1351 (direct call)
//   - internal/app/service_test.go:45 (direct call)
//   - internal/app/service_test.go:78 (direct call)
//   - internal/app/service_test.go:184 (direct call)
//   - internal/execution/execution.go:1030 (direct call)
//   - internal/execution/execution.go:1032 (direct call)
//   - internal/execution/execution.go:1198 (direct call)
//   - internal/execution/execution.go:1265 (direct call)
//   - internal/execution/execution.go:2211 (direct call)
//   - internal/execution/execution.go:2261 (direct call)
//   - internal/execution/execution.go:2281 (direct call)
//   - internal/infra/inventory/sources_test.go:283 (direct call)
//   - internal/infra/inventory/sources_test.go:551 (direct call)
//   - internal/infra/inventory/sources_test.go:552 (direct call)
//   - internal/infra/inventory/sources_test.go:908 (direct call)
//   - internal/infra/ssh/client.go:375 (direct call)
//   - internal/infra/ssh/client.go:984 (direct call)
//   - internal/infra/ssh/client.go:999 (direct call)
//   - internal/infra/ssh/client.go:1356 (direct call)
//   - internal/infra/ssh/client.go:2035 (direct call)
//   - internal/infra/ssh/client.go:2159 (direct call)
//   - internal/inventory/profile_test.go:200 (direct call)
//   - internal/inventory/profile_test.go:201 (direct call)
//   - internal/reporting/renderer.go:928 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (h Host) Username() Username { return h.username }

// KeyPath returns the optional per-host SSH private key file path override.
//
// # Parameters
//
// None. Operates on the immutable Host entity.
//
// # Returns
//
// Private key path override, or empty string when inheriting fleet defaults.
//
// # Example
//
//	_ = host.KeyPath()
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_trust.go:159 (direct call)
//   - cmd/fleet/flags.go:544 (direct call)
//   - internal/infra/inventory/sources_test.go:436 (direct call)
//   - internal/infra/inventory/sources_test.go:442 (direct call)
//   - internal/infra/inventory/sources_test.go:454 (direct call)
//   - internal/infra/inventory/sources_test.go:456 (direct call)
//   - internal/infra/inventory/sources_test.go:469 (direct call)
//   - internal/infra/inventory/sources_test.go:471 (direct call)
//   - internal/infra/inventory/sources_test.go:487 (direct call)
//   - internal/infra/inventory/sources_test.go:489 (direct call)
//   - internal/infra/ssh/client.go:854 (direct call)
//   - internal/infra/ssh/client.go:1137 (direct call)
//   - internal/infra/ssh/client.go:1139 (direct call)
//   - internal/inventory/profile_test.go:203 (direct call)
//   - internal/inventory/profile_test.go:204 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (h Host) KeyPath() string { return h.keyPath }

// KnownHostsPath returns the optional per-host known_hosts file path override.
//
// # Parameters
//
// None. Operates on the immutable Host entity.
//
// # Returns
//
// known_hosts path override, or empty string when inheriting fleet defaults.
//
// # Example
//
//	_ = host.KnownHostsPath()
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_trust.go:149 (direct call)
//   - cmd/fleet/flags.go:545 (direct call)
//   - cmd/fleet/flags.go:595 (direct call)
//   - cmd/fleet/flags.go:598 (direct call)
//   - internal/infra/inventory/sources_test.go:439 (direct call)
//   - internal/infra/inventory/sources_test.go:454 (direct call)
//   - internal/infra/inventory/sources_test.go:456 (direct call)
//   - internal/infra/inventory/sources_test.go:469 (direct call)
//   - internal/infra/inventory/sources_test.go:471 (direct call)
//   - internal/infra/inventory/sources_test.go:487 (direct call)
//   - internal/infra/inventory/sources_test.go:489 (direct call)
//   - internal/infra/ssh/client.go:844 (direct call)
//   - internal/infra/ssh/client.go:1168 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (h Host) KnownHostsPath() string { return h.knownHostsPath }

// JumpHost returns the optional SSH ProxyJump bastion configuration for this host.
//
// # Parameters
//
// None. Operates on the immutable Host entity.
//
// # Returns
//
// Immutable JumpHost value (IsZero() == true when direct connection is used).
//
// # Example
//
//	if !host.JumpHost().IsZero() {
//	    fmt.Println(host.JumpHost().String())
//	}
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/discovery_test.go:399 (direct call)
//   - internal/infra/discovery/discovery_test.go:400 (direct call)
//   - internal/infra/inventory/sources_test.go:286 (direct call)
//   - internal/infra/inventory/sources_test.go:290 (direct call)
//   - internal/infra/ssh/client.go:576 (direct call)
//   - internal/infra/ssh/client.go:841 (direct call)
//   - internal/infra/ssh/client.go:999 (direct call)
//   - internal/infra/ssh/client.go:1155 (direct call)
//   - internal/infra/ssh/client.go:2148 (direct call)
//   - internal/inventory/inventory_test.go:370 (direct call)
//   - internal/inventory/inventory_test.go:371 (direct call)
//   - internal/inventory/profile_test.go:47 (direct call)
//   - internal/inventory/profile_test.go:206 (direct call)
//   - internal/inventory/profile_test.go:207 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (h Host) JumpHost() JumpHost { return h.jumpHost }

// Groups returns a fresh sorted copy of the host's group memberships.
//
// # Parameters
//
// None. Operates on the immutable Host entity.
//
// # Returns
//
// Newly allocated slice of group names, or nil if none are assigned.
//
// # Example
//
//	groups := host.Groups()
//	_ = groups
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/flags.go:542 (direct call)
//   - internal/reporting/renderer.go:929 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (h Host) Groups() []string {
	if len(h.groups) == 0 {
		return nil
	}
	return slices.Clone(h.groups)
}

// Tags returns a fresh copy of the host's metadata key/value tags.
//
// # Parameters
//
// None. Operates on the immutable Host entity.
//
// # Returns
//
// Newly allocated map copy, or nil if the host has no tags.
//
// # Example
//
//	tags := host.Tags()
//	_ = tags
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/flags.go:543 (direct call)
//   - internal/reporting/renderer.go:930 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (h Host) Tags() map[string]string {
	if len(h.tags) == 0 {
		return nil
	}
	return maps.Clone(h.tags)
}

// HasGroup reports whether the host belongs to group (exact match).
//
// # Parameters
//
//   - group: Group name to match.
//
// # Returns
//
// true if group is present in the host's group list.
//
// # Example
//
//	_ = host.HasGroup("web")
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/inventory/inventory.go:1679 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (h Host) HasGroup(group string) bool {
	_, found := slices.BinarySearch(h.groups, group)
	return found
}

// HasTag reports whether the host carries tag key with value val.
// When val is empty, HasTag reports whether key exists with any value.
//
// # Parameters
//
//   - key: Tag key to look up.
//   - val: Expected tag value, or empty string to test key presence only.
//
// # Returns
//
// true when the tag predicate matches.
//
// # Example
//
//	_ = host.HasTag("env", "staging")
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/inventory/inventory.go:1682 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (h Host) HasTag(key, val string) bool {
	v, ok := h.tags[key]
	if !ok {
		return false
	}
	if val == "" {
		return true
	}
	return v == val
}

// Fleet is an immutable aggregate snapshot of target Host entities.
// Invariants enforced at construction: non-empty host list, unique Host IDs,
// unique Endpoint addresses, and deterministic host ordering.
type Fleet struct {
	name  string
	hosts []Host
}

// NewFleet validates and builds an immutable Fleet aggregate from hosts.
//
// # Parameters
//
//   - name: Logical fleet name; empty defaults to "default".
//   - hosts: Non-empty slice of valid Host entities with unique IDs and
//     unique Endpoint addresses. The slice is copied defensively.
//
// # Returns
//
// A valid Fleet aggregate, or zero Fleet and an error wrapping ErrEmptyFleet,
// ErrDuplicateHostID, or ErrDuplicateAddress.
//
// # Example
//
//	ep, _ := ParseEndpoint("127.0.0.1:2201", 22)
//	u, _ := ParseUsername("fleetop")
//	h, _ := NewHost(HostSpec{ID: "node-1", Endpoint: ep, Username: u})
//	f, err := NewFleet("e2e", []Host{h})
//	_, _ = f, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/flags.go:553 (direct call)
//   - internal/execution/execution_test.go:134 (direct call)
//   - internal/infra/discovery/discover.go:420 (direct call)
//   - internal/infra/inventory/sources.go:252 (direct call)
//   - internal/infra/inventory/sources.go:565 (direct call)
//   - internal/infra/inventory/sources.go:824 (direct call)
//   - internal/infra/ssh/client_test.go:2132 (direct call)
//   - internal/infra/ssh/regression_test.go:69 (direct call)
//   - internal/inventory/inventory_test.go:147 (direct call)
//   - internal/inventory/inventory_test.go:150 (direct call)
//   - internal/inventory/inventory_test.go:155 (direct call)
//   - internal/inventory/inventory_test.go:159 (direct call)
//   - internal/inventory/profile.go:1144 (direct call)
//   - internal/reporting/reporting_test.go:187 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func NewFleet(name string, hosts []Host) (Fleet, error) {
	if len(hosts) == 0 {
		return Fleet{}, ErrEmptyFleet
	}
	fleetName := strings.TrimSpace(name)
	if fleetName == "" {
		fleetName = "default"
	}

	seenIDs := make(map[string]struct{}, len(hosts))
	seenAddrs := make(map[string]struct{}, len(hosts))
	copied := make([]Host, 0, len(hosts))

	for _, h := range hosts {
		if h.id == "" || h.endpoint.host == "" || h.username.v == "" {
			return Fleet{}, fmt.Errorf("uninitialized host in fleet %q: %w", fleetName, ErrInvalidHostID)
		}
		if _, dup := seenIDs[h.id]; dup {
			return Fleet{}, fmt.Errorf("host id %q in fleet %q: %w", h.id, fleetName, ErrDuplicateHostID)
		}
		addr := h.endpoint.Address()
		if _, dup := seenAddrs[addr]; dup {
			return Fleet{}, fmt.Errorf("address %q in fleet %q: %w", addr, fleetName, ErrDuplicateAddress)
		}
		seenIDs[h.id] = struct{}{}
		seenAddrs[addr] = struct{}{}
		copied = append(copied, h)
	}

	return Fleet{
		name:  fleetName,
		hosts: copied,
	}, nil
}

// Name returns the logical fleet name.
//
// # Parameters
//
// None. Operates on the immutable Fleet aggregate.
//
// # Returns
//
// Non-empty fleet name for a valid Fleet.
//
// # Example
//
//	_ = fleet.Name()
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_copy.go:142 (direct call)
//   - cmd/fleet/cmd_run.go:180 (direct call)
//   - cmd/fleet/flags.go:553 (direct call)
//   - internal/execution/execution.go:467 (direct call)
//   - internal/execution/execution.go:1777 (direct call)
//   - internal/infra/inventory/sources_test.go:279 (direct call)
//   - internal/infra/inventory/sources_test.go:280 (direct call)
//   - internal/inventory/profile_test.go:47 (direct call)
//   - internal/reporting/renderer.go:934 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (f Fleet) Name() string { return f.name }

// Len returns the number of hosts in the fleet.
//
// # Parameters
//
// None. Operates on the immutable Fleet aggregate.
//
// # Returns
//
// Host count.
//
// # Example
//
//	_ = fleet.Len()
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_copy.go:142 (direct call)
//   - cmd/fleet/cmd_run.go:180 (direct call)
//   - cmd/fleet/flags.go:592 (direct call)
//   - internal/app/service_test.go:111 (direct call)
//   - internal/app/service_test.go:112 (direct call)
//   - internal/execution/execution.go:457 (direct call)
//   - internal/execution/execution.go:464 (direct call)
//   - internal/execution/execution.go:1767 (direct call)
//   - internal/execution/execution.go:1774 (direct call)
//   - internal/infra/discovery/discovery_test.go:157 (direct call)
//   - internal/infra/discovery/discovery_test.go:158 (direct call)
//   - internal/infra/discovery/discovery_test.go:272 (direct call)
//   - internal/infra/discovery/discovery_test.go:395 (direct call)
//   - internal/infra/discovery/discovery_test.go:396 (direct call)
//   - internal/infra/discovery/discovery_test.go:839 (direct call)
//   - internal/infra/inventory/sources_test.go:279 (direct call)
//   - internal/infra/inventory/sources_test.go:280 (direct call)
//   - internal/infra/inventory/sources_test.go:548 (direct call)
//   - internal/infra/inventory/sources_test.go:549 (direct call)
//   - internal/infra/inventory/sources_test.go:585 (direct call)
//   - internal/infra/inventory/sources_test.go:586 (direct call)
//   - internal/infra/inventory/sources_test.go:589 (direct call)
//   - internal/infra/inventory/sources_test.go:590 (direct call)
//   - internal/infra/inventory/sources_test.go:636 (direct call)
//   - internal/infra/inventory/sources_test.go:637 (direct call)
//   - internal/infra/inventory/sources_test.go:673 (direct call)
//   - internal/infra/inventory/sources_test.go:674 (direct call)
//   - internal/infra/inventory/sources_test.go:904 (direct call)
//   - internal/inventory/inventory_test.go:172 (direct call)
//   - internal/inventory/inventory_test.go:173 (direct call)
//   - internal/inventory/inventory_test.go:177 (direct call)
//   - internal/inventory/inventory_test.go:178 (direct call)
//   - internal/inventory/profile_test.go:47 (direct call)
//   - internal/inventory/profile_test.go:193 (direct call)
//   - internal/inventory/profile_test.go:194 (direct call)
//   - internal/reporting/renderer.go:935 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (f Fleet) Len() int { return len(f.hosts) }

// Hosts returns a defensive copy of all Host entities in fleet order.
//
// # Parameters
//
// None. Operates on the immutable Fleet aggregate.
//
// # Returns
//
// Newly allocated slice of Host values.
//
// # Example
//
//	for _, h := range fleet.Hosts() {
//	    fmt.Println(h.ID(), h.Endpoint())
//	}
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_trust.go:146 (direct call)
//   - cmd/fleet/flags.go:535 (direct call)
//   - cmd/fleet/flags.go:594 (direct call)
//   - internal/execution/execution.go:1134 (direct call)
//   - internal/execution/execution.go:2153 (direct call)
//   - internal/infra/discovery/discovery_test.go:272 (direct call)
//   - internal/infra/discovery/discovery_test.go:273 (direct call)
//   - internal/infra/discovery/discovery_test.go:398 (direct call)
//   - internal/infra/discovery/discovery_test.go:839 (direct call)
//   - internal/infra/inventory/sources_test.go:282 (direct call)
//   - internal/infra/inventory/sources_test.go:289 (direct call)
//   - internal/infra/inventory/sources_test.go:436 (direct call)
//   - internal/infra/inventory/sources_test.go:439 (direct call)
//   - internal/infra/inventory/sources_test.go:442 (direct call)
//   - internal/infra/inventory/sources_test.go:454 (direct call)
//   - internal/infra/inventory/sources_test.go:456 (direct call)
//   - internal/infra/inventory/sources_test.go:469 (direct call)
//   - internal/infra/inventory/sources_test.go:471 (direct call)
//   - internal/infra/inventory/sources_test.go:487 (direct call)
//   - internal/infra/inventory/sources_test.go:489 (direct call)
//   - internal/infra/inventory/sources_test.go:551 (direct call)
//   - internal/infra/inventory/sources_test.go:552 (direct call)
//   - internal/infra/inventory/sources_test.go:554 (direct call)
//   - internal/infra/inventory/sources_test.go:555 (direct call)
//   - internal/infra/inventory/sources_test.go:589 (direct call)
//   - internal/infra/inventory/sources_test.go:639 (direct call)
//   - internal/infra/inventory/sources_test.go:640 (direct call)
//   - internal/infra/inventory/sources_test.go:673 (direct call)
//   - internal/infra/inventory/sources_test.go:674 (direct call)
//   - internal/infra/inventory/sources_test.go:907 (direct call)
//   - internal/inventory/inventory_test.go:165 (direct call)
//   - internal/inventory/inventory_test.go:167 (direct call)
//   - internal/inventory/inventory_test.go:172 (direct call)
//   - internal/inventory/inventory_test.go:177 (direct call)
//   - internal/inventory/profile_test.go:47 (direct call)
//   - internal/inventory/profile_test.go:196 (direct call)
//   - internal/reporting/renderer.go:922 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (f Fleet) Hosts() []Host {
	return slices.Clone(f.hosts)
}

// Filter returns a new Fleet containing only hosts matching optional group and
// tag predicates. Empty group or empty tagKey skips that predicate.
//
// # Parameters
//
//   - group: Optional group name filter; empty matches all groups.
//   - tagKey: Optional tag key filter; empty matches all tags.
//   - tagVal: Optional tag value filter paired with tagKey; empty matches any value.
//
// # Returns
//
// A filtered Fleet aggregate, or ErrEmptyFleet if no hosts match.
//
// # Example
//
//	subset, err := fleet.Filter("web", "env", "prod")
//	_, _ = subset, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/app/service.go:230 (direct call)
//   - internal/inventory/inventory_test.go:171 (direct call)
//   - internal/inventory/inventory_test.go:176 (direct call)
//   - internal/inventory/inventory_test.go:181 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (f Fleet) Filter(group, tagKey, tagVal string) (Fleet, error) {
	if group == "" && tagKey == "" {
		return f, nil
	}
	matched := make([]Host, 0, len(f.hosts))
	for _, h := range f.hosts {
		if group != "" && !h.HasGroup(group) {
			continue
		}
		if tagKey != "" && !h.HasTag(tagKey, tagVal) {
			continue
		}
		matched = append(matched, h)
	}
	if len(matched) == 0 {
		return Fleet{}, fmt.Errorf("filter group=%q tag=%q=%q: %w", group, tagKey, tagVal, ErrEmptyFleet)
	}
	return Fleet{
		name:  f.name,
		hosts: matched,
	}, nil
}

// HostSource is the domain port for loading a validated Fleet aggregate from
// an external inventory source (YAML file, inline CSV, or Terraform outputs).
type HostSource interface {
	Load(ctx context.Context) (Fleet, error)
}
