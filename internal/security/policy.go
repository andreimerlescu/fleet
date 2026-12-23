package security

import (
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"github.com/andreimerlescu/fleet/internal/strictyaml"
)

// maxCommandBytes limits a single remote command payload to guard against
// accidental huge payloads or abuse.
const maxCommandBytes = 16 << 10

// maxPolicyFileBytes limits policy YAML files read from disk.
const maxPolicyFileBytes = 256 << 10

// Sentinel errors returned by CommandPolicy and HostKeyPolicy validation.
var (
	ErrEmptyCommand    = errors.New("command is empty")
	ErrCommandTooLong  = errors.New("command exceeds maximum length")
	ErrInvalidCommand  = errors.New("command contains disallowed control characters")
	ErrCommandDenied   = errors.New("command denied by security policy")
	ErrInvalidPolicy   = errors.New("invalid security policy")
	ErrHostKeyRequired = errors.New("host key verification source is required")
	ErrInvalidPin      = errors.New("invalid SSH host key SHA-256 pin")
	ErrMissingBinary   = errors.New("required runtime binary not installed")
)

// PolicyDecision records the outcome of evaluating a remote command against a
// CommandPolicy.
type PolicyDecision struct {
	Allowed bool
	Reason  string
}

// CommandPolicy is an immutable value object that validates remote commands
// before dispatch. By default it rejects empty commands, oversized commands,
// NUL bytes, and raw terminal escape / carriage-return control characters.
// When AllowPatterns is non-empty, commands must match at least one allow rule;
// DenyPatterns always take precedence over AllowPatterns.
type CommandPolicy struct {
	allowPatterns []*regexp.Regexp
	denyPatterns  []*regexp.Regexp
	allowRaw      []string
	denyRaw       []string
}

// DefaultCommandPolicy returns a baseline CommandPolicy with no custom allow or
// deny regexes while still enforcing hygiene checks (non-empty, bounded length,
// no NUL/control bytes).
//
// # Parameters
//
// None.
//
// # Returns
//
// An immutable CommandPolicy safe for concurrent Evaluate calls.
//
// # Example
//
//	pol := DefaultCommandPolicy()
//	dec, err := pol.Evaluate("sudo date")
//	_, _ = dec, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_run.go:107 (direct call)
//   - internal/execution/execution_test.go:196 (direct call)
//   - internal/execution/execution_test.go:292 (direct call)
//   - internal/execution/execution_test.go:383 (direct call)
//   - internal/execution/execution_test.go:471 (direct call)
//   - internal/execution/execution_test.go:667 (direct call)
//   - internal/infra/ssh/client_test.go:1296 (direct call)
//   - internal/infra/ssh/client_test.go:1304 (direct call)
//   - internal/infra/ssh/client_test.go:1312 (direct call)
//   - internal/infra/ssh/client_test.go:1323 (direct call)
//   - internal/infra/ssh/client_test.go:1584 (direct call)
//   - internal/infra/ssh/client_test.go:1690 (direct call)
//   - internal/infra/ssh/client_test.go:1697 (direct call)
//   - internal/infra/ssh/client_test.go:1990 (direct call)
//   - internal/infra/ssh/client_test.go:2011 (direct call)
//   - internal/infra/ssh/client_test.go:2142 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func DefaultCommandPolicy() CommandPolicy {
	return CommandPolicy{}
}

// NewCommandPolicy compiles allow and deny regular expressions into an
// immutable CommandPolicy. Deny patterns are evaluated before allow patterns.
//
// # Parameters
//
//   - allowPatterns: Optional RE2 regex strings. When non-empty, every command
//     must match at least one pattern. The caller's slice is copied.
//   - denyPatterns: Optional RE2 regex strings that unconditionally reject
//     matching commands. The caller's slice is copied.
//
// # Returns
//
// A compiled CommandPolicy, or zero CommandPolicy and an error wrapping
// ErrInvalidPolicy if any pattern is empty or fails to compile.
//
// # Example
//
//	pol, err := NewCommandPolicy([]string{`^sudo (date|ls)(\s|$)`}, []string{`rm\s+-rf`})
//	if err != nil {
//	    return err
//	}
//	_, err = pol.Evaluate("sudo date")
//	_ = err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/app/service_test.go:129 (direct call)
//   - internal/execution/execution_test.go:160 (direct call)
//   - internal/security/policy.go:233 (direct call)
//   - internal/security/security_test.go:479 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func NewCommandPolicy(allowPatterns, denyPatterns []string) (CommandPolicy, error) {
	compiledAllow, copiedAllow, err := compilePatterns("allow", allowPatterns)
	if err != nil {
		return CommandPolicy{}, err
	}
	compiledDeny, copiedDeny, err := compilePatterns("deny", denyPatterns)
	if err != nil {
		return CommandPolicy{}, err
	}
	return CommandPolicy{
		allowPatterns: compiledAllow,
		denyPatterns:  compiledDeny,
		allowRaw:      copiedAllow,
		denyRaw:       copiedDeny,
	}, nil
}

// LoadCommandPolicyFile reads a strict YAML policy file from path (expanding
// a leading "~/" via ExpandHomePath) and returns a compiled CommandPolicy.
// Unknown YAML keys, duplicate keys, non-sequence/non-scalar rule entries, and
// unsupported YAML constructs fail closed with ErrInvalidPolicy.
//
// # Parameters
//
//   - path: Filesystem path (optionally starting with "~/") to a YAML policy
//     file containing allow_patterns and/or deny_patterns.
//
// # Returns
//
// A compiled CommandPolicy, or an error wrapping ErrInvalidPolicy (and
// ErrInvalidPath or strictyaml errors where applicable) or OS I/O errors.
//
// # Example
//
//	pol, err := LoadCommandPolicyFile("deploy/policy.example.yaml")
//	if err != nil {
//	    return err
//	}
//	_, _ = pol.Evaluate("sudo date")
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_run.go:109 (direct call)
//   - internal/security/security_test.go:305 (direct call)
//   - internal/security/security_test.go:341 (direct call)
//   - internal/security/security_test.go:591 (direct call)
//   - internal/security/security_test.go:600 (direct call)
//   - internal/security/security_test.go:617 (direct call)
//   - internal/security/security_test.go:626 (direct call)
//   - internal/security/security_test.go:631 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func LoadCommandPolicyFile(path string) (CommandPolicy, error) {
	expanded, err := ExpandHomePath(path)
	if err != nil {
		return CommandPolicy{}, fmt.Errorf("load command policy %q: %w: %w", path, ErrInvalidPolicy, err)
	}
	if expanded == "" {
		return CommandPolicy{}, fmt.Errorf("load command policy: %w: empty path", ErrInvalidPolicy)
	}
	f, err := os.Open(expanded)
	if err != nil {
		return CommandPolicy{}, fmt.Errorf("open command policy %q: %w", expanded, err)
	}
	defer f.Close() // Read-only handle; close error does not alter read contents.

	fi, err := f.Stat()
	if err != nil {
		return CommandPolicy{}, fmt.Errorf("stat command policy %q: %w", expanded, err)
	}
	if !fi.Mode().IsRegular() {
		return CommandPolicy{}, fmt.Errorf("command policy %q is not a regular file: %w", expanded, ErrInvalidPolicy)
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxPolicyFileBytes+1))
	if err != nil {
		return CommandPolicy{}, fmt.Errorf("read command policy %q: %w", expanded, err)
	}
	if int64(len(raw)) > maxPolicyFileBytes {
		return CommandPolicy{}, fmt.Errorf("command policy %q exceeds %d bytes: %w", expanded, maxPolicyFileBytes, ErrInvalidPolicy)
	}

	root, err := strictyaml.Parse(raw)
	if err != nil {
		return CommandPolicy{}, fmt.Errorf("decode command policy %q: %w: %w", expanded, ErrInvalidPolicy, err)
	}
	if err := strictyaml.RejectUnknownKeys(root, "allow_patterns", "deny_patterns"); err != nil {
		return CommandPolicy{}, fmt.Errorf("decode command policy %q: %w: %w", expanded, ErrInvalidPolicy, err)
	}

	var allowPatterns, denyPatterns []string
	if root.Kind == strictyaml.KindMap {
		allowPatterns, err = root.Map["allow_patterns"].StringSlice()
		if err != nil {
			return CommandPolicy{}, fmt.Errorf("decode command policy %q allow_patterns: %w: %w", expanded, ErrInvalidPolicy, err)
		}
		denyPatterns, err = root.Map["deny_patterns"].StringSlice()
		if err != nil {
			return CommandPolicy{}, fmt.Errorf("decode command policy %q deny_patterns: %w: %w", expanded, ErrInvalidPolicy, err)
		}
	}
	return NewCommandPolicy(allowPatterns, denyPatterns)
}

// Evaluate validates raw against baseline hygiene rules and configured deny
// and allow regexes. It is safe for concurrent use across goroutines.
//
// # Parameters
//
//   - raw: Remote command string to check prior to SSH dispatch.
//
// # Returns
//
// PolicyDecision{Allowed: true} and nil error if permitted; otherwise
// PolicyDecision{Allowed: false, Reason: ...} with an error matching
// ErrEmptyCommand, ErrCommandTooLong, ErrInvalidCommand, or ErrCommandDenied.
//
// # Example
//
//	pol := DefaultCommandPolicy()
//	dec, err := pol.Evaluate("sudo ls /")
//	if err != nil || !dec.Allowed {
//	    return err
//	}
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_run.go:135 (direct call)
//   - internal/execution/execution.go:140 (direct call)
//   - internal/security/security_test.go:327 (direct call)
//   - internal/security/security_test.go:487 (direct call)
//   - internal/security/security_test.go:595 (direct call)
//   - internal/security/security_test.go:604 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (p CommandPolicy) Evaluate(raw string) (PolicyDecision, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return PolicyDecision{Allowed: false, Reason: "empty command"}, ErrEmptyCommand
	}
	if len(raw) > maxCommandBytes {
		return PolicyDecision{Allowed: false, Reason: "command exceeds maximum byte length"}, ErrCommandTooLong
	}
	// Reject NUL, CR, DEL, and non-tab/non-LF ASCII control characters so
	// commands cannot inject terminal escapes or spoof audit output.
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if b == 0 || b == '\r' || b == 0x7f || (b < 0x20 && b != '\t' && b != '\n') {
			return PolicyDecision{
				Allowed: false,
				Reason:  fmt.Sprintf("disallowed control byte 0x%02x at offset %d", b, i),
			}, ErrInvalidCommand
		}
	}

	for i, re := range p.denyPatterns {
		if re.MatchString(trimmed) {
			return PolicyDecision{
				Allowed: false,
				Reason:  fmt.Sprintf("matched deny rule #%d (%s)", i+1, p.denyRaw[i]),
			}, fmt.Errorf("command matched deny pattern %q: %w", p.denyRaw[i], ErrCommandDenied)
		}
	}

	if len(p.allowPatterns) > 0 {
		for _, re := range p.allowPatterns {
			if re.MatchString(trimmed) {
				return PolicyDecision{Allowed: true, Reason: "matched allow rule"}, nil
			}
		}
		return PolicyDecision{
			Allowed: false,
			Reason:  "command did not match any configured allow rule",
		}, fmt.Errorf("command not matched by allowlist: %w", ErrCommandDenied)
	}

	return PolicyDecision{Allowed: true, Reason: "passed baseline policy"}, nil
}

// compilePatterns validates and compiles a slice of RE2 pattern strings.
//
// # Parameters
//
//   - kind: Label ("allow" or "deny") for diagnostics.
//   - patterns: Slice of regex expressions; empty entries are rejected.
//
// # Returns
//
// Compiled regex slice, defensive copy of raw strings, and any error matching
// ErrInvalidPolicy.
//
// # Example
//
//	compiled, copied, err := compilePatterns("allow", []string{`^date$`})
//	_, _, _ = compiled, copied, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/security/policy.go:131 (direct call)
//   - internal/security/policy.go:135 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func compilePatterns(kind string, patterns []string) ([]*regexp.Regexp, []string, error) {
	if len(patterns) == 0 {
		return nil, nil, nil
	}
	compiled := make([]*regexp.Regexp, 0, len(patterns))
	copied := make([]string, 0, len(patterns))
	for i, pat := range patterns {
		if strings.TrimSpace(pat) == "" {
			return nil, nil, fmt.Errorf("%s pattern #%d is empty: %w", kind, i+1, ErrInvalidPolicy)
		}
		re, err := regexp.Compile(pat)
		if err != nil {
			return nil, nil, fmt.Errorf("compile %s pattern #%d (%q): %w: %w", kind, i+1, pat, ErrInvalidPolicy, err)
		}
		compiled = append(compiled, re)
		copied = append(copied, pat)
	}
	return compiled, copied, nil
}

// HostKeyMode enumerates supported SSH server identity verification strategies.
// Insecure host-key bypass is intentionally absent from this enum.
type HostKeyMode string

const (
	// HostKeyModeStrict verifies every remote server against an OpenSSH known_hosts file.
	HostKeyModeStrict HostKeyMode = "known_hosts"
	// HostKeyModePinned verifies every remote server against explicit SHA-256 fingerprints.
	HostKeyModePinned HostKeyMode = "pinned"
)

// HostKeyPolicy is an immutable value object configuring strict SSH host key
// verification. Construction fails closed unless a valid known_hosts file path
// or non-empty SHA-256 fingerprint pin map is provided.
type HostKeyPolicy struct {
	mode           HostKeyMode
	knownHostsPath string
	pins           map[string]string
}

// NewStrictHostKeyPolicy creates a HostKeyPolicy requiring verification against
// the OpenSSH known_hosts file at path.
//
// # Parameters
//
//   - knownHostsPath: Non-empty filesystem path to a readable known_hosts file.
//
// # Returns
//
// An immutable HostKeyPolicy in HostKeyModeStrict, or ErrHostKeyRequired when
// knownHostsPath is blank.
//
// # Example
//
//	hk, err := NewStrictHostKeyPolicy("/home/op/.ssh/known_hosts")
//	if err != nil {
//	    return err
//	}
//	fmt.Println(hk.Mode()) // known_hosts
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/flags.go:589 (direct call)
//   - cmd/fleet/flags.go:602 (direct call)
//   - cmd/fleet/flags.go:619 (direct call)
//   - internal/infra/ssh/client_test.go:1149 (direct call)
//   - internal/infra/ssh/client_test.go:1223 (direct call)
//   - internal/infra/ssh/client_test.go:1267 (direct call)
//   - internal/infra/ssh/client_test.go:1392 (direct call)
//   - internal/infra/ssh/client_test.go:1574 (direct call)
//   - internal/infra/ssh/client_test.go:1618 (direct call)
//   - internal/infra/ssh/client_test.go:1675 (direct call)
//   - internal/infra/ssh/client_test.go:1761 (direct call)
//   - internal/infra/ssh/client_test.go:1820 (direct call)
//   - internal/infra/ssh/client_test.go:1969 (direct call)
//   - internal/infra/ssh/client_test.go:2114 (direct call)
//   - internal/security/security_test.go:366 (direct call)
//   - internal/security/security_test.go:369 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func NewStrictHostKeyPolicy(knownHostsPath string) (HostKeyPolicy, error) {
	cleaned := strings.TrimSpace(knownHostsPath)
	if cleaned == "" {
		return HostKeyPolicy{}, fmt.Errorf("known_hosts path missing: %w", ErrHostKeyRequired)
	}
	return HostKeyPolicy{
		mode:           HostKeyModeStrict,
		knownHostsPath: cleaned,
	}, nil
}

// NewPinnedHostKeyPolicy creates a HostKeyPolicy that accepts only remote hosts
// whose server key matches the SHA-256 fingerprint pinned for their host:port.
//
// # Parameters
//
//   - pins: Non-empty map of normalized "host:port" addresses to "SHA256:..."
//     fingerprints. The map is copied defensively.
//
// # Returns
//
// An immutable HostKeyPolicy in HostKeyModePinned, or an error matching
// ErrHostKeyRequired or ErrInvalidPin.
//
// # Example
//
//	hk, err := NewPinnedHostKeyPolicy(map[string]string{
//	    "127.0.0.1:2201": "SHA256:abcdef0123456789",
//	})
//	_, _ = hk, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client_test.go:1452 (direct call)
//   - internal/infra/ssh/client_test.go:1468 (direct call)
//   - internal/infra/ssh/client_test.go:1482 (direct call)
//   - internal/infra/ssh/client_test.go:1496 (direct call)
//   - internal/infra/ssh/client_test.go:1512 (direct call)
//   - internal/infra/ssh/regression_test.go:45 (direct call)
//   - internal/security/security_test.go:377 (direct call)
//   - internal/security/security_test.go:380 (direct call)
//   - internal/security/security_test.go:383 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func NewPinnedHostKeyPolicy(pins map[string]string) (HostKeyPolicy, error) {
	if len(pins) == 0 {
		return HostKeyPolicy{}, fmt.Errorf("fingerprint pin map is empty: %w", ErrHostKeyRequired)
	}
	copied := make(map[string]string, len(pins))
	for addr, fp := range pins {
		a := strings.TrimSpace(addr)
		f := strings.TrimSpace(fp)
		if a == "" || !strings.HasPrefix(f, "SHA256:") || len(f) <= len("SHA256:") {
			return HostKeyPolicy{}, fmt.Errorf("pin for %q: %w", addr, ErrInvalidPin)
		}
		copied[a] = f
	}
	return HostKeyPolicy{
		mode: HostKeyModePinned,
		pins: copied,
	}, nil
}

// Mode returns the verification strategy configured on the receiver.
//
// # Parameters
//
// None. Operates on the immutable HostKeyPolicy value.
//
// # Returns
//
// HostKeyModeStrict or HostKeyModePinned (or empty string for zero value).
//
// # Example
//
//	hk, _ := NewStrictHostKeyPolicy("/etc/ssh/known_hosts")
//	_ = hk.Mode()
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:192 (direct call)
//   - internal/infra/ssh/client.go:195 (direct call)
//   - internal/infra/ssh/client.go:1166 (direct call)
//   - internal/security/security_test.go:373 (direct call)
//   - internal/security/security_test.go:374 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (p HostKeyPolicy) Mode() HostKeyMode {
	return p.mode
}

// KnownHostsPath returns the configured OpenSSH known_hosts path.
//
// # Parameters
//
// None. Operates on the immutable HostKeyPolicy value.
//
// # Returns
//
// The known_hosts file path when Mode() == HostKeyModeStrict, or empty string.
//
// # Example
//
//	hk, _ := NewStrictHostKeyPolicy("/etc/ssh/known_hosts")
//	_ = hk.KnownHostsPath()
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:197 (direct call)
//   - internal/infra/ssh/client.go:529 (direct call)
//   - internal/infra/ssh/client.go:1168 (direct call)
//   - internal/security/security_test.go:373 (direct call)
//   - internal/security/security_test.go:374 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (p HostKeyPolicy) KnownHostsPath() string {
	return p.knownHostsPath
}

// PinFor returns the pinned SHA-256 host-key fingerprint for addr, if present.
//
// # Parameters
//
//   - addr: Normalized "host:port" target address.
//
// # Returns
//
// The pinned fingerprint and true if configured, or empty string and false.
//
// # Example
//
//	hk, _ := NewPinnedHostKeyPolicy(map[string]string{"127.0.0.1:2201": "SHA256:abc"})
//	fp, ok := hk.PinFor("127.0.0.1:2201")
//	_, _ = fp, ok
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:2233 (direct call)
//   - internal/infra/ssh/client.go:2237 (direct call)
//   - internal/infra/ssh/client.go:2241 (direct call)
//   - internal/security/security_test.go:387 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (p HostKeyPolicy) PinFor(addr string) (string, bool) {
	if p.pins == nil {
		return "", false
	}
	fp, ok := p.pins[addr]
	return fp, ok
}
