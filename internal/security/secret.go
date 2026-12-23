// Package security defines the security posture bounded context for fleet,
// including redacting secrets, 0600 credential file validation, extensible
// secret-provider ports, SSH host-key verification policies, and remote command
// execution guardrails.
package security

import (
	"context"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
)

// Placeholder is emitted by every formatting, JSON, text, and structured-log
// path of a Secret so credential material cannot be disclosed accidentally.
const Placeholder = "[REDACTED]"

// maxSecretBytes caps credential and private-key reads so a misconfigured path
// pointing at a large file or device cannot exhaust memory.
const maxSecretBytes = 64 << 10

// Sentinel errors returned by secret resolution and validation. None of these
// errors or their wrappers embed raw credential bytes.
var (
	ErrNotSet         = errors.New("secret not set")
	ErrEmpty          = errors.New("secret is empty")
	ErrPlaceholder    = errors.New("secret looks like a placeholder")
	ErrTooLarge       = errors.New("secret source exceeds size limit")
	ErrPermissions    = errors.New("secret file permissions too open (require 0600 or stricter)")
	ErrNotRegular     = errors.New("secret source is not a regular file")
	ErrInvalidRequest = errors.New("invalid secret request")
)

// Secret is an immutable value object holding a sensitive credential string.
// Every standard formatting, JSON, text, and slog path emits Placeholder.
// Call Reveal only at the single point where raw bytes are handed to a
// cryptographic or transport primitive.
type Secret struct {
	v string
}

// NewSecret wraps raw in a redacting Secret value object.
// Callers should obtain raw exclusively from validated runtime sources such as
// LocalSecretProvider rather than literals or CLI flag values.
//
// # Parameters
//
//   - raw: Sensitive string to encapsulate. An empty string yields a zero Secret.
//
// # Returns
//
// A Secret whose String, GoString, Format, MarshalText, MarshalJSON, and
// LogValue methods always render Placeholder.
//
// # Example
//
//	s := NewSecret("runtime-token-value")
//	fmt.Println(s.String()) // [REDACTED]
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/main_test.go:1653 (direct call)
//   - cmd/fleet/main_test.go:1654 (direct call)
//   - internal/infra/inventory/sources_test.go:692 (direct call)
//   - internal/infra/inventory/sources_test.go:809 (direct call)
//   - internal/infra/ssh/client_test.go:1679 (direct call)
//   - internal/reporting/reporting_test.go:69 (direct call)
//   - internal/reporting/reporting_test.go:445 (direct call)
//   - internal/reporting/reporting_test.go:446 (direct call)
//   - internal/security/security_test.go:38 (direct call)
//   - internal/security/security_test.go:70 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func NewSecret(raw string) Secret {
	return Secret{v: raw}
}

// Reveal returns the raw credential value stored in the receiver.
// Never pass the returned string to logs, formatted errors, CLI help, or
// long-lived telemetry attributes.
//
// # Parameters
//
// None. Operates on the immutable Secret value.
//
// # Returns
//
// The underlying raw secret string, or empty string for the zero Secret.
//
// # Example
//
//	s := NewSecret("runtime-token-value")
//	_ = s.Reveal()
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/flags.go:879 (direct call)
//   - internal/infra/inventory/sources.go:733 (direct call)
//   - internal/infra/ssh/client.go:1829 (direct call)
//   - internal/infra/ssh/client.go:2508 (direct call)
//   - internal/reporting/renderer.go:712 (direct call)
//   - internal/security/security_test.go:74 (direct call)
//   - internal/security/security_test.go:184 (direct call)
//   - internal/security/security_test.go:185 (direct call)
//   - internal/security/security_test.go:197 (direct call)
//   - internal/security/security_test.go:198 (direct call)
//   - internal/security/security_test.go:210 (direct call)
//   - internal/security/security_test.go:211 (direct call)
//   - internal/security/security_test.go:224 (direct call)
//   - internal/security/security_test.go:225 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (s Secret) Reveal() string {
	return s.v
}

// IsZero reports whether the Secret holds no value.
//
// # Parameters
//
// None. Operates on the immutable Secret value.
//
// # Returns
//
// true when the receiver contains the empty string; false otherwise.
//
// # Example
//
//	var s Secret
//	fmt.Println(s.IsZero()) // true
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/flags.go:878 (direct call)
//   - internal/infra/inventory/sources.go:731 (direct call)
//   - internal/infra/ssh/client.go:886 (direct call)
//   - internal/infra/ssh/client.go:895 (direct call)
//   - internal/infra/ssh/client.go:1285 (direct call)
//   - internal/infra/ssh/client.go:1297 (direct call)
//   - internal/infra/ssh/client.go:2505 (direct call)
//   - internal/reporting/renderer.go:711 (direct call)
//   - internal/security/security_test.go:71 (direct call)
//   - internal/security/security_test.go:419 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (s Secret) IsZero() bool {
	return s.v == ""
}

// String implements fmt.Stringer and always returns Placeholder.
//
// # Parameters
//
// None. Operates on the immutable Secret value.
//
// # Returns
//
// Placeholder ("[REDACTED]").
//
// # Example
//
//	s := NewSecret("runtime-token-value")
//	fmt.Println(s.String()) // [REDACTED]
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/inventory/sources_test.go:812 (direct call)
//   - internal/security/security_test.go:39 (direct call)
//   - internal/security/security_test.go:84 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (Secret) String() string {
	return Placeholder
}

// GoString implements fmt.GoStringer so %#v formatting never reveals raw text.
//
// # Parameters
//
// None. Operates on the immutable Secret value.
//
// # Returns
//
// A redacted Go-syntax representation containing Placeholder.
//
// # Example
//
//	s := NewSecret("runtime-token-value")
//	fmt.Println(s.GoString()) // security.Secret{[REDACTED]}
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/security/security_test.go:85 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (Secret) GoString() string {
	return "security.Secret{" + Placeholder + "}"
}

// Format implements fmt.Formatter so every fmt verb (%v, %+v, %#v, %s, %q, %x)
// writes Placeholder instead of reflecting over unexported fields.
//
// # Parameters
//
//   - f: Destination fmt.State provided by the fmt package.
//   - verb: Format verb rune; ignored because every verb renders Placeholder.
//
// # Returns
//
// None. Writes Placeholder directly to f.
//
// # Example
//
//	s := NewSecret("runtime-token-value")
//	fmt.Printf("%+v\n", s) // [REDACTED]
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - No statically resolvable in-repo references found in the stated scope.
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (Secret) Format(f fmt.State, _ rune) {
	// Write failure on fmt.State cannot be returned through fmt.Formatter;
	// fmt.State tracks internal buffer errors on its own.
	_, _ = io.WriteString(f, Placeholder)
}

// MarshalText implements encoding.TextMarshaler and emits Placeholder.
//
// # Parameters
//
// None. Operates on the immutable Secret value.
//
// # Returns
//
// A new byte slice containing Placeholder and a nil error.
//
// # Example
//
//	s := NewSecret("runtime-token-value")
//	b, err := s.MarshalText()
//	if err != nil {
//	    return err
//	}
//	fmt.Println(string(b)) // [REDACTED]
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/security/security_test.go:100 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (Secret) MarshalText() ([]byte, error) {
	return []byte(Placeholder), nil
}

// MarshalJSON implements json.Marshaler and encodes Placeholder as a JSON string.
//
// # Parameters
//
// None. Operates on the immutable Secret value.
//
// # Returns
//
// JSON-encoded Placeholder bytes and any encoding error.
//
// # Example
//
//	s := NewSecret("runtime-token-value")
//	b, err := json.Marshal(s)
//	if err != nil {
//	    return err
//	}
//	fmt.Println(string(b)) // "[REDACTED]"
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - No statically resolvable in-repo references found in the stated scope.
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (Secret) MarshalJSON() ([]byte, error) {
	return json.Marshal(Placeholder)
}

// LogValue implements slog.LogValuer so structured logs always record Placeholder.
//
// # Parameters
//
// None. Operates on the immutable Secret value.
//
// # Returns
//
// A slog.Value wrapping Placeholder.
//
// # Example
//
//	s := NewSecret("runtime-token-value")
//	slog.Info("loaded", "token", s)
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - No statically resolvable in-repo references found in the stated scope.
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (Secret) LogValue() slog.Value {
	return slog.StringValue(Placeholder)
}

var (
	_ fmt.Stringer           = Secret{}
	_ fmt.GoStringer         = Secret{}
	_ fmt.Formatter          = Secret{}
	_ json.Marshaler         = Secret{}
	_ encoding.TextMarshaler = Secret{}
	_ slog.LogValuer         = Secret{}
)

// SecretRequest describes how to locate a runtime credential without embedding
// its value on a command line.
type SecretRequest struct {
	// Name is a human-readable credential label used only in error messages.
	Name string
	// FilePath is an explicit path to a 0600 regular file, or "-" for stdin.
	FilePath string
	// EnvName is the environment variable name checked when FilePath is empty;
	// <EnvName>_FILE is checked before <EnvName>.
	EnvName string
	// AllowStdin permits FilePath == "-" to read from the configured stdin reader.
	AllowStdin bool
}

// SecretProvider is the domain port for retrieving credentials at runtime.
// LocalSecretProvider implements local file/env/stdin ingestion; external
// secret managers (Vault, 1Password, AWS Secrets Manager) can plug into this
// port without modifying domain logic.
type SecretProvider interface {
	Resolve(ctx context.Context, req SecretRequest) (Secret, error)
}

// LocalSecretProvider resolves secrets from local 0600 files, environment
// variables, or an injected stdin reader. It is safe for concurrent use when
// Stdin is nil or externally synchronized.
type LocalSecretProvider struct {
	// LookupEnv overrides os.LookupEnv when non-nil (useful for deterministic tests).
	LookupEnv func(string) (string, bool)
	// Stdin supplies bytes when FilePath == "-" and AllowStdin is true.
	Stdin io.Reader
}

// NewLocalSecretProvider constructs a LocalSecretProvider backed by os.LookupEnv
// and the supplied stdin reader.
//
// # Parameters
//
//   - stdin: Optional reader used when SecretRequest.FilePath is "-" and
//     AllowStdin is true. May be nil if stdin ingestion is not used.
//
// # Returns
//
// A configured *LocalSecretProvider ready for Resolve calls.
//
// # Example
//
//	p := NewLocalSecretProvider(os.Stdin)
//	_, err := p.Resolve(context.Background(), SecretRequest{Name: "token", EnvName: "FLEET_GITLAB_TOKEN"})
//	_ = err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/flags.go:456 (direct call)
//   - cmd/fleet/flags.go:724 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func NewLocalSecretProvider(stdin io.Reader) *LocalSecretProvider {
	return &LocalSecretProvider{
		LookupEnv: os.LookupEnv,
		Stdin:     stdin,
	}
}

// Resolve retrieves a Secret following deterministic precedence:
//  1. Explicit req.FilePath (or stdin when req.FilePath == "-" and AllowStdin).
//  2. Path contained in environment variable "<req.EnvName>_FILE".
//  3. Raw value contained in environment variable "<req.EnvName>".
//
// Resolve fails closed with ErrNotSet when no input provides a value and never
// falls back to defaults.
//
// # Parameters
//
//   - ctx: Controls cancellation before file or stdin I/O begins. Must be non-nil.
//   - req: SecretRequest naming the candidate sources. At least FilePath or
//     EnvName must be non-empty.
//
// # Returns
//
// A validated Secret on success, or the zero Secret and an error matching
// ErrNotSet, ErrEmpty, ErrPlaceholder, ErrPermissions, ErrNotRegular,
// ErrTooLarge, ErrInvalidRequest, or ctx.Err().
//
// # Example
//
//	p := NewLocalSecretProvider(nil)
//	sec, err := p.Resolve(context.Background(), SecretRequest{
//	    Name:    "gitlab-token",
//	    EnvName: "FLEET_GITLAB_TOKEN",
//	})
//	if err != nil {
//	    return err
//	}
//	_ = sec.Reveal()
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/flags.go:457 (direct call)
//   - cmd/fleet/flags.go:725 (direct call)
//   - internal/security/security_test.go:176 (direct call)
//   - internal/security/security_test.go:190 (direct call)
//   - internal/security/security_test.go:203 (direct call)
//   - internal/security/security_test.go:216 (direct call)
//   - internal/security/security_test.go:230 (direct call)
//   - internal/security/security_test.go:245 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (p *LocalSecretProvider) Resolve(ctx context.Context, req SecretRequest) (Secret, error) {
	if ctx == nil {
		return Secret{}, fmt.Errorf("resolve secret: %w: nil context", ErrInvalidRequest)
	}
	if err := ctx.Err(); err != nil {
		return Secret{}, fmt.Errorf("resolve secret %q: %w", req.Name, err)
	}
	if req.FilePath == "" && req.EnvName == "" {
		return Secret{}, fmt.Errorf("resolve secret %q: %w: no file path or env var specified", req.Name, ErrInvalidRequest)
	}

	if req.FilePath != "" {
		if req.FilePath == "-" {
			if !req.AllowStdin || p.Stdin == nil {
				return Secret{}, fmt.Errorf("resolve secret %q from stdin: %w", req.Name, ErrInvalidRequest)
			}
			return readSecretReader(p.Stdin, "stdin")
		}
		return FromFile(req.FilePath)
	}

	lookup := p.LookupEnv
	if lookup == nil {
		lookup = os.LookupEnv
	}

	if filePath, ok := lookup(req.EnvName + "_FILE"); ok && strings.TrimSpace(filePath) != "" {
		return FromFile(strings.TrimSpace(filePath))
	}
	if raw, ok := lookup(req.EnvName); ok {
		return validateSecret(strings.TrimSpace(raw), "$"+req.EnvName)
	}

	flagHint := strings.ToLower(strings.ReplaceAll(req.EnvName, "_", "-"))
	return Secret{}, fmt.Errorf("no credential supplied for %q: set --%s-file, %s_FILE, or %s: %w",
		req.Name, flagHint, req.EnvName, req.EnvName, ErrNotSet)
}

// FromFile reads a credential from path after validating the already-opened
// file handle (preventing stat-then-open TOCTOU races). The file must be a
// regular file, have permissions 0600 or stricter on Unix systems, fit within
// maxSecretBytes, and contain a non-empty non-placeholder value.
//
// # Parameters
//
//   - path: Filesystem path to the secret file. Empty path returns ErrNotSet.
//
// # Returns
//
// A validated Secret, or the zero Secret with an error wrapping ErrNotSet,
// ErrNotRegular, ErrPermissions, ErrTooLarge, ErrEmpty, ErrPlaceholder, or an
// OS I/O error. Error messages name the path and failed check, never content.
//
// # Example
//
//	sec, err := FromFile("/run/secrets/gitlab_token")
//	if err != nil {
//	    return err
//	}
//	_ = sec.Reveal()
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/security/secret.go:469 (direct call)
//   - internal/security/secret.go:478 (direct call)
//   - internal/security/security_test.go:269 (direct call)
//   - internal/security/security_test.go:418 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func FromFile(path string) (Secret, error) {
	raw, err := ReadRestrictedFile(path, maxSecretBytes)
	if err != nil {
		return Secret{}, err
	}
	// Clear temporary byte slice after creating the immutable Secret so raw
	// bytes do not remain in the caller-adjacent buffer longer than needed.
	s := strings.TrimSpace(string(raw))
	clear(raw)
	return validateSecret(s, path)
}

// ReadRestrictedFile opens path, validates the open descriptor (regular file,
// Unix permissions 0600 or stricter), and reads at most maxBytes bytes.
// Callers reading private keys should call clear(b) immediately after parsing.
//
// # Parameters
//
//   - path: Path to a regular file holding sensitive bytes (e.g. SSH key or token).
//   - maxBytes: Maximum allowed byte length; values <= 0 default to maxSecretBytes.
//
// # Returns
//
// A newly allocated byte slice containing the file contents, or an error
// matching ErrNotSet, ErrNotRegular, ErrPermissions, ErrTooLarge, or OS errors.
//
// # Example
//
//	keyBytes, err := ReadRestrictedFile("/home/op/.ssh/id_ed25519", 64<<10)
//	if err != nil {
//	    return err
//	}
//	defer clear(keyBytes)
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:1900 (direct call)
//   - internal/security/secret.go:523 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func ReadRestrictedFile(path string, maxBytes int64) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, ErrNotSet
	}
	if maxBytes <= 0 {
		maxBytes = maxSecretBytes
	}

	// Open before Stat so permissions and file type are verified on the exact
	// file descriptor we subsequently read, avoiding TOCTOU swap attacks.
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open secret file %q: %w", path, err)
	}
	defer f.Close() // Read-only handle; close error does not alter already-read data.

	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat secret file %q: %w", path, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("secret file %q: %w", path, ErrNotRegular)
	}
	if !permissionsNotEnforced() && fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("secret file %q has mode %04o (run chmod 600 %q): %w",
			path, fi.Mode().Perm(), path, ErrPermissions)
	}

	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read secret file %q: %w", path, err)
	}
	if int64(len(b)) > maxBytes {
		clear(b)
		return nil, fmt.Errorf("secret file %q exceeds %d bytes: %w", path, maxBytes, ErrTooLarge)
	}
	return b, nil
}

// readSecretReader reads a bounded credential from r and validates it.
//
// # Parameters
//
//   - r: Source io.Reader (typically stdin). Caller retains close ownership.
//   - src: Non-sensitive source label included in error messages.
//
// # Returns
//
// A validated Secret, or zero Secret with ErrTooLarge, ErrEmpty, ErrPlaceholder,
// or an underlying read error.
//
// # Example
//
//	sec, err := readSecretReader(strings.NewReader("tok\n"), "stdin")
//	_, _ = sec, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/security/secret.go:467 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func readSecretReader(r io.Reader, src string) (Secret, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxSecretBytes+1))
	if err != nil {
		return Secret{}, fmt.Errorf("read secret from %s: %w", src, err)
	}
	if int64(len(b)) > maxSecretBytes {
		clear(b)
		return Secret{}, fmt.Errorf("secret from %s exceeds %d bytes: %w", src, maxSecretBytes, ErrTooLarge)
	}
	s := strings.TrimSpace(string(b))
	clear(b)
	return validateSecret(s, src)
}

// validateSecret checks that raw is neither empty nor an obvious placeholder.
//
// # Parameters
//
//   - raw: Trimmed candidate secret value. Never embedded in errors.
//   - src: Non-sensitive source description for error context.
//
// # Returns
//
// A Secret on success, or ErrEmpty / ErrPlaceholder wrapped with src.
//
// # Example
//
//	sec, err := validateSecret("real-value", "$TOKEN")
//	_, _ = sec, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/security/secret.go:481 (direct call)
//   - internal/security/secret.go:531 (direct call)
//   - internal/security/secret.go:638 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func validateSecret(raw, src string) (Secret, error) {
	if raw == "" {
		return Secret{}, fmt.Errorf("secret from %s: %w", src, ErrEmpty)
	}
	if looksLikePlaceholder(raw) {
		return Secret{}, fmt.Errorf("secret from %s: %w", src, ErrPlaceholder)
	}
	return Secret{v: raw}, nil
}

// looksLikePlaceholder reports whether s matches common unconfigured template
// values that should fail closed rather than be sent over the network.
//
// # Parameters
//
//   - s: Trimmed candidate string.
//
// # Returns
//
// true if s matches a known placeholder sentinel (case-insensitive).
//
// # Example
//
//	_ = looksLikePlaceholder("changeme") // true
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/security/secret.go:670 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func looksLikePlaceholder(s string) bool {
	switch strings.ToLower(s) {
	case "changeme", "change-me", "replace-me", "replaceme", "your-api-key",
		"your_api_key", "your-token", "xxx", "todo", "tbd", "none", "null",
		"<redacted>", "[redacted]":
		return true
	default:
		return false
	}
}
