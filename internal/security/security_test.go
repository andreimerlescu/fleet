package security_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/andreimerlescu/fleet/internal/security"
)

// ExampleNewSecret demonstrates that formatting, marshaling, and structured
// logging a Secret always emit [REDACTED].
//
// # Parameters
//
// None. Executed by `go test ./internal/security`.
//
// # Example
//
//	go test -run '^ExampleNewSecret$' ./internal/security
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func ExampleNewSecret() {
	s := security.NewSecret("demo-runtime-credential-value")
	fmt.Println(s.String())
	fmt.Printf("%+v\n", s)
	b, _ := json.Marshal(s)
	fmt.Println(string(b))
	// Output:
	// [REDACTED]
	// [REDACTED]
	// "[REDACTED]"
}

// TestSecret_RedactionLeakRegression verifies that a sentinel credential value
// never leaks through fmt verbs, JSON/text marshaling, or slog output.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestSecret_RedactionLeakRegression$' ./internal/security
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestSecret_RedactionLeakRegression(t *testing.T) {
	t.Parallel()
	const sentinel = "SENTINEL-fleet-do-not-print-0123"
	sec := security.NewSecret(sentinel)
	if sec.IsZero() {
		t.Fatal("IsZero() = true, want false")
	}
	if got := sec.Reveal(); got != sentinel {
		t.Fatalf("Reveal() mismatch: got len=%d, want len=%d", len(got), len(sentinel))
	}

	type wrapper struct {
		Token security.Secret `json:"token"`
	}
	w := wrapper{Token: sec}

	checks := []string{
		sec.String(),
		sec.GoString(),
		fmt.Sprintf("%v", sec),
		fmt.Sprintf("%+v", sec),
		fmt.Sprintf("%#v", sec),
		fmt.Sprintf("%s", sec),
		fmt.Sprintf("%q", sec),
		fmt.Sprintf("%+v", w),
	}

	jsonBytes, err := json.Marshal(w)
	if err != nil {
		t.Fatalf("json.Marshal(wrapper): %v", err)
	}
	checks = append(checks, string(jsonBytes))

	textBytes, err := sec.MarshalText()
	if err != nil {
		t.Fatalf("MarshalText: %v", err)
	}
	checks = append(checks, string(textBytes))

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	logger.Info("auth check", "token", sec, "wrapper", w)
	checks = append(checks, logBuf.String())

	for i, out := range checks {
		if strings.Contains(out, sentinel) {
			t.Errorf("leak regression check #%d exposed sentinel value", i)
		}
		if !strings.Contains(out, security.Placeholder) {
			t.Errorf("leak regression check #%d = %q, want placeholder %q", i, out, security.Placeholder)
		}
	}
}

// TestLocalSecretProvider_ResolutionAndErrors verifies file/env/stdin
// precedence and fail-closed rejection of missing, empty, placeholder,
// directory, oversized, and world-readable secret sources.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestLocalSecretProvider_ResolutionAndErrors$' ./internal/security
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestLocalSecretProvider_ResolutionAndErrors(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	goodFile := filepath.Join(dir, "good.tok")
	if err := os.WriteFile(goodFile, []byte("  val-from-file-01 \n"), 0o600); err != nil {
		t.Fatalf("write goodFile: %v", err)
	}
	emptyFile := filepath.Join(dir, "empty.tok")
	if err := os.WriteFile(emptyFile, []byte("   \n"), 0o600); err != nil {
		t.Fatalf("write emptyFile: %v", err)
	}
	placeholderFile := filepath.Join(dir, "placeholder.tok")
	if err := os.WriteFile(placeholderFile, []byte("changeme\n"), 0o600); err != nil {
		t.Fatalf("write placeholderFile: %v", err)
	}
	wideFile := filepath.Join(dir, "wide.tok")
	if err := os.WriteFile(wideFile, []byte("val-wide\n"), 0o644); err != nil {
		t.Fatalf("write wideFile: %v", err)
	}
	bigFile := filepath.Join(dir, "big.tok")
	if err := os.WriteFile(bigFile, bytes.Repeat([]byte("a"), 70<<10), 0o600); err != nil {
		t.Fatalf("write bigFile: %v", err)
	}

	envMap := map[string]string{
		"FLEET_TEST_TOKEN_FILE": goodFile,
		"FLEET_TEST_TOKEN":      "val-from-env",
		"FLEET_ENV_ONLY":        "val-env-only",
	}
	provider := &security.LocalSecretProvider{
		LookupEnv: func(k string) (string, bool) { v, ok := envMap[k]; return v, ok },
		Stdin:     strings.NewReader("val-from-stdin\n"),
	}

	t.Run("explicit file beats env", func(t *testing.T) {
		sec, err := provider.Resolve(t.Context(), security.SecretRequest{
			Name:     "tok",
			FilePath: goodFile,
			EnvName:  "FLEET_TEST_TOKEN",
		})
		if err != nil {
			t.Fatalf("Resolve() error = %v", err)
		}
		if sec.Reveal() != "val-from-file-01" {
			t.Errorf("Reveal() = %q, want val-from-file-01", sec.Reveal())
		}
	})

	t.Run("ENV_FILE beats ENV", func(t *testing.T) {
		sec, err := provider.Resolve(t.Context(), security.SecretRequest{
			Name:    "tok",
			EnvName: "FLEET_TEST_TOKEN",
		})
		if err != nil {
			t.Fatalf("Resolve() error = %v", err)
		}
		if sec.Reveal() != "val-from-file-01" {
			t.Errorf("Reveal() = %q, want val-from-file-01", sec.Reveal())
		}
	})

	t.Run("ENV fallback", func(t *testing.T) {
		sec, err := provider.Resolve(t.Context(), security.SecretRequest{
			Name:    "tok",
			EnvName: "FLEET_ENV_ONLY",
		})
		if err != nil {
			t.Fatalf("Resolve() error = %v", err)
		}
		if sec.Reveal() != "val-env-only" {
			t.Errorf("Reveal() = %q, want val-env-only", sec.Reveal())
		}
	})

	t.Run("stdin explicit", func(t *testing.T) {
		sec, err := provider.Resolve(t.Context(), security.SecretRequest{
			Name:       "tok",
			FilePath:   "-",
			AllowStdin: true,
		})
		if err != nil {
			t.Fatalf("Resolve(stdin) error = %v", err)
		}
		if sec.Reveal() != "val-from-stdin" {
			t.Errorf("Reveal() = %q, want val-from-stdin", sec.Reveal())
		}
	})

	t.Run("missing fails closed", func(t *testing.T) {
		_, err := provider.Resolve(t.Context(), security.SecretRequest{
			Name:    "gitlab",
			EnvName: "FLEET_MISSING_VAR",
		})
		if !errors.Is(err, security.ErrNotSet) {
			t.Fatalf("Resolve(missing) error = %v, want ErrNotSet", err)
		}
		if !strings.Contains(err.Error(), "FLEET_MISSING_VAR") {
			t.Errorf("error %q should name env var", err.Error())
		}
	})

	t.Run("cancelled context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		_, err := provider.Resolve(ctx, security.SecretRequest{Name: "tok", FilePath: goodFile})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Resolve(cancelled) error = %v, want context.Canceled", err)
		}
	})

	errorCases := []struct {
		name    string
		path    string
		wantErr error
		skipWin bool
	}{
		{name: "empty file", path: emptyFile, wantErr: security.ErrEmpty},
		{name: "placeholder file", path: placeholderFile, wantErr: security.ErrPlaceholder},
		{name: "directory rejected", path: dir, wantErr: security.ErrNotRegular},
		{name: "oversized rejected", path: bigFile, wantErr: security.ErrTooLarge},
		{name: "0644 rejected on unix", path: wideFile, wantErr: security.ErrPermissions, skipWin: true},
	}

	for _, tc := range errorCases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.skipWin && runtime.GOOS == "windows" {
				t.Skip("POSIX permission bits not enforced on Windows")
			}
			_, err := security.FromFile(tc.path)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("FromFile(%q) error = %v, want %v", tc.path, err, tc.wantErr)
			}
		})
	}
}

// TestCommandPolicy_EvaluateAndYAML verifies baseline control-character
// checks, allowlist/denylist precedence, and strict YAML loading.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestCommandPolicy_EvaluateAndYAML$' ./internal/security
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestCommandPolicy_EvaluateAndYAML(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	policyPath := filepath.Join(dir, "policy.yaml")
	content := "allow_patterns:\n  - '^sudo (date|ls)(\\s|$)'\n  - '^uptime$'\ndeny_patterns:\n  - 'rm\\s+-rf'\n"
	if err := os.WriteFile(policyPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write policy.yaml: %v", err)
	}

	pol, err := security.LoadCommandPolicyFile(policyPath)
	if err != nil {
		t.Fatalf("LoadCommandPolicyFile: %v", err)
	}

	cases := []struct {
		name    string
		cmd     string
		wantOK  bool
		wantErr error
	}{
		{name: "allowed sudo date", cmd: "sudo date", wantOK: true},
		{name: "allowed sudo ls", cmd: "sudo ls /", wantOK: true},
		{name: "denied by allowlist", cmd: "sudo id", wantOK: false, wantErr: security.ErrCommandDenied},
		{name: "deny beats allow", cmd: "sudo ls / && rm -rf /tmp/x", wantOK: false, wantErr: security.ErrCommandDenied},
		{name: "empty rejected", cmd: "   ", wantOK: false, wantErr: security.ErrEmptyCommand},
		{name: "nul rejected", cmd: "sudo date\x00", wantOK: false, wantErr: security.ErrInvalidCommand},
		{name: "escape rejected", cmd: "sudo date\x1b[31m", wantOK: false, wantErr: security.ErrInvalidCommand},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dec, evalErr := pol.Evaluate(tc.cmd)
			if dec.Allowed != tc.wantOK {
				t.Errorf("Evaluate(%q).Allowed = %v, want %v (reason=%q)", tc.cmd, dec.Allowed, tc.wantOK, dec.Reason)
			}
			if !errors.Is(evalErr, tc.wantErr) {
				t.Errorf("Evaluate(%q) err = %v, want %v", tc.cmd, evalErr, tc.wantErr)
			}
		})
	}

	badYAML := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(badYAML, []byte("unknown_field:\n  - foo\n"), 0o600); err != nil {
		t.Fatalf("write bad.yaml: %v", err)
	}
	if _, err := security.LoadCommandPolicyFile(badYAML); !errors.Is(err, security.ErrInvalidPolicy) {
		t.Fatalf("LoadCommandPolicyFile(unknown key) = %v, want ErrInvalidPolicy", err)
	}
}

// TestHostKeyPolicy_Validation verifies fail-closed construction for strict
// known_hosts and pinned SHA-256 fingerprint policies.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestHostKeyPolicy_Validation$' ./internal/security
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestHostKeyPolicy_Validation(t *testing.T) {
	t.Parallel()
	if _, err := security.NewStrictHostKeyPolicy("  "); !errors.Is(err, security.ErrHostKeyRequired) {
		t.Fatalf("NewStrictHostKeyPolicy(blank) = %v, want ErrHostKeyRequired", err)
	}
	strict, err := security.NewStrictHostKeyPolicy("/etc/ssh/known_hosts")
	if err != nil {
		t.Fatalf("NewStrictHostKeyPolicy(valid): %v", err)
	}
	if strict.Mode() != security.HostKeyModeStrict || strict.KnownHostsPath() != "/etc/ssh/known_hosts" {
		t.Errorf("unexpected strict policy: mode=%q path=%q", strict.Mode(), strict.KnownHostsPath())
	}

	if _, err := security.NewPinnedHostKeyPolicy(nil); !errors.Is(err, security.ErrHostKeyRequired) {
		t.Fatalf("NewPinnedHostKeyPolicy(nil) = %v, want ErrHostKeyRequired", err)
	}
	if _, err := security.NewPinnedHostKeyPolicy(map[string]string{"127.0.0.1:22": "MD5:bad"}); !errors.Is(err, security.ErrInvalidPin) {
		t.Fatalf("NewPinnedHostKeyPolicy(bad prefix) = %v, want ErrInvalidPin", err)
	}
	pinned, err := security.NewPinnedHostKeyPolicy(map[string]string{"127.0.0.1:2201": "SHA256:testpin"})
	if err != nil {
		t.Fatalf("NewPinnedHostKeyPolicy(valid): %v", err)
	}
	fp, ok := pinned.PinFor("127.0.0.1:2201")
	if !ok || fp != "SHA256:testpin" {
		t.Errorf("PinFor() = (%q, %v), want (SHA256:testpin, true)", fp, ok)
	}
}

// BenchmarkSecretFromFile measures open-first 0600 secret file loading.
//
// # Parameters
//
//   - b: Benchmark handle provided by `go test -bench`.
//
// # Example
//
//	go test -run '^$' -bench '^BenchmarkSecretFromFile$' -benchmem ./internal/security
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func BenchmarkSecretFromFile(b *testing.B) {
	dir := b.TempDir()
	path := filepath.Join(dir, "token")
	if err := os.WriteFile(path, []byte("bench-token-value-123456\n"), 0o600); err != nil {
		b.Fatalf("write token: %v", err)
	}
	b.ReportAllocs()
	for b.Loop() {
		sec, err := security.FromFile(path)
		if err != nil || sec.IsZero() {
			b.Fatalf("FromFile failed: %v", err)
		}
	}
}

// ExampleExpandHomePath demonstrates home-directory expansion and fail-closed
// rejection of unsupported tilde-username paths.
//
// # Parameters
//
// None. Executed by `go test ./internal/security`.
//
// # Example
//
//	go test -run '^ExampleExpandHomePath$' ./internal/security
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func ExampleExpandHomePath() {
	clean, err := security.ExpandHomePath("/etc/ssh/../ssh/known_hosts")
	if err != nil {
		panic(err)
	}
	fmt.Println(filepath.ToSlash(clean))
	_, err = security.ExpandHomePath("~other/key")
	fmt.Println(errors.Is(err, security.ErrInvalidPath))
	// Output:
	// /etc/ssh/known_hosts
	// true
}

// FuzzCommandPolicy verifies CommandPolicy.Evaluate invariants on arbitrary
// untrusted command payloads: NUL/control bytes and empty inputs are always
// rejected and decision/error pairs remain consistent.
//
// # Parameters
//
//   - f: Fuzz handle provided by `go test -fuzz`.
//
// # Example
//
//	go test -run '^$' -fuzz '^FuzzCommandPolicy$' -fuzztime=5s ./internal/security
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func FuzzCommandPolicy(f *testing.F) {
	for _, seed := range []string{"", "   ", "sudo date", "sudo ls /", "bad\x00cmd", "esc\x1b[2J", "rm -rf /"} {
		f.Add(seed)
	}
	pol, err := security.NewCommandPolicy(nil, []string{`rm\s+-rf`})
	if err != nil {
		f.Fatalf("NewCommandPolicy: %v", err)
	}
	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 32<<10 {
			return
		}
		dec, evalErr := pol.Evaluate(input)
		if dec.Allowed && evalErr != nil {
			t.Fatalf("invariant broken: Allowed=true with non-nil err=%v", evalErr)
		}
		if !dec.Allowed && evalErr == nil {
			t.Fatalf("invariant broken: Allowed=false with nil err")
		}
		if strings.ContainsRune(input, '\x00') && dec.Allowed {
			t.Fatalf("invariant broken: NUL byte accepted in %q", input)
		}
		if strings.TrimSpace(input) == "" && dec.Allowed {
			t.Fatalf("invariant broken: empty/whitespace command accepted")
		}
	})
}

// TestExpandHomePath verifies empty-path handling, NUL and "~user" rejection,
// "~" and "~/" expansion, and filepath.Clean normalization.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestExpandHomePath$' ./internal/security
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestExpandHomePath(t *testing.T) {
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	if runtime.GOOS == "windows" {
		t.Setenv("USERPROFILE", fakeHome)
	}

	gotEmpty, err := security.ExpandHomePath("   ")
	if err != nil || gotEmpty != "" {
		t.Fatalf("ExpandHomePath(blank) = (%q, %v), want (\"\", nil)", gotEmpty, err)
	}

	gotHome, err := security.ExpandHomePath("~")
	if err != nil || gotHome != filepath.Clean(fakeHome) {
		t.Fatalf("ExpandHomePath(~) = (%q, %v), want (%q, nil)", gotHome, err, filepath.Clean(fakeHome))
	}

	gotSub, err := security.ExpandHomePath("~/.ssh/.fleet.prod")
	wantSub := filepath.Join(fakeHome, ".ssh", ".fleet.prod")
	if err != nil || gotSub != wantSub {
		t.Fatalf("ExpandHomePath(~/.ssh/.fleet.prod) = (%q, %v), want (%q, nil)", gotSub, err, wantSub)
	}

	gotClean, err := security.ExpandHomePath("/var/tmp/../log/fleet.log")
	wantClean := filepath.Clean("/var/tmp/../log/fleet.log")
	if err != nil || gotClean != wantClean {
		t.Fatalf("ExpandHomePath(clean) = (%q, %v), want (%q, nil)", gotClean, err, wantClean)
	}

	for _, bad := range []string{"foo\x00bar", "~/a\x00b", "~other", "~other/id_ed25519"} {
		if _, err := security.ExpandHomePath(bad); !errors.Is(err, security.ErrInvalidPath) {
			t.Errorf("ExpandHomePath(%q) error = %v, want ErrInvalidPath", bad, err)
		}
	}
}

// TestLoadCommandPolicyFile_StrictAndHomeExpansion verifies strictyaml
// rejection of non-sequence, non-scalar, duplicate-key, and directory policy
// inputs, plus "~/" expansion and ErrMissingBinary availability.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestLoadCommandPolicyFile_StrictAndHomeExpansion$' ./internal/security
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestLoadCommandPolicyFile_StrictAndHomeExpansion(t *testing.T) {
	if security.ErrMissingBinary == nil {
		t.Fatal("ErrMissingBinary must be non-nil")
	}

	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	if runtime.GOOS == "windows" {
		t.Setenv("USERPROFILE", fakeHome)
	}

	homePolicy := filepath.Join(fakeHome, "policy.yaml")
	if err := os.WriteFile(homePolicy, []byte("allow_patterns:\n  - '^uptime$'\n"), 0o600); err != nil {
		t.Fatalf("write homePolicy: %v", err)
	}
	pol, err := security.LoadCommandPolicyFile("~/policy.yaml")
	if err != nil {
		t.Fatalf("LoadCommandPolicyFile(~/policy.yaml) error = %v", err)
	}
	if dec, evalErr := pol.Evaluate("uptime"); evalErr != nil || !dec.Allowed {
		t.Fatalf("Evaluate(uptime) = (%+v, %v), want allowed", dec, evalErr)
	}

	// Verify the repository's example policy file parses cleanly under strictyaml.
	examplePol, err := security.LoadCommandPolicyFile(filepath.Join("..", "..", "deploy", "policy.example.yaml"))
	if err != nil {
		t.Fatalf("LoadCommandPolicyFile(deploy/policy.example.yaml) error = %v", err)
	}
	if dec, evalErr := examplePol.Evaluate("sudo date"); evalErr != nil || !dec.Allowed {
		t.Fatalf("example policy Evaluate(sudo date) = (%+v, %v)", dec, evalErr)
	}

	invalidFiles := map[string]string{
		"non_seq.yaml":      "allow_patterns: '^uptime$'\n",
		"non_scalar.yaml":   "deny_patterns:\n  - [nested]\n",
		"duplicate.yaml":    "allow_patterns:\n  - '^a$'\nallow_patterns:\n  - '^b$'\n",
		"tab_indent.yaml":   "allow_patterns:\n\t- '^a$'\n",
		"unknown_tilde.tmp": "",
	}
	for name, content := range invalidFiles {
		if name == "unknown_tilde.tmp" {
			if _, err := security.LoadCommandPolicyFile("~other/policy.yaml"); !errors.Is(err, security.ErrInvalidPolicy) || !errors.Is(err, security.ErrInvalidPath) {
				t.Errorf("LoadCommandPolicyFile(~other) = %v, want ErrInvalidPolicy + ErrInvalidPath", err)
			}
			continue
		}
		p := filepath.Join(fakeHome, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		if _, err := security.LoadCommandPolicyFile(p); !errors.Is(err, security.ErrInvalidPolicy) {
			t.Errorf("LoadCommandPolicyFile(%s) = %v, want ErrInvalidPolicy", name, err)
		}
	}

	if _, err := security.LoadCommandPolicyFile(fakeHome); !errors.Is(err, security.ErrInvalidPolicy) {
		t.Errorf("LoadCommandPolicyFile(dir) = %v, want ErrInvalidPolicy", err)
	}
}
