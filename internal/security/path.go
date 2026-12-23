package security

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// ErrInvalidPath is returned when a filesystem path contains NUL bytes or an
// unsupported tilde username prefix (such as "~other/file").
var ErrInvalidPath = errors.New("invalid path")

// ExpandHomePath normalizes raw and expands a leading "~" or "~/" (plus "~\\"
// on Windows) using os.UserHomeDir. Empty or whitespace-only inputs yield
// ("", nil). Paths containing NUL bytes or "~user" prefixes fail closed with
// ErrInvalidPath.
//
// # Parameters
//
//   - raw: User-supplied or config-supplied filesystem path.
//
// # Returns
//
// Cleaned expanded path (or "" when raw is blank), or an error wrapping
// ErrInvalidPath or an OS error from os.UserHomeDir.
//
// # Example
//
//	p, err := ExpandHomePath("~/.ssh/known_hosts")
//	if err != nil {
//	    return err
//	}
//	_ = p
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_init.go:94 (direct call)
//   - cmd/fleet/cmd_init.go:98 (direct call)
//   - cmd/fleet/cmd_trust.go:130 (direct call)
//   - cmd/fleet/cmd_trust.go:398 (direct call)
//   - cmd/fleet/flags.go:321 (direct call)
//   - cmd/fleet/flags.go:605 (direct call)
//   - internal/infra/discovery/ansible.go:263 (direct call)
//   - internal/infra/discovery/discover.go:172 (direct call)
//   - internal/infra/discovery/discover.go:321 (direct call)
//   - internal/infra/discovery/discover.go:325 (direct call)
//   - internal/infra/discovery/discover.go:382 (direct call)
//   - internal/infra/discovery/discover.go:491 (direct call)
//   - internal/infra/discovery/discover.go:495 (direct call)
//   - internal/infra/discovery/terraform.go:156 (direct call)
//   - internal/infra/inventory/sources.go:190 (direct call)
//   - internal/infra/inventory/sources.go:194 (direct call)
//   - internal/infra/inventory/sources.go:218 (direct call)
//   - internal/infra/inventory/sources.go:225 (direct call)
//   - internal/infra/inventory/sources.go:518 (direct call)
//   - internal/infra/inventory/sources.go:522 (direct call)
//   - internal/infra/inventory/sources.go:647 (direct call)
//   - internal/infra/inventory/sources.go:651 (direct call)
//   - internal/infra/inventory/sources.go:779 (direct call)
//   - internal/infra/inventory/sources.go:783 (direct call)
//   - internal/infra/ssh/client.go:197 (direct call)
//   - internal/infra/ssh/client.go:392 (direct call)
//   - internal/infra/ssh/client.go:846 (direct call)
//   - internal/infra/ssh/client.go:1169 (direct call)
//   - internal/infra/ssh/client.go:1179 (direct call)
//   - internal/infra/ssh/client.go:1893 (direct call)
//   - internal/inventory/profile.go:166 (direct call)
//   - internal/inventory/profile.go:327 (direct call)
//   - internal/inventory/profile.go:336 (direct call)
//   - internal/inventory/profile.go:559 (direct call)
//   - internal/inventory/profile.go:672 (direct call)
//   - internal/inventory/profile.go:982 (direct call)
//   - internal/inventory/profile.go:1092 (direct call)
//   - internal/inventory/profile.go:1101 (direct call)
//   - internal/security/policy.go:185 (direct call)
//   - internal/security/security_test.go:444 (direct call)
//   - internal/security/security_test.go:449 (direct call)
//   - internal/security/security_test.go:528 (direct call)
//   - internal/security/security_test.go:533 (direct call)
//   - internal/security/security_test.go:538 (direct call)
//   - internal/security/security_test.go:544 (direct call)
//   - internal/security/security_test.go:551 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func ExpandHomePath(raw string) (string, error) {
	if strings.ContainsRune(raw, '\x00') {
		return "", fmt.Errorf("path contains NUL byte: %w", ErrInvalidPath)
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if trimmed == "~" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve user home directory: %w", err)
		}
		return filepath.Clean(home), nil
	}
	if strings.HasPrefix(trimmed, "~/") || (runtime.GOOS == "windows" && strings.HasPrefix(trimmed, `~\`)) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve user home directory: %w", err)
		}
		return filepath.Join(home, trimmed[2:]), nil
	}
	if strings.HasPrefix(trimmed, "~") {
		return "", fmt.Errorf("unsupported tilde user prefix in %q: %w", trimmed, ErrInvalidPath)
	}
	return filepath.Clean(trimmed), nil
}
