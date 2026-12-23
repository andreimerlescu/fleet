//go:build !windows

package security

// permissionsNotEnforced reports whether POSIX file permission bit checks
// should be skipped on the current operating system. On Unix-like systems it
// always returns false so 0600 enforcement is active.
//
// # Parameters
//
// None.
//
// # Returns
//
// false on Unix-like platforms.
//
// # Example
//
//	if !permissionsNotEnforced() {
//	    // Enforce 0600 file permissions.
//	}
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/security/secret.go:587 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func permissionsNotEnforced() bool {
	return false
}
