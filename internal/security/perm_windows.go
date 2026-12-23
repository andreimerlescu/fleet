//go:build windows

package security

// permissionsNotEnforced reports whether POSIX permission bit checks are
// unavailable on the current operating system. Windows relies on NTFS ACLs
// rather than Unix mode bits, so Go's FileMode.Perm() returns synthetic 0666.
//
// # Parameters
//
// None.
//
// # Returns
//
// true on Windows platforms.
//
// # Example
//
//	if permissionsNotEnforced() {
//	    // Skip POSIX mode-bit check on Windows.
//	}
//
// # Used By
//
// Pending docrefs refresh.
func permissionsNotEnforced() bool {
	return true
}
