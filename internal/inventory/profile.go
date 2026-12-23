package inventory

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/andreimerlescu/fleet/internal/security"
	"github.com/andreimerlescu/fleet/internal/strictyaml"
)

// ErrInvalidProfile is returned when a fleet profile name, path, or YAML
// payload fails validation or exceeds strict bounds.
var ErrInvalidProfile = errors.New("invalid fleet profile")

// profileNamePattern restricts profile names to safe filesystem slugs without
// path separators, whitespace, or leading punctuation.
var profileNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// Profile represents a stateless host-targeting profile persisted at
// ~/.ssh/.fleet.<name>.
type Profile struct {
	Name       string
	User       string
	Port       uint16
	KeyFile    string
	KnownHosts string
	Jump       string
	Groups     []string
	Tags       map[string]string
	Hosts      []string
}

// ProfileSummary describes a discovered ~/.ssh/.fleet.<name> profile returned
// by live directory scans.
type ProfileSummary struct {
	Name      string
	Path      string
	User      string
	Jump      string
	HostCount int
}

// ValidateProfileName verifies that name satisfies strict profile slug rules
// and contains no path traversal tokens, separators, or NUL bytes.
//
// # Parameters
//
//   - name: Candidate profile name (without ".fleet." prefix).
//
// # Returns
//
// nil when valid, or an error wrapping ErrInvalidProfile.
//
// # Example
//
//	if err := ValidateProfileName("prod"); err != nil {
//	    return err
//	}
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_init.go:83 (direct call)
//   - cmd/fleet/flags.go:182 (direct call)
//   - internal/inventory/profile.go:124 (direct call)
//   - internal/inventory/profile.go:163 (direct call)
//   - internal/inventory/profile.go:209 (direct call)
//   - internal/inventory/profile.go:316 (direct call)
//   - internal/inventory/profile.go:556 (direct call)
//   - internal/inventory/profile.go:1008 (direct call)
//   - internal/inventory/profile.go:1067 (direct call)
//   - internal/inventory/profile_test.go:74 (direct call)
//   - internal/inventory/profile_test.go:93 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func ValidateProfileName(name string) error {
	if name == "" ||
		strings.ContainsRune(name, '\x00') ||
		strings.Contains(name, "..") ||
		strings.ContainsAny(name, `/\`) ||
		!profileNamePattern.MatchString(name) {
		return fmt.Errorf("profile name %q: %w", name, ErrInvalidProfile)
	}
	return nil
}

// ProfilePath resolves the canonical stateless profile path
// ~/.ssh/.fleet.<name> using os.UserHomeDir.
//
// # Parameters
//
//   - name: Validated profile slug.
//
// # Returns
//
// Absolute filesystem path to ~/.ssh/.fleet.<name>, or an error wrapping
// ErrInvalidProfile or an OS home directory error.
//
// # Example
//
//	path, err := ProfilePath("prod")
//	_, _ = path, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_init.go:120 (direct call)
//   - internal/inventory/profile.go:517 (direct call)
//   - internal/inventory/profile.go:628 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func ProfilePath(name string) (string, error) {
	if err := ValidateProfileName(name); err != nil {
		return "", err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve user home directory: %w", err)
	}
	return ProfilePathInDir(filepath.Join(home, ".ssh"), name)
}

// ProfilePathInDir resolves <sshDir>/.fleet.<name> after validating name and
// normalizing sshDir via security.ExpandHomePath.
//
// # Parameters
//
//   - sshDir: Directory holding .fleet.<name> profile files (e.g. "~/.ssh").
//   - name: Validated profile slug.
//
// # Returns
//
// Cleaned path <sshDir>/.fleet.<name>, or an error wrapping ErrInvalidProfile or
// security.ErrInvalidPath.
//
// # Example
//
//	path, err := ProfilePathInDir("/tmp/test-ssh", "prod")
//	_, _ = path, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/inventory/profile.go:131 (direct call)
//   - internal/inventory/profile_test.go:123 (direct call)
//   - internal/inventory/profile_test.go:299 (direct call)
//   - internal/inventory/profile_test.go:300 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func ProfilePathInDir(sshDir, name string) (string, error) {
	if err := ValidateProfileName(name); err != nil {
		return "", err
	}
	dir, err := security.ExpandHomePath(sshDir)
	if err != nil {
		return "", fmt.Errorf("profile directory %q: %w: %w", sshDir, ErrInvalidProfile, err)
	}
	if dir == "" {
		return "", fmt.Errorf("empty profile directory: %w", ErrInvalidProfile)
	}
	return filepath.Join(dir, ".fleet."+name), nil
}

// ParseProfileBytes parses and validates a profile YAML document using
// strictyaml. KeyFile and KnownHosts tilde paths are validated without
// expanding "~/" so round-trip serialization preserves user intent.
//
// # Parameters
//
//   - name: Validated profile slug assigned to Profile.Name.
//   - raw: Raw UTF-8 YAML bytes not exceeding strictyaml.MaxBytes.
//
// # Returns
//
// Validated Profile value, or zero Profile and an error wrapping
// ErrInvalidProfile (and underlying strictyaml/inventory/security sentinels).
//
// # Example
//
//	p, err := ParseProfileBytes("prod", []byte("user: fleetop\nhosts:\n  - 127.0.0.1:2201\n"))
//	if err != nil {
//	    return err
//	}
//	_ = p.Hosts
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/inventory/profile.go:601 (direct call)
//   - internal/inventory/profile_test.go:39 (direct call)
//   - internal/inventory/profile_test.go:252 (direct call)
//   - internal/inventory/profile_test.go:372 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func ParseProfileBytes(name string, raw []byte) (Profile, error) {
	if err := ValidateProfileName(name); err != nil {
		return Profile{}, err
	}
	root, err := strictyaml.Parse(raw)
	if err != nil {
		return Profile{}, fmt.Errorf("parse profile %q: %w: %w", name, ErrInvalidProfile, err)
	}
	if err := strictyaml.RejectUnknownKeys(root, "user", "port", "key", "known_hosts", "jump", "groups", "tags", "hosts"); err != nil {
		return Profile{}, fmt.Errorf("parse profile %q: %w: %w", name, ErrInvalidProfile, err)
	}

	p := Profile{Name: name}
	if root == nil || root.Kind == strictyaml.KindNull {
		return p, nil
	}

	if node, ok := root.Map["user"]; ok && node != nil && node.Kind != strictyaml.KindNull {
		val, ok := node.String()
		if !ok {
			return Profile{}, fmt.Errorf("profile %q field user expected scalar: %w", name, ErrInvalidProfile)
		}
		p.User = strings.TrimSpace(val)
	}
	if node, ok := root.Map["port"]; ok && node != nil && node.Kind != strictyaml.KindNull {
		port, err := node.Uint16()
		if err != nil {
			return Profile{}, fmt.Errorf("profile %q field port: %w: %w", name, ErrInvalidProfile, err)
		}
		if port == 0 {
			return Profile{}, fmt.Errorf("profile %q port 0 out of range 1..65535: %w: %w", name, ErrInvalidProfile, ErrInvalidPort)
		}
		p.Port = port
	}
	if node, ok := root.Map["key"]; ok && node != nil && node.Kind != strictyaml.KindNull {
		val, ok := node.String()
		if !ok {
			return Profile{}, fmt.Errorf("profile %q field key expected scalar: %w", name, ErrInvalidProfile)
		}
		p.KeyFile = strings.TrimSpace(val)
	}
	if node, ok := root.Map["known_hosts"]; ok && node != nil && node.Kind != strictyaml.KindNull {
		val, ok := node.String()
		if !ok {
			return Profile{}, fmt.Errorf("profile %q field known_hosts expected scalar: %w", name, ErrInvalidProfile)
		}
		p.KnownHosts = strings.TrimSpace(val)
	}
	if node, ok := root.Map["jump"]; ok && node != nil && node.Kind != strictyaml.KindNull {
		val, ok := node.String()
		if !ok {
			return Profile{}, fmt.Errorf("profile %q field jump expected scalar: %w", name, ErrInvalidProfile)
		}
		p.Jump = strings.TrimSpace(val)
	}
	if node, ok := root.Map["groups"]; ok && node != nil && node.Kind != strictyaml.KindNull {
		groups, err := node.StringSlice()
		if err != nil {
			return Profile{}, fmt.Errorf("profile %q field groups: %w: %w", name, ErrInvalidProfile, err)
		}
		p.Groups = groups
	}
	if node, ok := root.Map["tags"]; ok && node != nil && node.Kind != strictyaml.KindNull {
		tags, err := node.StringMap()
		if err != nil {
			return Profile{}, fmt.Errorf("profile %q field tags: %w: %w", name, ErrInvalidProfile, err)
		}
		p.Tags = tags
	}
	if node, ok := root.Map["hosts"]; ok && node != nil && node.Kind != strictyaml.KindNull {
		hosts, err := node.StringSlice()
		if err != nil {
			return Profile{}, fmt.Errorf("profile %q field hosts: %w: %w", name, ErrInvalidProfile, err)
		}
		p.Hosts = hosts
	}

	if err := validateProfile(&p); err != nil {
		return Profile{}, err
	}
	return p, nil
}

// validateProfile normalizes and validates every field of p before loading,
// serialization, or fleet construction.
//
// # Parameters
//
//   - p: Non-nil pointer to Profile to validate and normalize.
//
// # Returns
//
// nil if valid, or an error wrapping ErrInvalidProfile.
//
// # Example
//
//	err := validateProfile(&p)
//	_ = err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/inventory/profile.go:285 (direct call)
//   - internal/inventory/profile.go:669 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func validateProfile(p *Profile) error {
	if err := ValidateProfileName(p.Name); err != nil {
		return err
	}
	p.User = strings.TrimSpace(p.User)
	if p.User != "" {
		if _, err := ParseUsername(p.User); err != nil {
			return fmt.Errorf("profile %q user: %w: %w", p.Name, ErrInvalidProfile, err)
		}
	}
	p.KeyFile = strings.TrimSpace(p.KeyFile)
	if p.KeyFile != "" {
		if _, err := security.ExpandHomePath(p.KeyFile); err != nil {
			return fmt.Errorf("profile %q key: %w: %w", p.Name, ErrInvalidProfile, err)
		}
		if hasControlBytes(p.KeyFile) {
			return fmt.Errorf("profile %q key contains control bytes: %w", p.Name, ErrInvalidProfile)
		}
	}
	p.KnownHosts = strings.TrimSpace(p.KnownHosts)
	if p.KnownHosts != "" {
		if _, err := security.ExpandHomePath(p.KnownHosts); err != nil {
			return fmt.Errorf("profile %q known_hosts: %w: %w", p.Name, ErrInvalidProfile, err)
		}
		if hasControlBytes(p.KnownHosts) {
			return fmt.Errorf("profile %q known_hosts contains control bytes: %w", p.Name, ErrInvalidProfile)
		}
	}
	p.Jump = strings.TrimSpace(p.Jump)
	if p.Jump != "" {
		defaultPort := p.Port
		if defaultPort == 0 {
			defaultPort = DefaultSSHPort
		}
		if _, err := ParseJumpHost(p.Jump, defaultPort); err != nil {
			return fmt.Errorf("profile %q jump: %w: %w", p.Name, ErrInvalidProfile, err)
		}
	}

	if len(p.Groups) > 0 {
		cleanGroups := make([]string, 0, len(p.Groups))
		for i, g := range p.Groups {
			if hasControlBytes(g) {
				return fmt.Errorf("profile %q group[%d] contains control bytes: %w", p.Name, i, ErrInvalidProfile)
			}
			gt := strings.TrimSpace(g)
			if gt == "" {
				return fmt.Errorf("profile %q group[%d] is empty: %w", p.Name, i, ErrInvalidProfile)
			}
			cleanGroups = append(cleanGroups, gt)
		}
		p.Groups = cleanGroups
	} else {
		p.Groups = nil
	}

	if len(p.Tags) > 0 {
		cleanTags := make(map[string]string, len(p.Tags))
		for k, v := range p.Tags {
			if hasControlBytes(k) || hasControlBytes(v) {
				return fmt.Errorf("profile %q tag %q contains control bytes: %w", p.Name, k, ErrInvalidProfile)
			}
			kt := strings.TrimSpace(k)
			if kt == "" {
				return fmt.Errorf("profile %q contains empty tag key: %w", p.Name, ErrInvalidProfile)
			}
			cleanTags[kt] = strings.TrimSpace(v)
		}
		p.Tags = cleanTags
	} else {
		p.Tags = nil
	}

	if len(p.Hosts) > 0 {
		cleanHosts := make([]string, 0, len(p.Hosts))
		defaultPort := p.Port
		if defaultPort == 0 {
			defaultPort = DefaultSSHPort
		}
		for i, rawHost := range p.Hosts {
			trimmed := strings.TrimSpace(rawHost)
			if _, _, err := parseProfileHostEntry(trimmed, defaultPort); err != nil {
				return fmt.Errorf("profile %q host[%d] %q: %w: %w", p.Name, i, rawHost, ErrInvalidProfile, err)
			}
			cleanHosts = append(cleanHosts, trimmed)
		}
		p.Hosts = cleanHosts
	} else {
		p.Hosts = nil
	}

	return nil
}

// hasControlBytes reports whether s contains NUL, DEL, or ASCII control bytes
// below 0x20.
//
// # Parameters
//
//   - s: String to inspect.
//
// # Returns
//
// true if any byte in s is < 0x20 or == 0x7f.
//
// # Example
//
//	_ = hasControlBytes("ok") // false
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/inventory/profile.go:330 (direct call)
//   - internal/inventory/profile.go:339 (direct call)
//   - internal/inventory/profile.go:357 (direct call)
//   - internal/inventory/profile.go:374 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func hasControlBytes(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// parseProfileHostEntry parses a single "[user@]host[:port]" profile host
// entry into an Endpoint and an optional Username (zero Username when omitted).
//
// # Parameters
//
//   - raw: Host entry string such as "127.0.0.1:2201" or "fleetop@[::1]:2222".
//   - defaultPort: Fallback TCP port used when the entry omits a port.
//
// # Returns
//
// Parsed Endpoint, optional Username, or an error wrapping ErrInvalidEndpoint,
// ErrInvalidPort, or ErrInvalidUsername.
//
// # Example
//
//	ep, user, err := parseProfileHostEntry("fleetop@127.0.0.1:2201", DefaultSSHPort)
//	_, _, _ = ep, user, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/inventory/profile.go:396 (direct call)
//   - internal/inventory/profile.go:1117 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func parseProfileHostEntry(raw string, defaultPort uint16) (Endpoint, Username, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return Endpoint{}, Username{}, fmt.Errorf("empty host entry: %w", ErrInvalidEndpoint)
	}
	if strings.ContainsRune(trimmed, '\x00') {
		return Endpoint{}, Username{}, fmt.Errorf("host entry contains NUL byte: %w", ErrInvalidEndpoint)
	}
	var user Username
	hostPart := trimmed
	if userRaw, rest, hasAt := strings.Cut(trimmed, "@"); hasAt {
		parsedUser, err := ParseUsername(userRaw)
		if err != nil {
			return Endpoint{}, Username{}, err
		}
		user = parsedUser
		hostPart = rest
	}
	ep, err := ParseEndpoint(hostPart, defaultPort)
	if err != nil {
		return Endpoint{}, Username{}, err
	}
	return ep, user, nil
}

// LoadProfile reads and validates ~/.ssh/.fleet.<name>.
//
// # Parameters
//
//   - name: Validated profile slug.
//
// # Returns
//
// Parsed Profile, or an error wrapping ErrInvalidProfile or an OS error.
//
// # Example
//
//	p, err := LoadProfile("prod")
//	_, _ = p, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/flags.go:1202 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func LoadProfile(name string) (Profile, error) {
	path, err := ProfilePath(name)
	if err != nil {
		return Profile{}, err
	}
	return LoadProfileFromPath(name, path)
}

// LoadProfileFromPath reads and validates a profile file at path under strict
// regular-file (via Lstat before Open, rejecting symlinks and special files)
// and strictyaml.MaxBytes limits.
//
// # Parameters
//
//   - name: Validated profile slug assigned to Profile.Name.
//   - path: Filesystem path (optionally starting with "~/") to the profile file.
//
// # Returns
//
// Parsed Profile, or an error wrapping ErrInvalidProfile or an OS error.
//
// # Example
//
//	p, err := LoadProfileFromPath("prod", "~/.ssh/.fleet.prod")
//	_, _ = p, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/inventory/profile.go:521 (direct call)
//   - internal/inventory/profile.go:1012 (direct call)
//   - internal/inventory/profile_test.go:179 (direct call)
//   - internal/inventory/profile_test.go:211 (direct call)
//   - internal/inventory/profile_test.go:380 (direct call)
//   - internal/inventory/profile_test.go:422 (direct call)
//   - internal/inventory/profile_unix_test.go:43 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func LoadProfileFromPath(name, path string) (Profile, error) {
	if err := ValidateProfileName(name); err != nil {
		return Profile{}, err
	}
	cleanPath, err := security.ExpandHomePath(path)
	if err != nil {
		return Profile{}, fmt.Errorf("profile path %q: %w: %w", path, ErrInvalidProfile, err)
	}
	if cleanPath == "" {
		return Profile{}, fmt.Errorf("empty profile path: %w", ErrInvalidProfile)
	}

	// Lstat before opening to fail closed on symlinks and special files (such
	// as FIFOs/named pipes) that would block or bypass regular-file checks.
	lfi, err := os.Lstat(cleanPath)
	if err != nil {
		return Profile{}, fmt.Errorf("stat profile %q: %w", cleanPath, err)
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return Profile{}, fmt.Errorf("profile %q must not be a symbolic link: %w", cleanPath, ErrInvalidProfile)
	}
	if !lfi.Mode().IsRegular() {
		return Profile{}, fmt.Errorf("profile %q is not a regular file: %w", cleanPath, ErrInvalidProfile)
	}

	f, err := os.Open(cleanPath)
	if err != nil {
		return Profile{}, fmt.Errorf("open profile %q: %w", cleanPath, err)
	}
	defer f.Close() // Read-only handle; close error does not alter validated bytes.

	fi, err := f.Stat()
	if err != nil {
		return Profile{}, fmt.Errorf("stat profile %q: %w", cleanPath, err)
	}
	if !fi.Mode().IsRegular() || !os.SameFile(lfi, fi) {
		return Profile{}, fmt.Errorf("profile %q is not a regular file: %w", cleanPath, ErrInvalidProfile)
	}

	raw, err := io.ReadAll(io.LimitReader(f, strictyaml.MaxBytes+1))
	if err != nil {
		return Profile{}, fmt.Errorf("read profile %q: %w", cleanPath, err)
	}
	if len(raw) > strictyaml.MaxBytes {
		return Profile{}, fmt.Errorf("profile %q exceeds %d bytes: %w: %w", cleanPath, strictyaml.MaxBytes, ErrInvalidProfile, strictyaml.ErrTooLarge)
	}
	return ParseProfileBytes(name, raw)
}

// WriteProfile validates p and atomically writes it to ~/.ssh/.fleet.<name>
// with 0700 directory permissions and 0600 file permissions.
//
// # Parameters
//
//   - p: Profile to validate and serialize.
//
// # Returns
//
// Written profile path and nil error on success, or empty string and error.
//
// # Example
//
//	path, err := WriteProfile(Profile{Name: "staging", User: "fleetop", Hosts: []string{"127.0.0.1:2201"}})
//	_, _ = path, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_init.go:151 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func WriteProfile(p Profile) (string, error) {
	path, err := ProfilePath(p.Name)
	if err != nil {
		return "", err
	}
	if err := WriteProfileToPath(p, path); err != nil {
		return "", err
	}
	return path, nil
}

// WriteProfileToPath validates p and atomically writes ultra-lean
// zero-comment YAML to path using CreateTemp + Chmod(0600) + Sync + Close +
// Rename.
//
// # Parameters
//
//   - p: Profile to validate and serialize.
//   - path: Destination file path (optionally starting with "~/").
//
// # Returns
//
// nil on atomic commit, or an error wrapping ErrInvalidProfile or OS error.
//
// # Example
//
//	err := WriteProfileToPath(Profile{Name: "staging", User: "fleetop", Hosts: []string{"[::1]:2222"}}, "/tmp/ssh/.fleet.staging")
//	_ = err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/main_test.go:1059 (direct call)
//   - internal/inventory/profile.go:632 (direct call)
//   - internal/inventory/profile_test.go:140 (direct call)
//   - internal/inventory/profile_test.go:301 (direct call)
//   - internal/inventory/profile_test.go:304 (direct call)
//   - internal/inventory/profile_test.go:377 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func WriteProfileToPath(p Profile, path string) error {
	if err := validateProfile(&p); err != nil {
		return err
	}
	cleanPath, err := security.ExpandHomePath(path)
	if err != nil {
		return fmt.Errorf("profile path %q: %w: %w", path, ErrInvalidProfile, err)
	}
	if cleanPath == "" {
		return fmt.Errorf("empty profile path: %w", ErrInvalidProfile)
	}

	payload := renderProfileYAML(p)
	dir := filepath.Dir(cleanPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create profile directory %q: %w", dir, err)
	}

	// Stage into a sibling temp file in dir so os.Rename is atomic on the same filesystem.
	tmp, err := os.CreateTemp(dir, ".fleet-profile-*")
	if err != nil {
		return fmt.Errorf("create temporary profile in %q: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.WriteString(payload); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temporary profile %q: %w", tmpName, err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temporary profile %q: %w", tmpName, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temporary profile %q: %w", tmpName, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temporary profile %q: %w", tmpName, err)
	}
	if err := os.Rename(tmpName, cleanPath); err != nil {
		return fmt.Errorf("rename temporary profile %q to %q: %w", tmpName, cleanPath, err)
	}
	cleanupTmp = false
	return nil
}

// renderProfileYAML serializes p as minimal zero-comment YAML with safe
// double-quoting on ambiguous or leading-indicator scalars.
//
// # Parameters
//
//   - p: Validated Profile value.
//
// # Returns
//
// Deterministic YAML document string ending in a trailing newline.
//
// # Example
//
//	yamlText := renderProfileYAML(Profile{Name: "demo", User: "fleetop", Hosts: []string{"[::1]:2222"}})
//	_ = yamlText
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/inventory/profile.go:680 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func renderProfileYAML(p Profile) string {
	var b strings.Builder
	if p.User != "" {
		b.WriteString("user: ")
		b.WriteString(quoteYAMLScalar(p.User))
		b.WriteByte('\n')
	}
	if p.Port != 0 {
		b.WriteString("port: ")
		b.WriteString(strconv.FormatUint(uint64(p.Port), 10))
		b.WriteByte('\n')
	}
	if p.KeyFile != "" {
		b.WriteString("key: ")
		b.WriteString(quoteYAMLScalar(p.KeyFile))
		b.WriteByte('\n')
	}
	if p.KnownHosts != "" {
		b.WriteString("known_hosts: ")
		b.WriteString(quoteYAMLScalar(p.KnownHosts))
		b.WriteByte('\n')
	}
	if p.Jump != "" {
		b.WriteString("jump: ")
		b.WriteString(quoteYAMLScalar(p.Jump))
		b.WriteByte('\n')
	}
	if len(p.Groups) > 0 {
		b.WriteString("groups:\n")
		for _, g := range p.Groups {
			b.WriteString("  - ")
			b.WriteString(quoteYAMLScalar(g))
			b.WriteByte('\n')
		}
	}
	if len(p.Tags) > 0 {
		b.WriteString("tags:\n")
		keys := make([]string, 0, len(p.Tags))
		for k := range p.Tags {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			b.WriteString("  ")
			b.WriteString(quoteYAMLScalar(k))
			b.WriteString(": ")
			b.WriteString(quoteYAMLScalar(p.Tags[k]))
			b.WriteByte('\n')
		}
	}
	if len(p.Hosts) > 0 {
		b.WriteString("hosts:\n")
		for _, h := range p.Hosts {
			b.WriteString("  - ")
			b.WriteString(quoteYAMLScalar(h))
			b.WriteByte('\n')
		}
	}
	if b.Len() == 0 {
		return "{}\n"
	}
	return b.String()
}

// quoteYAMLScalar formats s as an unquoted plain scalar when unambiguous in
// strictyaml, or as a double-quoted YAML scalar with explicit escapes when s
// starts with YAML indicator bytes, contains ": " or " #", or matches literals.
//
// # Parameters
//
//   - s: Scalar string to format.
//
// # Returns
//
// Safe YAML scalar representation accepted by strictyaml.Parse.
//
// # Example
//
//	fmt.Println(quoteYAMLScalar("[::1]:2222")) // "[::1]:2222"
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/inventory/profile.go:748 (direct call)
//   - internal/inventory/profile.go:758 (direct call)
//   - internal/inventory/profile.go:763 (direct call)
//   - internal/inventory/profile.go:768 (direct call)
//   - internal/inventory/profile.go:775 (direct call)
//   - internal/inventory/profile.go:788 (direct call)
//   - internal/inventory/profile.go:790 (direct call)
//   - internal/inventory/profile.go:798 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func quoteYAMLScalar(s string) string {
	if !needsYAMLQuotes(s) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch ch {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if ch < 0x20 || ch == 0x7f {
				fmt.Fprintf(&b, `\u%04x`, ch)
			} else {
				b.WriteByte(ch)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

// needsYAMLQuotes reports whether s requires double-quoting to preserve its
// exact string value in strictyaml.
//
// # Parameters
//
//   - s: Candidate scalar string.
//
// # Returns
//
// true if double-quoting is required.
//
// # Example
//
//	fmt.Println(needsYAMLQuotes("[::1]:2222")) // true
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/inventory/profile.go:839 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func needsYAMLQuotes(s string) bool {
	if s == "" {
		return true
	}
	switch s {
	case "null", "Null", "NULL", "~", "true", "True", "TRUE", "false", "False", "FALSE":
		return true
	}
	if s[0] == ' ' || s[0] == '\t' || s[len(s)-1] == ' ' || s[len(s)-1] == '\t' {
		return true
	}
	switch s[0] {
	case '[', '{', '&', '*', '!', '~', '#', '-', '?', ':', '|', '>', '\'', '"', '%', '@', '`':
		return true
	}
	if strings.Contains(s, ": ") || strings.Contains(s, ":\t") || strings.Contains(s, " #") || strings.Contains(s, "\t#") {
		return true
	}
	if strings.HasSuffix(s, ":") {
		return true
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch < 0x20 || ch == 0x7f || ch == '"' || ch == '\'' || ch == '\\' {
			return true
		}
	}
	return false
}

// ListProfiles performs a live scan of ~/.ssh for .fleet.<name> profile files
// without maintaining any on-disk cache or index.
//
// # Parameters
//
// None. Resolves ~/.ssh via os.UserHomeDir.
//
// # Returns
//
// Sorted slice of ProfileSummary (nil if ~/.ssh or profiles do not exist), or
// an error if home resolution or profile reading/parsing fails.
//
// # Example
//
//	profiles, err := ListProfiles()
//	_, _ = profiles, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_list.go:189 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func ListProfiles() ([]ProfileSummary, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("resolve user home directory: %w", err)
	}
	return ListProfilesInDir(filepath.Join(home, ".ssh"))
}

// ListProfilesInDir scans sshDir live via os.ReadDir for regular .fleet.<name>
// profile files and returns summaries sorted ascending by Name.
//
// # Parameters
//
//   - sshDir: Directory to scan (optionally starting with "~/").
//
// # Returns
//
// Sorted slice of ProfileSummary (nil if sshDir does not exist or contains no
// valid profiles), or an error if sshDir is invalid or a profile fails parsing.
//
// # Example
//
//	profiles, err := ListProfilesInDir("/tmp/test-ssh")
//	_, _ = profiles, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/inventory/profile.go:951 (direct call)
//   - internal/inventory/profile_test.go:283 (direct call)
//   - internal/inventory/profile_test.go:308 (direct call)
//   - internal/inventory/profile_test.go:326 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func ListProfilesInDir(sshDir string) ([]ProfileSummary, error) {
	dir, err := security.ExpandHomePath(sshDir)
	if err != nil {
		return nil, fmt.Errorf("profile directory %q: %w: %w", sshDir, ErrInvalidProfile, err)
	}
	if dir == "" {
		return nil, fmt.Errorf("empty profile directory: %w", ErrInvalidProfile)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read profile directory %q: %w", dir, err)
	}

	var summaries []ProfileSummary
	for _, entry := range entries {
		// Regular files only: ignore directories, symlinks, and sibling temp files.
		if !entry.Type().IsRegular() {
			continue
		}
		fname := entry.Name()
		if !strings.HasPrefix(fname, ".fleet.") {
			continue
		}
		name := strings.TrimPrefix(fname, ".fleet.")
		if ValidateProfileName(name) != nil {
			continue
		}
		fullPath := filepath.Join(dir, fname)
		p, err := LoadProfileFromPath(name, fullPath)
		if err != nil {
			return nil, err
		}
		summaries = append(summaries, ProfileSummary{
			Name:      p.Name,
			Path:      fullPath,
			User:      p.User,
			Jump:      p.Jump,
			HostCount: len(p.Hosts),
		})
	}
	slices.SortFunc(summaries, func(a, b ProfileSummary) int {
		return cmp.Compare(a.Name, b.Name)
	})
	return summaries, nil
}

// ToFleet converts the Profile into an immutable, validated Fleet aggregate,
// applying fallback values for any unset profile defaults and expanding "~/"
// paths via security.ExpandHomePath.
//
// # Parameters
//
//   - fallbackUser: Default SSH username used when both the host entry and
//     Profile.User omit a username.
//   - fallbackPort: Default TCP port used when Profile.Port == 0 (0 falls back
//     to DefaultSSHPort).
//   - fallbackKey: Default private key path used when Profile.KeyFile is empty.
//   - fallbackKnownHosts: Default known_hosts path used when Profile.KnownHosts is empty.
//   - fallbackJump: Default ProxyJump specification used when Profile.Jump is empty.
//
// # Returns
//
// A validated Fleet aggregate, or zero Fleet and an error wrapping
// ErrEmptyFleet, ErrInvalidProfile, ErrInvalidEndpoint, ErrInvalidUsername,
// or security.ErrInvalidPath.
//
// # Example
//
//	p := Profile{Name: "staging", User: "fleetop", Hosts: []string{"127.0.0.1:2201"}}
//	fl, err := p.ToFleet("", DefaultSSHPort, "", "", "")
//	_, _ = fl, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/flags.go:1206 (direct call)
//   - internal/inventory/profile_test.go:43 (direct call)
//   - internal/inventory/profile_test.go:189 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (p Profile) ToFleet(fallbackUser string, fallbackPort uint16, fallbackKey, fallbackKnownHosts, fallbackJump string) (Fleet, error) {
	if p.Name != "" {
		if err := ValidateProfileName(p.Name); err != nil {
			return Fleet{}, err
		}
	}
	if len(p.Hosts) == 0 {
		return Fleet{}, ErrEmptyFleet
	}

	userDefaultRaw := strings.TrimSpace(p.User)
	if userDefaultRaw == "" {
		userDefaultRaw = strings.TrimSpace(fallbackUser)
	}

	portDefault := p.Port
	if portDefault == 0 {
		portDefault = fallbackPort
	}
	if portDefault == 0 {
		portDefault = DefaultSSHPort
	}

	keyRaw := strings.TrimSpace(p.KeyFile)
	if keyRaw == "" {
		keyRaw = strings.TrimSpace(fallbackKey)
	}
	keyExpanded, err := security.ExpandHomePath(keyRaw)
	if err != nil {
		return Fleet{}, fmt.Errorf("profile %q key path: %w", p.Name, err)
	}

	khRaw := strings.TrimSpace(p.KnownHosts)
	if khRaw == "" {
		khRaw = strings.TrimSpace(fallbackKnownHosts)
	}
	khExpanded, err := security.ExpandHomePath(khRaw)
	if err != nil {
		return Fleet{}, fmt.Errorf("profile %q known_hosts path: %w", p.Name, err)
	}

	jumpRaw := strings.TrimSpace(p.Jump)
	if jumpRaw == "" {
		jumpRaw = strings.TrimSpace(fallbackJump)
	}
	jh, err := ParseJumpHost(jumpRaw, portDefault)
	if err != nil {
		return Fleet{}, fmt.Errorf("profile %q jump host: %w", p.Name, err)
	}

	hosts := make([]Host, 0, len(p.Hosts))
	for _, rawHost := range p.Hosts {
		ep, entryUser, err := parseProfileHostEntry(rawHost, portDefault)
		if err != nil {
			return Fleet{}, err
		}
		u := entryUser
		if u.v == "" {
			u, err = ParseUsername(userDefaultRaw)
			if err != nil {
				return Fleet{}, err
			}
		}
		h, err := NewHost(HostSpec{
			ID:             ep.Address(),
			Endpoint:       ep,
			Username:       u,
			Groups:         p.Groups,
			Tags:           p.Tags,
			KeyPath:        keyExpanded,
			KnownHostsPath: khExpanded,
			JumpHost:       jh,
		})
		if err != nil {
			return Fleet{}, err
		}
		hosts = append(hosts, h)
	}

	return NewFleet(p.Name, hosts)
}
