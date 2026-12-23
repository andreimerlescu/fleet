package main

import (
	"bufio"
	"cmp"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	fleetssh "github.com/andreimerlescu/fleet/internal/infra/ssh"
	"github.com/andreimerlescu/fleet/internal/reporting"
	"github.com/andreimerlescu/fleet/internal/security"
)

const maxKnownHostsFileBytes = 16 << 20 // 16 MiB

type trustEntryDTO struct {
	Host        string `json:"host"`
	KeyType     string `json:"key_type"`
	Fingerprint string `json:"fingerprint"`
	KnownHosts  string `json:"known_hosts"`
	Status      string `json:"status"`
}

// runTrust handles `fleet trust`, fetching SSH host keys via system binaries,
// displaying SHA-256 fingerprints, validating optional --pin expectations,
// confirming interactively (or via --yes), rejecting conflicting keys, and
// atomically updating 0600 known_hosts while preserving hashed |1|... entries,
// comments, and @revoked lines verbatim.
//
// # Parameters
//
//   - ctx: Signal-cancellable parent context.
//   - args: CLI arguments after "trust".
//   - stdin: Input reader for interactive confirmation when --yes is omitted.
//   - stdout: Destination for fingerprints and trust summary output.
//   - stderr: Destination for prompts, diagnostics, verbose traces, and help.
//
// # Returns
//
// 0 on success (or --help), 1 on key fetch failure, pin mismatch, aborted
// confirmation, conflicting existing key, or write failure, 2 on usage error.
//
// # Example
//
//	code := runTrust(ctx, []string{"--hosts", "127.0.0.1:2201", "--yes"}, nil, os.Stdout, os.Stderr)
//	_ = code
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/main.go:143 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func runTrust(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("fleet trust", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var tf targetFlags
	registerTargetFlags(fs, &tf, true, false)

	pinFlag := fs.String("pin", "", "Require presented host key to match SHA-256 fingerprint (sha256:... or SHA256:...)")
	yesFlag := fs.Bool("yes", false, "Trust and write verified host keys without interactive confirmation")
	timeout := fs.Duration("timeout", 30*time.Second, "Overall host-key discovery timeout")
	hostTimeout := fs.Duration("host-timeout", 10*time.Second, "Per-host keyscan timeout")

	posArgs, code, ok := parseFlagsWithProfile(fs, args, &tf, stderr)
	if !ok {
		return code
	}
	if len(posArgs) > 0 {
		fmt.Fprintf(stderr, "error: unexpected positional arguments for trust: %v\n", posArgs)
		return 2
	}
	if err := expandTargetFlags(&tf); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	if tf.knownHostsExplicit && strings.TrimSpace(tf.knownHosts) == "" {
		fmt.Fprintf(stderr, "error: --known-hosts cannot be empty: %v\n", security.ErrHostKeyRequired)
		return 2
	}

	format, err := reporting.ParseFormat(tf.format)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	normalizedPin, err := normalizeTrustPin(*pinFlag)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	var glToken security.Secret
	var pass security.Secret
	traceFn := newTraceWriter(tf, stderr, &glToken, &pass)

	runCtx, cancel := withOptionalTimeout(ctx, *timeout)
	defer cancel()

	fl, _, resolvedGL, code, err := resolveTargetFleet(runCtx, tf, stdin, traceFn)
	glToken = resolvedGL
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return code
	}

	pass, err = resolvePassphrase(runCtx, tf, stdin)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	var defaultKH string
	resolveDefaultKH := func() (string, error) {
		if defaultKH != "" {
			return defaultKH, nil
		}
		p, err := security.ExpandHomePath("~/.ssh/known_hosts")
		if err != nil || p == "" {
			return "", fmt.Errorf("resolve default ~/.ssh/known_hosts: %w", security.ErrHostKeyRequired)
		}
		defaultKH = p
		return defaultKH, nil
	}

	type pendingTrust struct {
		khPath  string
		entries []fleetssh.HostKeyEntry
	}
	byKH := make(map[string]*pendingTrust)
	var khOrder []string
	var candidates []trustEntryDTO

	for _, h := range fl.Hosts() {
		destKH := tf.knownHosts
		if !tf.knownHostsExplicit {
			destKH = h.KnownHostsPath()
			if destKH == "" {
				destKH, err = resolveDefaultKH()
				if err != nil {
					fmt.Fprintf(stderr, "error: %v\n", err)
					return 2
				}
			}
		}

		keyPath := h.KeyPath()
		if keyPath == "" {
			keyPath = tf.keyFile
		}

		entries, fetchErr := fleetssh.FetchHostKeys(runCtx, h, fleetssh.FetchHostKeysOptions{
			DefaultKeyPath:        keyPath,
			DefaultKnownHostsPath: destKH,
			Passphrase:            pass,
			UseAgent:              tf.useAgent,
			Timeout:               *hostTimeout,
			TraceFunc:             traceFn,
		})
		if fetchErr != nil {
			fmt.Fprintf(stderr, "error: fetch host keys for %s: %v\n", h.Endpoint().Address(), fetchErr)
			return 1
		}

		if normalizedPin != "" {
			matched := filterTrustEntriesByPin(entries, normalizedPin)
			if len(matched) == 0 {
				fmt.Fprintf(stderr, "error: host %s presented %s, expected %s: %v\n",
					h.Endpoint().Address(), entries[0].Fingerprint, normalizedPin, fleetssh.ErrHostKeyMismatch)
				return 1
			}
			entries = matched
		}

		bucket, exists := byKH[destKH]
		if !exists {
			bucket = &pendingTrust{khPath: destKH}
			byKH[destKH] = bucket
			khOrder = append(khOrder, destKH)
		}
		bucket.entries = append(bucket.entries, entries...)
		for _, e := range entries {
			candidates = append(candidates, trustEntryDTO{
				Host:        e.Host,
				KeyType:     e.KeyType,
				Fingerprint: e.Fingerprint,
				KnownHosts:  destKH,
				Status:      "candidate",
			})
		}
	}

	// Display candidate fingerprints before asking for confirmation so human
	// operators can verify every SHA-256 digest prior to modifying known_hosts.
	promptOut := stdout
	if format == reporting.FormatJSON || format == reporting.FormatJSONL {
		promptOut = stderr
	}
	if !*yesFlag || (format != reporting.FormatJSON && format != reporting.FormatJSONL) {
		for _, c := range candidates {
			fmt.Fprintf(promptOut, "%s %s %s -> %s\n", c.Host, c.KeyType, c.Fingerprint, c.KnownHosts)
		}
	}

	if !*yesFlag {
		if stdin == nil {
			fmt.Fprintln(stderr, "error: confirmation required; re-run with --yes to trust non-interactively")
			return 1
		}
		fmt.Fprintf(stderr, "Trust %d host key entry/entries? [y/N]: ", len(candidates))
		reader := bufio.NewReader(io.LimitReader(stdin, 256))
		reply, readErr := reader.ReadString('\n')
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			fmt.Fprintf(stderr, "error: read confirmation: %v\n", readErr)
			return 1
		}
		ans := strings.ToLower(strings.TrimSpace(reply))
		if ans != "y" && ans != "yes" {
			fmt.Fprintln(stderr, "aborted: known_hosts unchanged")
			return 1
		}
	}

	slices.Sort(khOrder)
	addedByKey := make(map[string]bool)
	totalAdded := 0
	for _, khPath := range khOrder {
		bucket := byKH[khPath]
		addedLines, mergeErr := mergeAndWriteKnownHosts(khPath, bucket.entries)
		if mergeErr != nil {
			fmt.Fprintf(stderr, "error: %v\n", mergeErr)
			return 1
		}
		for _, line := range addedLines {
			addedByKey[khPath+"\x00"+line] = true
			totalAdded++
		}
	}

	for i := range candidates {
		c := &candidates[i]
		// Match against bucket entry line format "<host> <type> <pub>".
		bucket := byKH[c.KnownHosts]
		matchedAdded := false
		for _, e := range bucket.entries {
			if e.Host == c.Host && e.KeyType == c.KeyType && e.Fingerprint == c.Fingerprint {
				if addedByKey[c.KnownHosts+"\x00"+e.Line] {
					matchedAdded = true
					break
				}
			}
		}
		if matchedAdded {
			c.Status = "added"
		} else {
			c.Status = "already_trusted"
		}
	}

	switch format {
	case reporting.FormatJSON:
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(candidates); err != nil {
			fmt.Fprintf(stderr, "error: encode trust output: %v\n", err)
			return 1
		}
	case reporting.FormatJSONL:
		enc := json.NewEncoder(stdout)
		for _, c := range candidates {
			if err := enc.Encode(c); err != nil {
				fmt.Fprintf(stderr, "error: encode trust output: %v\n", err)
				return 1
			}
		}
	default:
		fmt.Fprintf(stdout, "trusted %d key(s) (%d new, %d already present)\n",
			len(candidates), totalAdded, len(candidates)-totalAdded)
	}
	return 0
}

// normalizeTrustPin validates an optional --pin flag ("sha256:..." or
// "SHA256:...") and canonicalizes its prefix to uppercase "SHA256:".
//
// # Parameters
//
//   - raw: Raw --pin flag string; blank yields ("", nil).
//
// # Returns
//
// Canonical "SHA256:<digest>" string or an error wrapping security.ErrInvalidPin.
//
// # Example
//
//	pin, err := normalizeTrustPin("sha256:abcdef")
//	_, _ = pin, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_trust.go:99 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func normalizeTrustPin(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	const prefix = "sha256:"
	if len(trimmed) <= len(prefix) || !strings.EqualFold(trimmed[:len(prefix)], prefix) {
		return "", fmt.Errorf("--pin %q must start with sha256: or SHA256:: %w", raw, security.ErrInvalidPin)
	}
	payload := trimmed[len(prefix):]
	if strings.ContainsAny(payload, " \t\r\n") {
		return "", fmt.Errorf("--pin %q contains whitespace: %w", raw, security.ErrInvalidPin)
	}
	return "SHA256:" + payload, nil
}

// filterTrustEntriesByPin returns all entries whose SHA-256 fingerprint matches
// canonicalPin in constant time.
//
// # Parameters
//
//   - entries: Parsed HostKeyEntry slice returned by FetchHostKeys.
//   - canonicalPin: Canonical "SHA256:..." pin string.
//
// # Returns
//
// Subset of entries matching canonicalPin.
//
// # Example
//
//	matched := filterTrustEntriesByPin(entries, "SHA256:abc")
//	_ = matched
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_trust.go:178 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func filterTrustEntriesByPin(entries []fleetssh.HostKeyEntry, canonicalPin string) []fleetssh.HostKeyEntry {
	var matched []fleetssh.HostKeyEntry
	for _, e := range entries {
		if len(e.Fingerprint) == len(canonicalPin) &&
			subtle.ConstantTimeCompare([]byte(e.Fingerprint), []byte(canonicalPin)) == 1 {
			matched = append(matched, e)
		}
	}
	return matched
}

// mergeAndWriteKnownHosts validates newEntries against existing plain entries
// in khPath, rejects conflicting keys for the same normalized host & key type
// without modifying khPath, preserves comments, hashed |1|... entries, and
// @revoked/@cert-authority lines verbatim, deduplicates identical keys, and
// atomically writes a 0600 regular file.
//
// # Parameters
//
//   - khPath: Destination OpenSSH known_hosts path (optionally starting with "~/").
//   - newEntries: Verified HostKeyEntry values to trust.
//
// # Returns
//
// Slice of newly appended known_hosts lines, or an error wrapping
// security.ErrNotRegular, fleetssh.ErrHostKeyMismatch, or OS errors.
//
// # Example
//
//	added, err := mergeAndWriteKnownHosts("/tmp/known_hosts", entries)
//	_, _ = added, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_trust.go:241 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func mergeAndWriteKnownHosts(khPath string, newEntries []fleetssh.HostKeyEntry) ([]string, error) {
	cleanPath, err := security.ExpandHomePath(khPath)
	if err != nil {
		return nil, err
	}
	if cleanPath == "" {
		return nil, security.ErrHostKeyRequired
	}

	var existingLines []string
	fileExisted := false

	lstatInfo, lstatErr := os.Lstat(cleanPath)
	if lstatErr == nil {
		if lstatInfo.Mode()&os.ModeSymlink != 0 || !lstatInfo.Mode().IsRegular() {
			return nil, fmt.Errorf("known_hosts %q must be a regular file (symlinks rejected): %w", cleanPath, security.ErrNotRegular)
		}
		fileExisted = true
		f, openErr := os.Open(cleanPath)
		if openErr != nil {
			return nil, fmt.Errorf("open known_hosts %q: %w", cleanPath, openErr)
		}
		fi, statErr := f.Stat()
		if statErr != nil {
			_ = f.Close()
			return nil, fmt.Errorf("stat known_hosts %q: %w", cleanPath, statErr)
		}
		if !fi.Mode().IsRegular() || !os.SameFile(lstatInfo, fi) {
			_ = f.Close()
			return nil, fmt.Errorf("known_hosts %q changed or is not a regular file: %w", cleanPath, security.ErrNotRegular)
		}
		raw, readErr := io.ReadAll(io.LimitReader(f, maxKnownHostsFileBytes+1))
		_ = f.Close()
		if readErr != nil {
			return nil, fmt.Errorf("read known_hosts %q: %w", cleanPath, readErr)
		}
		if int64(len(raw)) > maxKnownHostsFileBytes {
			return nil, fmt.Errorf("known_hosts %q exceeds %d bytes", cleanPath, maxKnownHostsFileBytes)
		}
		normalized := strings.ReplaceAll(string(raw), "\r\n", "\n")
		existingLines = strings.Split(normalized, "\n")
		if len(existingLines) > 0 && existingLines[len(existingLines)-1] == "" {
			existingLines = existingLines[:len(existingLines)-1]
		}
	} else if !errors.Is(lstatErr, os.ErrNotExist) {
		return nil, fmt.Errorf("stat known_hosts %q: %w", cleanPath, lstatErr)
	}

	type hostKeyID struct {
		host    string
		keyType string
	}
	existingPlain := make(map[hostKeyID]string)
	for _, line := range existingLines {
		trimmed := strings.TrimSpace(line)
		// Preserve blank lines, comments, @revoked/@cert-authority markers, and
		// hashed |1|... entries verbatim without treating them as plain keys.
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "@") || strings.HasPrefix(trimmed, "|1|") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 3 {
			continue
		}
		keyType := fields[1]
		pubKey := fields[2]
		for _, pat := range strings.Split(fields[0], ",") {
			p := strings.TrimSpace(pat)
			if p == "" {
				continue
			}
			id := hostKeyID{host: p, keyType: keyType}
			if prev, ok := existingPlain[id]; ok && prev != pubKey {
				// Keep the first recorded key for conflict detection against newEntries.
				continue
			}
			existingPlain[id] = pubKey
		}
	}

	batchSeen := make(map[hostKeyID]string, len(newEntries))
	var addedLines []string
	for _, e := range newEntries {
		id := hostKeyID{host: e.Host, keyType: e.KeyType}
		if prev, ok := existingPlain[id]; ok {
			if prev != e.PublicKey {
				return nil, fmt.Errorf("conflicting host key already exists in %s for %s (%s): %w",
					cleanPath, e.Host, e.KeyType, fleetssh.ErrHostKeyMismatch)
			}
			continue
		}
		if prevBatch, ok := batchSeen[id]; ok {
			if prevBatch != e.PublicKey {
				return nil, fmt.Errorf("conflicting host keys received for %s (%s): %w",
					e.Host, e.KeyType, fleetssh.ErrHostKeyMismatch)
			}
			continue
		}
		batchSeen[id] = e.PublicKey
		addedLines = append(addedLines, e.Line)
	}

	if len(addedLines) == 0 && fileExisted {
		return nil, nil
	}

	dir := filepath.Dir(cleanPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create known_hosts directory %q: %w", dir, err)
	}

	var out strings.Builder
	for _, line := range existingLines {
		out.WriteString(line)
		out.WriteByte('\n')
	}
	for _, line := range addedLines {
		out.WriteString(line)
		out.WriteByte('\n')
	}

	tmp, err := os.CreateTemp(dir, ".known_hosts.fleet-*")
	if err != nil {
		return nil, fmt.Errorf("create temporary known_hosts in %q: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.WriteString(out.String()); err != nil {
		_ = tmp.Close()
		return nil, fmt.Errorf("write temporary known_hosts %q: %w", tmpName, err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return nil, fmt.Errorf("chmod temporary known_hosts %q: %w", tmpName, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return nil, fmt.Errorf("sync temporary known_hosts %q: %w", tmpName, err)
	}
	if err := tmp.Close(); err != nil {
		return nil, fmt.Errorf("close temporary known_hosts %q: %w", tmpName, err)
	}
	if err := os.Rename(tmpName, cleanPath); err != nil {
		return nil, fmt.Errorf("commit known_hosts %q: %w", cleanPath, err)
	}
	cleanupTmp = false

	// Deterministic slice order for summary reporting.
	slices.SortStableFunc(addedLines, func(a, b string) int {
		return cmp.Compare(a, b)
	})
	return addedLines, nil
}
