// Package ssh implements the system-binary SSH and SFTP transport gateway for
// fleet using Go standard library packages only. It offloads network transport
// to host system binaries (ssh, sftp, ssh-keyscan) while enforcing strict
// host-key verification (known_hosts or SHA-256 pinning), 0600 private-key
// validation, non-interpolated SSH_ASKPASS passphrase delivery, minimal
// subprocess environments, bounded stdout/stderr capture, and deterministic
// context cancellation.
package ssh

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/andreimerlescu/fleet/internal/execution"
	"github.com/andreimerlescu/fleet/internal/inventory"
	"github.com/andreimerlescu/fleet/internal/security"
)

const (
	// DefaultDialTimeout bounds SSH connection establishment when DialTimeout is 0.
	DefaultDialTimeout = 10 * time.Second

	// cmdWaitDelay bounds how long os/exec waits for pipe-copy goroutines after
	// killing a cancelled or timed-out ssh/sftp/ssh-keyscan subprocess.
	cmdWaitDelay = 2 * time.Second

	// cleanupTimeout bounds best-effort remote staging cleanup on CopyFile failure.
	cleanupTimeout = 5 * time.Second

	// maxPrivateKeyBytes caps private-key descriptor checks so misconfigured paths
	// pointing at huge files or devices cannot exhaust memory.
	maxPrivateKeyBytes = 64 << 10

	// maxScanOutputBytes caps host-key scan output and temporary known_hosts reads.
	maxScanOutputBytes = 1 << 20

	// maxLineCarryBytes bounds partial un-newlined output retained for OutputLineSink.
	maxLineCarryBytes = 64 << 10
)

// Sentinel errors returned by SSH/SFTP client construction, host-key
// verification, authentication setup, and file copy operations.
var (
	ErrNoAuthMethod    = errors.New("no SSH authentication method configured")
	ErrHostKeyMismatch = errors.New("SSH host key verification failed")
	ErrCopyFailed      = errors.New("SFTP file copy failed")
)

var (
	_ execution.RemoteExecutor = (*Client)(nil)
	_ execution.RemoteCopier   = (*Client)(nil)
)

// ClientConfig supplies authentication, host-key verification, binary paths,
// and optional observability hooks for constructing a system-binary SSH/SFTP Client.
type ClientConfig struct {
	HostKeyPolicy  security.HostKeyPolicy
	DefaultKeyPath string
	Passphrase     security.Secret
	UseAgent       bool
	AgentSockPath  string
	DialTimeout    time.Duration
	SSHBinary      string
	SFTPBinary     string
	KeyscanBinary  string
	TraceFunc      func(line string)
	OutputLineSink execution.OutputLineSink
}

// Client is a concurrency-safe SSH and SFTP gateway implementing
// execution.RemoteExecutor and execution.RemoteCopier via host system binaries.
type Client struct {
	hostKeyPolicy  security.HostKeyPolicy
	defaultKeyPath string
	passphrase     security.Secret
	useAgent       bool
	agentSockPath  string
	dialTimeout    time.Duration
	sshBinary      string
	sftpBinary     string
	keyscanBinary  string

	// traceMu and sinkMu are leaf callback-ordering locks: neither is ever held
	// while acquiring or holding any other Client or boundedBuffer lock. Both
	// callbacks are immutable after NewClient returns.
	traceMu   sync.Mutex
	traceFunc func(line string) // invocation serialized by traceMu

	sinkMu         sync.Mutex
	outputLineSink execution.OutputLineSink // invocation serialized by sinkMu
}

// HostKeyEntry represents one parsed SSH public key returned by host-key
// discovery, normalized for OpenSSH known_hosts files alongside its SHA-256
// fingerprint.
type HostKeyEntry struct {
	Host        string
	KeyType     string
	PublicKey   string
	Fingerprint string
	Line        string
}

// FetchHostKeysOptions configures host-key discovery via ssh-keyscan (direct)
// or ssh ProxyJump (bastion).
type FetchHostKeysOptions struct {
	SSHBinary             string
	KeyscanBinary         string
	DefaultKeyPath        string
	DefaultKnownHostsPath string
	Passphrase            security.Secret
	UseAgent              bool
	AgentSockPath         string
	Timeout               time.Duration
	TraceFunc             func(line string)
}

// NewClient validates cfg, resolves the host ssh binary via exec.LookPath, and
// validates any default 0600 private key file. Construction fails closed when
// HostKeyPolicy is unconfigured, ssh is missing, or the default key fails
// permission or regular-file checks.
//
// # Parameters
//
//   - cfg: ClientConfig specifying HostKeyPolicy (required), optional binaries,
//     key/agent settings, and optional TraceFunc/OutputLineSink callbacks.
//
// # Returns
//
// A concurrency-safe *Client, or an error wrapping security.ErrHostKeyRequired,
// security.ErrMissingBinary, security.ErrPermissions, security.ErrInvalidPath,
// or OS file errors.
//
// # Example
//
//	hk, _ := security.NewStrictHostKeyPolicy("/home/op/.ssh/known_hosts")
//	client, err := NewClient(ClientConfig{
//	    HostKeyPolicy:  hk,
//	    DefaultKeyPath: "/home/op/.ssh/id_ed25519",
//	})
//	_, _ = client, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/flags.go:676 (direct call)
//   - internal/infra/ssh/client_test.go:1155 (direct call)
//   - internal/infra/ssh/client_test.go:1162 (direct call)
//   - internal/infra/ssh/client_test.go:1172 (direct call)
//   - internal/infra/ssh/client_test.go:1190 (direct call)
//   - internal/infra/ssh/client_test.go:1225 (direct call)
//   - internal/infra/ssh/client_test.go:1268 (direct call)
//   - internal/infra/ssh/client_test.go:1393 (direct call)
//   - internal/infra/ssh/client_test.go:1453 (direct call)
//   - internal/infra/ssh/client_test.go:1469 (direct call)
//   - internal/infra/ssh/client_test.go:1483 (direct call)
//   - internal/infra/ssh/client_test.go:1500 (direct call)
//   - internal/infra/ssh/client_test.go:1516 (direct call)
//   - internal/infra/ssh/client_test.go:1575 (direct call)
//   - internal/infra/ssh/client_test.go:1619 (direct call)
//   - internal/infra/ssh/client_test.go:1676 (direct call)
//   - internal/infra/ssh/client_test.go:1763 (direct call)
//   - internal/infra/ssh/client_test.go:1835 (direct call)
//   - internal/infra/ssh/client_test.go:1867 (direct call)
//   - internal/infra/ssh/client_test.go:1896 (direct call)
//   - internal/infra/ssh/client_test.go:1915 (direct call)
//   - internal/infra/ssh/client_test.go:1930 (direct call)
//   - internal/infra/ssh/client_test.go:1973 (direct call)
//   - internal/infra/ssh/client_test.go:2115 (direct call)
//   - internal/infra/ssh/regression_test.go:54 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func NewClient(cfg ClientConfig) (*Client, error) {
	if cfg.HostKeyPolicy.Mode() == "" {
		return nil, security.ErrHostKeyRequired
	}
	switch cfg.HostKeyPolicy.Mode() {
	case security.HostKeyModeStrict:
		khExpanded, err := security.ExpandHomePath(cfg.HostKeyPolicy.KnownHostsPath())
		if err != nil {
			return nil, fmt.Errorf("expand known_hosts path: %w", err)
		}
		if khExpanded == "" {
			return nil, security.ErrHostKeyRequired
		}
	case security.HostKeyModePinned:
	default:
		return nil, security.ErrHostKeyRequired
	}

	sshBin := strings.TrimSpace(cfg.SSHBinary)
	if sshBin == "" {
		sshBin = "ssh"
	}
	resolvedSSH, err := exec.LookPath(sshBin)
	if err != nil {
		return nil, fmt.Errorf("resolve ssh binary %q: %w: %w", sshBin, security.ErrMissingBinary, err)
	}

	sftpBin := strings.TrimSpace(cfg.SFTPBinary)
	if sftpBin == "" {
		sftpBin = "sftp"
	}
	keyscanBin := strings.TrimSpace(cfg.KeyscanBinary)
	if keyscanBin == "" {
		keyscanBin = "ssh-keyscan"
	}

	defaultKeyPath, err := validateRestrictedKeyPath(cfg.DefaultKeyPath)
	if err != nil {
		return nil, err
	}

	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = DefaultDialTimeout
	}

	agentSock := strings.TrimSpace(cfg.AgentSockPath)
	if cfg.UseAgent && agentSock == "" {
		agentSock = os.Getenv("SSH_AUTH_SOCK")
	}

	return &Client{
		hostKeyPolicy:  cfg.HostKeyPolicy,
		defaultKeyPath: defaultKeyPath,
		passphrase:     cfg.Passphrase,
		useAgent:       cfg.UseAgent,
		agentSockPath:  agentSock,
		dialTimeout:    dialTimeout,
		sshBinary:      resolvedSSH,
		sftpBinary:     sftpBin,
		keyscanBinary:  keyscanBin,
		traceFunc:      cfg.TraceFunc,
		outputLineSink: cfg.OutputLineSink,
	}, nil
}

// Exec connects to host via the host system ssh binary, enforces strict
// host-key verification, executes spec.Command(), captures bounded
// stdout/stderr (optionally streaming lines to OutputLineSink), and cleans up
// all ephemeral key/askpass/config files before returning.
//
// # Parameters
//
//   - ctx: Controls subprocess lifetime cancellation and deadlines.
//   - host: Validated target Host entity (including optional JumpHost).
//   - spec: Policy-validated CommandSpec defining the command and output cap.
//
// # Returns
//
// An immutable execution.HostResult describing exit code, bounded output,
// truncation flags, duration, and redacted error details.
//
// # Example
//
//	res := client.Exec(ctx, host, spec)
//	fmt.Println(res.Status, res.ExitCode)
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client_test.go:1297 (direct call)
//   - internal/infra/ssh/client_test.go:1305 (direct call)
//   - internal/infra/ssh/client_test.go:1313 (direct call)
//   - internal/infra/ssh/client_test.go:1324 (direct call)
//   - internal/infra/ssh/client_test.go:1585 (direct call)
//   - internal/infra/ssh/client_test.go:1627 (direct call)
//   - internal/infra/ssh/client_test.go:1691 (direct call)
//   - internal/infra/ssh/client_test.go:1698 (direct call)
//   - internal/infra/ssh/client_test.go:1996 (direct call)
//   - internal/infra/ssh/client_test.go:2014 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (c *Client) Exec(ctx context.Context, host inventory.Host, spec execution.CommandSpec) execution.HostResult {
	return c.runSSHCommand(ctx, host, "exec", spec.Command(), spec.MaxOutputBytes())
}

// Ping verifies SSH connectivity, authentication, and strict host-key
// verification against host by executing the POSIX no-op command ":" via the
// host system ssh binary.
//
// # Parameters
//
//   - ctx: Controls subprocess lifetime cancellation and deadlines.
//   - host: Validated target Host entity (including optional JumpHost).
//
// # Returns
//
// execution.HostResult with HostStatusSucceeded on verified connection or a
// classified failure status and sanitized error message.
//
// # Example
//
//	res := client.Ping(ctx, host)
//	fmt.Println(res.Status, res.Duration)
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client_test.go:1289 (direct call)
//   - internal/infra/ssh/client_test.go:1403 (direct call)
//   - internal/infra/ssh/client_test.go:1462 (direct call)
//   - internal/infra/ssh/client_test.go:1475 (direct call)
//   - internal/infra/ssh/client_test.go:1489 (direct call)
//   - internal/infra/ssh/client_test.go:1506 (direct call)
//   - internal/infra/ssh/client_test.go:1522 (direct call)
//   - internal/infra/ssh/client_test.go:1772 (direct call)
//   - internal/infra/ssh/client_test.go:1788 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (c *Client) Ping(ctx context.Context, host inventory.Host) execution.HostResult {
	return c.runSSHCommand(ctx, host, "ping", ":", execution.DefaultMaxOutputBytes)
}

// CopyFile transfers a local regular file to host over the system sftp binary,
// verifies the remote bytes by downloading to an isolated 0600 verification
// file and comparing SHA-256 digests in constant time, and atomically promotes
// the staged remote file (handling SFTP v3 rename-overwrite servers safely).
//
// # Parameters
//
//   - ctx: Controls transfer cancellation and deadlines.
//   - host: Validated target Host entity (including optional JumpHost).
//   - spec: Validated CopySpec specifying local/remote paths, mode, and max bytes.
//
// # Returns
//
// An immutable execution.CopyResult with Status, BytesCopied, SHA256 hex digest,
// RemotePath, Duration, and redacted ErrorMessage on failure.
//
// # Example
//
//	res := client.CopyFile(ctx, host, spec)
//	if !res.OK() {
//	    return fmt.Errorf("%s", res.ErrorMessage)
//	}
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client_test.go:1848 (direct call)
//   - internal/infra/ssh/client_test.go:1874 (direct call)
//   - internal/infra/ssh/client_test.go:1903 (direct call)
//   - internal/infra/ssh/client_test.go:1922 (direct call)
//   - internal/infra/ssh/client_test.go:1937 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (c *Client) CopyFile(ctx context.Context, host inventory.Host, spec execution.CopySpec) execution.CopyResult {
	start := time.Now()
	base := execution.CopyResult{
		HostID:     host.ID(),
		Address:    host.Endpoint().Address(),
		Username:   host.Username().String(),
		RemotePath: spec.RemotePath(),
	}
	if spec.DryRun() {
		base.Status = execution.HostStatusDryRun
		base.Duration = time.Since(start)
		return base
	}
	if err := ctx.Err(); err != nil {
		return c.classifyCopyError(ctx, base, start, err)
	}

	sftpBin, err := exec.LookPath(c.sftpBinary)
	if err != nil {
		return c.classifyCopyError(ctx, base, start, fmt.Errorf("resolve sftp binary %q: %w: %w", c.sftpBinary, security.ErrMissingBinary, err))
	}

	localPath, err := security.ExpandHomePath(spec.LocalPath())
	if err != nil {
		return c.classifyCopyError(ctx, base, start, fmt.Errorf("expand local path %q: %w", spec.LocalPath(), err))
	}
	bytesCopied, localSHA, err := digestRegularFile(localPath, spec.MaxBytes())
	if err != nil {
		return c.classifyCopyError(ctx, base, start, err)
	}

	setup, err := c.prepareTransport(ctx, host)
	if err != nil {
		return c.classifyCopyError(ctx, base, start, err)
	}
	defer setup.cleanup()

	verifyDir, err := os.MkdirTemp("", "fleet-copy-verify-*")
	if err != nil {
		return c.classifyCopyError(ctx, base, start, fmt.Errorf("create copy verification dir: %w", err))
	}
	defer func() {
		// Cleanup of temporary verification directory; best-effort on return.
		_ = os.RemoveAll(verifyDir)
	}()
	if err := os.Chmod(verifyDir, 0o700); err != nil {
		return c.classifyCopyError(ctx, base, start, fmt.Errorf("secure copy verification dir: %w", err))
	}
	localVerifyTmp := filepath.Join(verifyDir, "verify.tmp")

	suffix, err := randomHex8()
	if err != nil {
		return c.classifyCopyError(ctx, base, start, err)
	}
	remoteTmp := spec.RemotePath() + ".fleet." + suffix + ".tmp"

	qLocal, err := quoteSFTPArg(localPath)
	if err != nil {
		return c.classifyCopyError(ctx, base, start, err)
	}
	qRemoteTmp, err := quoteSFTPArg(remoteTmp)
	if err != nil {
		return c.classifyCopyError(ctx, base, start, err)
	}
	qLocalVerify, err := quoteSFTPArg(localVerifyTmp)
	if err != nil {
		return c.classifyCopyError(ctx, base, start, err)
	}
	qRemoteDst, err := quoteSFTPArg(spec.RemotePath())
	if err != nil {
		return c.classifyCopyError(ctx, base, start, err)
	}

	sftpArgs := c.buildSFTPArgs(host, setup)
	sftpEnv := buildMinimalEnv(c.useAgent, c.agentSockPath, setup.askpassEnv)

	cleanupRemoteTmp := false
	defer func() {
		if !cleanupRemoteTmp {
			return
		}
		// Use a fresh bounded context so cancellation of the outer transfer
		// does not skip best-effort removal of the remote staging file.
		cleanCtx, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
		defer cancel()
		_, _ = c.runSFTPBatch(cleanCtx, sftpBin, sftpArgs, sftpEnv, host.Endpoint().Address(), "rm "+qRemoteTmp+"\n")
	}()

	c.emitTrace("sftp", host.Endpoint().Address(), fmt.Sprintf("copy %s -> %s (mode %04o)", localPath, spec.RemotePath(), spec.Mode()))
	cleanupRemoteTmp = true

	batch1 := fmt.Sprintf("put %s %s\nchmod %04o %s\nget %s %s\n",
		qLocal, qRemoteTmp, spec.Mode(), qRemoteTmp, qRemoteTmp, qLocalVerify)
	if stderr, err := c.runSFTPBatch(ctx, sftpBin, sftpArgs, sftpEnv, host.Endpoint().Address(), batch1); err != nil {
		return c.classifyCopyError(ctx, base, start, classifyCommandFailure("sftp upload/verify-get", err, stderr))
	}

	verifySize, verifySHA, err := digestRegularFile(localVerifyTmp, spec.MaxBytes())
	if err != nil {
		return c.classifyCopyError(ctx, base, start, fmt.Errorf("read back remote staging file: %w: %w", ErrCopyFailed, err))
	}
	if verifySize != bytesCopied || subtle.ConstantTimeCompare([]byte(verifySHA), []byte(localSHA)) != 1 {
		return c.classifyCopyError(ctx, base, start, fmt.Errorf("remote SHA-256 verification failed (local=%s/%d remote=%s/%d): %w",
			localSHA, bytesCopied, verifySHA, verifySize, ErrCopyFailed))
	}

	batch2 := fmt.Sprintf("rename %s %s\n", qRemoteTmp, qRemoteDst)
	if stderr2, err2 := c.runSFTPBatch(ctx, sftpBin, sftpArgs, sftpEnv, host.Endpoint().Address(), batch2); err2 != nil {
		if ctx.Err() != nil || isHostKeyMismatchStderr(stderr2) || !isSFTPRenameExistsStderr(stderr2) {
			return c.classifyCopyError(ctx, base, start, classifyCommandFailure("sftp rename", err2, stderr2))
		}
		// SFTP v3 servers reject rename when destination exists; fall back to
		// explicit non-ignored rm + rename only when rename fails on existing target.
		fallbackBatch := fmt.Sprintf("rm %s\nrename %s %s\n", qRemoteDst, qRemoteTmp, qRemoteDst)
		if stderr3, err3 := c.runSFTPBatch(ctx, sftpBin, sftpArgs, sftpEnv, host.Endpoint().Address(), fallbackBatch); err3 != nil {
			return c.classifyCopyError(ctx, base, start, classifyCommandFailure("sftp overwrite rename", err3, stderr3))
		}
	}

	cleanupRemoteTmp = false
	base.Status = execution.HostStatusSucceeded
	base.BytesCopied = bytesCopied
	base.SHA256 = localSHA
	base.Duration = time.Since(start)
	c.emitTrace("copy", host.Endpoint().Address(), fmt.Sprintf("status=succeeded bytes=%d sha256=%s %s", bytesCopied, localSHA, base.Duration.Round(time.Millisecond)))
	return base
}

// FetchHostKeys discovers SSH host public keys for host using Client's
// configured binaries, key/agent settings, and timeouts.
//
// # Parameters
//
//   - ctx: Controls subprocess cancellation and deadline.
//   - host: Target Host entity (supports direct and JumpHost bastion discovery).
//
// # Returns
//
// Non-empty slice of normalized HostKeyEntry values or an error wrapping
// security.ErrMissingBinary, security.ErrHostKeyRequired, ErrNoAuthMethod,
// ErrHostKeyMismatch, or subprocess errors.
//
// # Example
//
//	entries, err := client.FetchHostKeys(ctx, host)
//	_, _ = entries, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - No statically resolvable in-repo references found in the stated scope.
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (c *Client) FetchHostKeys(ctx context.Context, host inventory.Host) ([]HostKeyEntry, error) {
	return FetchHostKeys(ctx, host, FetchHostKeysOptions{
		SSHBinary:             c.sshBinary,
		KeyscanBinary:         c.keyscanBinary,
		DefaultKeyPath:        c.defaultKeyPath,
		DefaultKnownHostsPath: c.hostKeyPolicy.KnownHostsPath(),
		Passphrase:            c.passphrase,
		UseAgent:              c.useAgent,
		AgentSockPath:         c.agentSockPath,
		Timeout:               c.dialTimeout,
		TraceFunc:             c.serializedTraceFunc(),
	})
}

// FetchHostKeys discovers SSH host public keys for host using system binaries:
// ssh-keyscan for direct hosts, or an isolated ssh ProxyJump probe with
// ephemeral known_hosts capture when host.JumpHost() is configured.
//
// # Parameters
//
//   - ctx: Controls subprocess cancellation and deadlines.
//   - host: Target Host entity to scan.
//   - opts: FetchHostKeysOptions configuring binary names, bastion auth, and
//     timeouts.
//
// # Returns
//
// Non-empty slice of HostKeyEntry values with normalized host patterns and
// "SHA256:..." fingerprints, or a fail-closed error when zero valid keys are
// captured or a required binary is missing.
//
// # Example
//
//	entries, err := FetchHostKeys(ctx, host, FetchHostKeysOptions{Timeout: 5 * time.Second})
//	_, _ = entries, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_trust.go:164 (direct call)
//   - internal/infra/ssh/client.go:525 (direct call)
//   - internal/infra/ssh/client_test.go:2059 (direct call)
//   - internal/infra/ssh/client_test.go:2069 (direct call)
//   - internal/infra/ssh/client_test.go:2081 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func FetchHostKeys(ctx context.Context, host inventory.Host, opts FetchHostKeysOptions) ([]HostKeyEntry, error) {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultDialTimeout
	}
	if host.JumpHost().IsZero() {
		return fetchDirectHostKeys(ctx, host.Endpoint(), opts.KeyscanBinary, timeout, opts.TraceFunc, opts.Passphrase)
	}
	return fetchBastionHostKeys(ctx, host, opts, timeout)
}

// FormatKnownHostsHost formats host and port into OpenSSH known_hosts host
// notation ("host" for port 22, "[host]:port" for any other port).
//
// # Parameters
//
//   - host: Hostname or IP literal (without brackets).
//   - port: TCP port in [1, 65535]; 0 is treated as DefaultSSHPort (22).
//
// # Returns
//
// Normalized OpenSSH known_hosts host pattern string.
//
// # Example
//
//	fmt.Println(FormatKnownHostsHost("127.0.0.1", 2201)) // [127.0.0.1]:2201
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:648 (direct call)
//   - internal/infra/ssh/client.go:2236 (direct call)
//   - internal/infra/ssh/client_test.go:1018 (direct call)
//   - internal/infra/ssh/client_test.go:2187 (direct call)
//   - internal/infra/ssh/client_test.go:2188 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func FormatKnownHostsHost(host string, port uint16) string {
	clean := strings.TrimSpace(host)
	clean = strings.TrimPrefix(clean, "[")
	clean = strings.TrimSuffix(clean, "]")
	if port == 0 || port == inventory.DefaultSSHPort {
		return clean
	}
	return fmt.Sprintf("[%s]:%d", clean, port)
}

// ParseKnownHostsLines parses OpenSSH known_hosts / ssh-keyscan text lines
// using Go stdlib base64 and SHA-256 only, normalizing each host field to
// host/port and validating the SSH public key wire prefix when present.
//
// # Parameters
//
//   - raw: Raw known_hosts or ssh-keyscan output bytes.
//   - host: Target hostname or IP literal used to normalize the host field.
//   - port: Target TCP port used to normalize the host field.
//
// # Returns
//
// Slice of parsed HostKeyEntry records, or an error if raw contains malformed
// key material. Comment and empty lines are skipped.
//
// # Example
//
//	entries, err := ParseKnownHostsLines(data, "127.0.0.1", 2201)
//	_, _ = entries, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:753 (direct call)
//   - internal/infra/ssh/client.go:937 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func ParseKnownHostsLines(raw []byte, host string, port uint16) ([]HostKeyEntry, error) {
	normHost := FormatKnownHostsHost(host, port)
	lines := strings.Split(string(raw), "\n")
	entries := make([]HostKeyEntry, 0, len(lines))
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "@") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 3 {
			continue
		}
		keyType := fields[1]
		pubB64 := fields[2]
		if strings.ContainsAny(keyType, "\r\n\x00") || keyType == "" {
			return nil, fmt.Errorf("invalid SSH host key type %q: %w", keyType, ErrHostKeyMismatch)
		}
		wire, err := base64.StdEncoding.DecodeString(pubB64)
		if err != nil || len(wire) < 4 {
			return nil, fmt.Errorf("decode SSH host public key for %s: %w", normHost, ErrHostKeyMismatch)
		}
		// Verify RFC 4253 length-prefixed algorithm tag when wire payload contains it.
		algLen := int(binary.BigEndian.Uint32(wire[:4]))
		if algLen <= 0 || 4+algLen > len(wire) || string(wire[4:4+algLen]) != keyType {
			return nil, fmt.Errorf("malformed SSH wire key algorithm for %s (%s): %w", normHost, keyType, ErrHostKeyMismatch)
		}
		sum := sha256.Sum256(wire)
		fp := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
		entries = append(entries, HostKeyEntry{
			Host:        normHost,
			KeyType:     keyType,
			PublicKey:   pubB64,
			Fingerprint: fp,
			Line:        fmt.Sprintf("%s %s %s", normHost, keyType, pubB64),
		})
	}
	return entries, nil
}

// fetchDirectHostKeys invokes ssh-keyscan for a direct endpoint without bastion.
//
// # Parameters
//
//   - ctx: Controls subprocess cancellation and deadline.
//   - ep: Target network Endpoint.
//   - keyscanBin: Binary name or path (defaults to "ssh-keyscan").
//   - timeout: Scan timeout duration.
//   - traceFn: Optional trace callback.
//   - pass: Optional passphrase secret redacted from trace lines.
//
// # Returns
//
// Non-empty slice of parsed HostKeyEntry records, or an error wrapping
// security.ErrMissingBinary or ErrHostKeyMismatch.
//
// # Example
//
//	entries, err := fetchDirectHostKeys(ctx, ep, "ssh-keyscan", 5*time.Second, nil, security.Secret{})
//	_, _ = entries, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:577 (direct call)
//   - internal/infra/ssh/client.go:1201 (direct call)
//   - internal/infra/ssh/client.go:1225 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func fetchDirectHostKeys(
	ctx context.Context,
	ep inventory.Endpoint,
	keyscanBin string,
	timeout time.Duration,
	traceFn func(string),
	pass security.Secret,
) ([]HostKeyEntry, error) {
	bin := strings.TrimSpace(keyscanBin)
	if bin == "" {
		bin = "ssh-keyscan"
	}
	resolved, err := exec.LookPath(bin)
	if err != nil {
		return nil, fmt.Errorf("resolve ssh-keyscan binary %q: %w: %w", bin, security.ErrMissingBinary, err)
	}
	sec := max(1, int(timeout.Seconds()))
	args := []string{
		"-T", strconv.Itoa(sec),
		"-p", strconv.Itoa(int(ep.Port())),
		"--",
		ep.Host(),
	}
	emitTraceWith(traceFn, pass, "keyscan", ep.Address(), fmt.Sprintf("ssh-keyscan -T %d -p %d -- %s", sec, ep.Port(), ep.Host()))

	cmd := exec.CommandContext(ctx, resolved, args...)
	cmd.Env = buildMinimalEnv(false, "", nil)
	cmd.WaitDelay = cmdWaitDelay
	stdoutBuf := newBoundedBuffer(maxScanOutputBytes, "", "", nil, nil)
	stderrBuf := newBoundedBuffer(maxScanOutputBytes, "", "", nil, nil)
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	runErr := cmd.Run()
	stdout, _ := stdoutBuf.Snapshot()
	stderr, _ := stderrBuf.Snapshot()
	entries, parseErr := ParseKnownHostsLines([]byte(stdout), ep.Host(), ep.Port())
	if parseErr != nil {
		return nil, parseErr
	}
	if len(entries) == 0 {
		if runErr != nil {
			return nil, fmt.Errorf("ssh-keyscan %s failed (%s): %w", ep.Address(), strings.TrimSpace(redactSecret(stderr, pass)), runErr)
		}
		return nil, fmt.Errorf("ssh-keyscan returned no host keys for %s: %w", ep.Address(), ErrHostKeyMismatch)
	}
	return entries, nil
}

// fetchBastionHostKeys probes a target reachable through host.JumpHost() by
// running ssh with an ephemeral 0600 config file that strictly verifies the
// bastion while capturing the target's host key into a fresh 0600 known_hosts.
//
// # Parameters
//
//   - ctx: Controls subprocess cancellation and deadline.
//   - host: Target Host with non-zero JumpHost().
//   - opts: FetchHostKeysOptions supplying ssh binary, bastion auth, and trace hook.
//   - timeout: Connection timeout duration.
//
// # Returns
//
// Non-empty slice of parsed HostKeyEntry records, or an error wrapping
// security.ErrMissingBinary, security.ErrHostKeyRequired, ErrNoAuthMethod, or
// ErrHostKeyMismatch.
//
// # Example
//
//	entries, err := fetchBastionHostKeys(ctx, host, opts, 5*time.Second)
//	_, _ = entries, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:579 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func fetchBastionHostKeys(ctx context.Context, host inventory.Host, opts FetchHostKeysOptions, timeout time.Duration) ([]HostKeyEntry, error) {
	return fetchBastionHostKeysWithOverride(ctx, host, opts, "", timeout)
}

// fetchBastionHostKeysWithOverride implements bastion host-key discovery with
// an optional overrideBastionKH path (used by HostKeyModePinned after verifying
// the bastion pin out of band).
//
// # Parameters
//
//   - ctx: Controls subprocess cancellation and deadline.
//   - host: Target Host with non-zero JumpHost().
//   - opts: FetchHostKeysOptions supplying ssh binary, bastion auth, and trace hook.
//   - overrideBastionKH: Optional pre-verified bastion known_hosts path overriding
//     host/jump known_hosts settings when non-empty.
//   - timeout: Connection timeout duration.
//
// # Returns
//
// Non-empty slice of parsed HostKeyEntry records, or an error wrapping
// security.ErrMissingBinary, security.ErrHostKeyRequired, ErrNoAuthMethod, or
// ErrHostKeyMismatch.
//
// # Example
//
//	entries, err := fetchBastionHostKeysWithOverride(ctx, host, opts, "/tmp/bastion_kh", 5*time.Second)
//	_, _ = entries, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:796 (direct call)
//   - internal/infra/ssh/client.go:1239 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func fetchBastionHostKeysWithOverride(ctx context.Context, host inventory.Host, opts FetchHostKeysOptions, overrideBastionKH string, timeout time.Duration) ([]HostKeyEntry, error) {
	sshBin := strings.TrimSpace(opts.SSHBinary)
	if sshBin == "" {
		sshBin = "ssh"
	}
	resolvedSSH, err := exec.LookPath(sshBin)
	if err != nil {
		return nil, fmt.Errorf("resolve ssh binary %q: %w: %w", sshBin, security.ErrMissingBinary, err)
	}

	jump := host.JumpHost()
	bastionKH := overrideBastionKH
	if bastionKH == "" {
		bastionKH = firstNonEmpty(jump.KnownHostsPath(), host.KnownHostsPath(), opts.DefaultKnownHostsPath)
	}
	bastionKH, err = security.ExpandHomePath(bastionKH)
	if err != nil {
		return nil, fmt.Errorf("expand bastion known_hosts path: %w", err)
	}
	if bastionKH == "" {
		return nil, fmt.Errorf("bastion known_hosts required for %s: %w", jump.Endpoint().Address(), security.ErrHostKeyRequired)
	}

	bastionKeyRaw := firstNonEmpty(jump.KeyPath(), host.KeyPath(), opts.DefaultKeyPath)
	bastionKey, err := validateRestrictedKeyPath(bastionKeyRaw)
	if err != nil {
		return nil, err
	}

	agentSock := strings.TrimSpace(opts.AgentSockPath)
	if opts.UseAgent && agentSock == "" {
		agentSock = os.Getenv("SSH_AUTH_SOCK")
	}
	if bastionKey == "" && !(opts.UseAgent && agentSock != "") {
		return nil, ErrNoAuthMethod
	}

	tmpDir, err := os.MkdirTemp("", "fleet-keyscan-bastion-*")
	if err != nil {
		return nil, fmt.Errorf("create bastion scan temp dir: %w", err)
	}
	defer func() {
		// Cleanup of ephemeral bastion scan directory; best-effort on return.
		_ = os.RemoveAll(tmpDir)
	}()
	if err := os.Chmod(tmpDir, 0o700); err != nil {
		return nil, fmt.Errorf("secure bastion scan temp dir: %w", err)
	}

	tempEmptyKH := filepath.Join(tmpDir, "target_known_hosts")
	if err := writeRestrictedFile(tempEmptyKH, nil); err != nil {
		return nil, fmt.Errorf("create temporary target known_hosts: %w", err)
	}

	var askpassEnv []string
	if !opts.Passphrase.IsZero() {
		var apErr error
		askpassEnv, apErr = createAskpassArtifacts(tmpDir, opts.Passphrase)
		if apErr != nil {
			return nil, apErr
		}
	}

	sec := max(1, int(timeout.Seconds()))
	cfgText, err := buildBastionScanSSHConfig(host, bastionKey, bastionKH, tempEmptyKH, opts.UseAgent, !opts.Passphrase.IsZero(), sec)
	if err != nil {
		return nil, err
	}
	sshConfigPath := filepath.Join(tmpDir, "ssh_config")
	if err := writeRestrictedFile(sshConfigPath, []byte(cfgText)); err != nil {
		return nil, fmt.Errorf("write ephemeral ssh config: %w", err)
	}

	emitTraceWith(opts.TraceFunc, opts.Passphrase, "keyscan", host.Endpoint().Address(),
		fmt.Sprintf("bastion=%s target=%s", jump.Endpoint().Address(), host.Endpoint().Address()))

	cmd := exec.CommandContext(ctx, resolvedSSH, "-F", sshConfigPath, "--", "fleet-target", ":")
	cmd.Env = buildMinimalEnv(opts.UseAgent, agentSock, askpassEnv)
	cmd.WaitDelay = cmdWaitDelay
	stdoutBuf := newBoundedBuffer(maxScanOutputBytes, "", "", nil, nil)
	stderrBuf := newBoundedBuffer(maxScanOutputBytes, "", "", nil, nil)
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	runErr := cmd.Run()
	stderr, _ := stderrBuf.Snapshot()
	if isHostKeyMismatchStderr(stderr) {
		return nil, fmt.Errorf("bastion host key verification failed (%s): %w", strings.TrimSpace(redactSecret(stderr, opts.Passphrase)), ErrHostKeyMismatch)
	}

	f, err := os.Open(tempEmptyKH)
	if err != nil {
		return nil, fmt.Errorf("open captured target known_hosts: %w", err)
	}
	defer func() {
		// Read-only handle; close error does not alter captured host keys.
		_ = f.Close()
	}()
	khBytes, readErr := io.ReadAll(io.LimitReader(f, maxScanOutputBytes+1))
	if readErr != nil {
		return nil, fmt.Errorf("read captured target known_hosts: %w", readErr)
	}
	if int64(len(khBytes)) > maxScanOutputBytes {
		return nil, fmt.Errorf("captured target known_hosts exceeds %d bytes: %w", maxScanOutputBytes, ErrHostKeyMismatch)
	}

	entries, parseErr := ParseKnownHostsLines(khBytes, host.Endpoint().Host(), host.Endpoint().Port())
	if parseErr != nil {
		return nil, parseErr
	}
	if len(entries) == 0 {
		if runErr != nil {
			return nil, fmt.Errorf("bastion key probe for %s failed (%s): %w", host.Endpoint().Address(), strings.TrimSpace(redactSecret(stderr, opts.Passphrase)), runErr)
		}
		return nil, fmt.Errorf("bastion key probe captured no host keys for %s: %w", host.Endpoint().Address(), ErrHostKeyMismatch)
	}
	return entries, nil
}

// runSSHCommand executes an SSH command or ping against host using the host
// system ssh binary, enforcing host-key verification and bounded output.
//
// # Parameters
//
//   - ctx: Controls subprocess cancellation and deadline.
//   - host: Validated target Host entity.
//   - traceStage: Trace label ("exec" or "ping").
//   - remoteCmd: Command passed after "-- <host>" (":" for Ping).
//   - maxOutputBytes: Independent stdout and stderr retention cap.
//
// # Returns
//
// Finalized execution.HostResult with status, exit code, bounded streams, and
// redacted ErrorMessage.
//
// # Example
//
//	res := c.runSSHCommand(ctx, host, "ping", ":", execution.DefaultMaxOutputBytes)
//	_ = res
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:295 (direct call)
//   - internal/infra/ssh/client.go:333 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (c *Client) runSSHCommand(ctx context.Context, host inventory.Host, traceStage, remoteCmd string, maxOutputBytes int64) execution.HostResult {
	start := time.Now()
	base := execution.HostResult{
		HostID:   host.ID(),
		Address:  host.Endpoint().Address(),
		Username: host.Username().String(),
		ExitCode: -1,
	}

	if err := ctx.Err(); err != nil {
		return c.classifyHostError(ctx, base, start, err)
	}

	setup, err := c.prepareTransport(ctx, host)
	if err != nil {
		return c.classifyHostError(ctx, base, start, err)
	}
	defer setup.cleanup()

	args := c.buildSSHArgs(host, setup, remoteCmd)
	c.emitTrace("ssh", host.Endpoint().Address(), fmt.Sprintf("user=%s port=%d jump=%q", host.Username().String(), host.Endpoint().Port(), host.JumpHost().String()))

	cmd := exec.CommandContext(ctx, c.sshBinary, args...)
	cmd.Env = buildMinimalEnv(c.useAgent, c.agentSockPath, setup.askpassEnv)
	cmd.WaitDelay = cmdWaitDelay

	stdoutBuf := newBoundedBuffer(maxOutputBytes, host.ID(), "stdout", c.outputLineSink, &c.sinkMu)
	stderrBuf := newBoundedBuffer(maxOutputBytes, host.ID(), "stderr", c.outputLineSink, &c.sinkMu)
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	runErr := cmd.Run()
	stdoutBuf.FlushLines()
	stderrBuf.FlushLines()

	base.Stdout, base.StdoutTruncated = stdoutBuf.Snapshot()
	base.Stderr, base.StderrTruncated = stderrBuf.Snapshot()
	base.Duration = time.Since(start)

	if runErr == nil {
		base.Status = execution.HostStatusSucceeded
		base.ExitCode = 0
		c.emitTrace(traceStage, host.Endpoint().Address(), fmt.Sprintf("exit=0 %s", base.Duration.Round(time.Millisecond)))
		return base
	}

	// Check cancellation/timeout before ExitError because CommandContext kills
	// the child process on context termination, which surfaces as an ExitError.
	if ctx.Err() != nil || errors.Is(runErr, context.DeadlineExceeded) || errors.Is(runErr, context.Canceled) {
		res := c.classifyHostError(ctx, base, start, runErr)
		c.emitTrace(traceStage, host.Endpoint().Address(), fmt.Sprintf("status=%s %s", res.Status, res.Duration.Round(time.Millisecond)))
		return res
	}

	if isHostKeyMismatchStderr(base.Stderr) {
		res := c.classifyHostError(ctx, base, start, fmt.Errorf("ssh %s: %w", strings.TrimSpace(base.Stderr), ErrHostKeyMismatch))
		c.emitTrace(traceStage, host.Endpoint().Address(), fmt.Sprintf("exit=%d host_key_mismatch %s", res.ExitCode, res.Duration.Round(time.Millisecond)))
		return res
	}

	if exitErr, ok := errors.AsType[*exec.ExitError](runErr); ok {
		base.Status = execution.HostStatusFailed
		base.ExitCode = exitErr.ExitCode()
		base.ErrorMessage = fmt.Sprintf("remote command exited with status %d", base.ExitCode)
		if detail := strings.TrimSpace(base.Stderr); detail != "" {
			base.ErrorMessage = redactSecret(fmt.Sprintf("%s: %s", base.ErrorMessage, detail), c.passphrase)
		}
		c.emitTrace(traceStage, host.Endpoint().Address(), fmt.Sprintf("exit=%d %s", base.ExitCode, base.Duration.Round(time.Millisecond)))
		return base
	}

	res := c.classifyHostError(ctx, base, start, runErr)
	c.emitTrace(traceStage, host.Endpoint().Address(), fmt.Sprintf("status=%s %s", res.Status, res.Duration.Round(time.Millisecond)))
	return res
}

type transportSetup struct {
	keyPath        string
	knownHostsPath string
	sshConfigPath  string
	jumpSpec       string
	askpassEnv     []string
	tempDirs       []string
}

// cleanup removes all ephemeral 0700 directories owned by transportSetup.
//
// # Parameters
//
// None. Idempotent via clearing tempDirs.
//
// # Returns
//
// None. Best-effort directory removal.
//
// # Example
//
//	defer setup.cleanup()
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:405 (direct call)
//   - internal/infra/ssh/client.go:996 (direct call)
//   - internal/infra/ssh/client.go:1132 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (s *transportSetup) cleanup() {
	for _, d := range s.tempDirs {
		if d != "" {
			_ = os.RemoveAll(d)
		}
	}
	s.tempDirs = nil
}

// prepareTransport validates per-host key permissions, checks auth availability,
// enforces strict or pinned host-key policy (including bastion verification),
// and materializes any ephemeral 0600 ssh_config/askpass/known_hosts files.
//
// # Parameters
//
//   - ctx: Controls pinned host-key discovery subprocesses.
//   - host: Target Host entity.
//
// # Returns
//
// Configured *transportSetup whose cleanup() method must be deferred on success,
// or an error wrapping ErrNoAuthMethod, ErrHostKeyMismatch, security errors, or
// OS errors (all ephemeral directories are cleaned up before returning an error).
//
// # Example
//
//	setup, err := c.prepareTransport(ctx, host)
//	if err != nil {
//	    return err
//	}
//	defer setup.cleanup()
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:401 (direct call)
//   - internal/infra/ssh/client.go:992 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (c *Client) prepareTransport(ctx context.Context, host inventory.Host) (*transportSetup, error) {
	setup := &transportSetup{}
	cleanupOnErr := true
	defer func() {
		if cleanupOnErr {
			setup.cleanup()
		}
	}()

	keyPath := c.defaultKeyPath
	if host.KeyPath() != "" {
		var err error
		keyPath, err = validateRestrictedKeyPath(host.KeyPath())
		if err != nil {
			return nil, err
		}
	} else if keyPath != "" {
		var err error
		keyPath, err = validateRestrictedKeyPath(keyPath)
		if err != nil {
			return nil, err
		}
	}
	if keyPath == "" && !(c.useAgent && c.agentSockPath != "") {
		return nil, ErrNoAuthMethod
	}
	setup.keyPath = keyPath

	jump := host.JumpHost()
	var jumpKey string
	if !jump.IsZero() && jump.KeyPath() != "" {
		var err error
		jumpKey, err = validateRestrictedKeyPath(jump.KeyPath())
		if err != nil {
			return nil, err
		}
	}

	var jumpKH string
	switch c.hostKeyPolicy.Mode() {
	case security.HostKeyModeStrict:
		khRaw := firstNonEmpty(host.KnownHostsPath(), c.hostKeyPolicy.KnownHostsPath())
		khExpanded, err := security.ExpandHomePath(khRaw)
		if err != nil {
			return nil, fmt.Errorf("expand known_hosts path: %w", err)
		}
		if khExpanded == "" {
			return nil, security.ErrHostKeyRequired
		}
		setup.knownHostsPath = khExpanded

		if !jump.IsZero() && jump.KnownHostsPath() != "" {
			jkh, err := security.ExpandHomePath(jump.KnownHostsPath())
			if err != nil {
				return nil, fmt.Errorf("expand jump known_hosts path: %w", err)
			}
			jumpKH = jkh
		}

	case security.HostKeyModePinned:
		khDir, err := os.MkdirTemp("", "fleet-pinned-kh-*")
		if err != nil {
			return nil, fmt.Errorf("create pinned known_hosts dir: %w", err)
		}
		setup.tempDirs = append(setup.tempDirs, khDir)
		if err := os.Chmod(khDir, 0o700); err != nil {
			return nil, fmt.Errorf("secure pinned known_hosts dir: %w", err)
		}

		if jump.IsZero() {
			pin, ok := lookupPin(c.hostKeyPolicy, host.Endpoint())
			if !ok {
				return nil, fmt.Errorf("no pinned host key for %q: %w", host.Endpoint().Address(), ErrHostKeyMismatch)
			}
			entries, err := fetchDirectHostKeys(ctx, host.Endpoint(), c.keyscanBinary, c.dialTimeout, c.serializedTraceFunc(), c.passphrase)
			if err != nil {
				return nil, err
			}
			matched := filterEntriesByPin(entries, pin)
			if len(matched) == 0 {
				return nil, fmt.Errorf("host %q presented key %s, expected %s: %w",
					host.Endpoint().Address(), entries[0].Fingerprint, pin, ErrHostKeyMismatch)
			}
			khPath := filepath.Join(khDir, "known_hosts")
			if err := writeKnownHostsFile(khPath, matched); err != nil {
				return nil, err
			}
			setup.knownHostsPath = khPath
		} else {
			targetPin, ok := lookupPin(c.hostKeyPolicy, host.Endpoint())
			if !ok {
				return nil, fmt.Errorf("no pinned host key for target %q: %w", host.Endpoint().Address(), ErrHostKeyMismatch)
			}
			bastionPin, ok := lookupPin(c.hostKeyPolicy, jump.Endpoint())
			if !ok {
				return nil, fmt.Errorf("no pinned host key for bastion %q: %w", jump.Endpoint().Address(), ErrHostKeyMismatch)
			}

			bastionEntries, err := fetchDirectHostKeys(ctx, jump.Endpoint(), c.keyscanBinary, c.dialTimeout, c.serializedTraceFunc(), c.passphrase)
			if err != nil {
				return nil, err
			}
			matchedBastion := filterEntriesByPin(bastionEntries, bastionPin)
			if len(matchedBastion) == 0 {
				return nil, fmt.Errorf("bastion %q presented key %s, expected %s: %w",
					jump.Endpoint().Address(), bastionEntries[0].Fingerprint, bastionPin, ErrHostKeyMismatch)
			}
			bastionKHPath := filepath.Join(khDir, "bastion_known_hosts")
			if err := writeKnownHostsFile(bastionKHPath, matchedBastion); err != nil {
				return nil, err
			}

			targetEntries, err := fetchBastionHostKeysWithOverride(ctx, host, FetchHostKeysOptions{
				SSHBinary:      c.sshBinary,
				KeyscanBinary:  c.keyscanBinary,
				DefaultKeyPath: firstNonEmpty(jumpKey, c.defaultKeyPath),
				Passphrase:     c.passphrase,
				UseAgent:       c.useAgent,
				AgentSockPath:  c.agentSockPath,
				Timeout:        c.dialTimeout,
				TraceFunc:      c.serializedTraceFunc(),
			}, bastionKHPath, c.dialTimeout)
			if err != nil {
				return nil, err
			}
			matchedTarget := filterEntriesByPin(targetEntries, targetPin)
			if len(matchedTarget) == 0 {
				return nil, fmt.Errorf("target %q presented key %s, expected %s: %w",
					host.Endpoint().Address(), targetEntries[0].Fingerprint, targetPin, ErrHostKeyMismatch)
			}

			targetKHPath := filepath.Join(khDir, "target_known_hosts")
			if err := writeKnownHostsFile(targetKHPath, matchedTarget); err != nil {
				return nil, err
			}
			setup.knownHostsPath = targetKHPath
			jumpKH = bastionKHPath
		}

	default:
		return nil, security.ErrHostKeyRequired
	}

	if !jump.IsZero() {
		// OpenSSH -J user@host:port does not forward CLI -o UserKnownHostsFile,
		// -o BatchMode, or -i flags to the internal ProxyCommand bastion hop.
		// Always emit an ephemeral 0600 -F ssh_config with Host fleet-bastion
		// so both strict known_hosts and non-interactive auth apply to the jump.
		cfgDir, err := os.MkdirTemp("", "fleet-sshcfg-*")
		if err != nil {
			return nil, fmt.Errorf("create ephemeral ssh config dir: %w", err)
		}
		setup.tempDirs = append(setup.tempDirs, cfgDir)
		if err := os.Chmod(cfgDir, 0o700); err != nil {
			return nil, fmt.Errorf("secure ephemeral ssh config dir: %w", err)
		}
		effectiveJumpKey := firstNonEmpty(jumpKey, keyPath)
		effectiveJumpKH := firstNonEmpty(jumpKH, setup.knownHostsPath)
		cfgText, err := buildJumpHostSSHConfig(jump, effectiveJumpKey, effectiveJumpKH, c.useAgent, !c.passphrase.IsZero(), c.connectTimeoutSec())
		if err != nil {
			return nil, err
		}
		cfgPath := filepath.Join(cfgDir, "ssh_config")
		if err := writeRestrictedFile(cfgPath, []byte(cfgText)); err != nil {
			return nil, fmt.Errorf("write ephemeral jump ssh config: %w", err)
		}
		setup.sshConfigPath = cfgPath
		setup.jumpSpec = "fleet-bastion"
	}

	if !c.passphrase.IsZero() {
		apDir, err := os.MkdirTemp("", "fleet-askpass-*")
		if err != nil {
			return nil, fmt.Errorf("create askpass temp dir: %w", err)
		}
		setup.tempDirs = append(setup.tempDirs, apDir)
		if err := os.Chmod(apDir, 0o700); err != nil {
			return nil, fmt.Errorf("secure askpass temp dir: %w", err)
		}
		apEnv, err := createAskpassArtifacts(apDir, c.passphrase)
		if err != nil {
			return nil, err
		}
		setup.askpassEnv = apEnv
	}

	cleanupOnErr = false
	return setup, nil
}

// buildSSHArgs constructs the hardened argument vector for the host ssh binary
// without shell interpolation.
//
// # Parameters
//
//   - host: Target Host entity.
//   - setup: Validated transportSetup with key, known_hosts, jump, and askpass state.
//   - remoteCmd: Remote command string appended after "-- <host>".
//
// # Returns
//
// Slice of ssh CLI arguments.
//
// # Example
//
//	args := c.buildSSHArgs(host, setup, "sudo date")
//	_ = args
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:998 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (c *Client) buildSSHArgs(host inventory.Host, setup *transportSetup, remoteCmd string) []string {
	cfgFile := "/dev/null"
	if setup.sshConfigPath != "" {
		cfgFile = setup.sshConfigPath
	}
	batchMode := "yes"
	if len(setup.askpassEnv) > 0 {
		batchMode = "no"
	}

	args := []string{
		"-T",
		"-F", cfgFile,
		"-p", strconv.Itoa(int(host.Endpoint().Port())),
		"-l", host.Username().String(),
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile=" + setup.knownHostsPath,
		"-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "IdentitiesOnly=yes",
		"-o", "ConnectTimeout=" + strconv.Itoa(c.connectTimeoutSec()),
		"-o", "ServerAliveInterval=15",
		"-o", "ServerAliveCountMax=3",
		"-o", "PreferredAuthentications=publickey",
		"-o", "PubkeyAuthentication=yes",
		"-o", "PasswordAuthentication=no",
		"-o", "KbdInteractiveAuthentication=no",
		"-o", "BatchMode=" + batchMode,
	}
	if !c.useAgent {
		args = append(args, "-o", "IdentityAgent=none")
	}
	if setup.keyPath != "" {
		args = append(args, "-i", setup.keyPath)
	}
	if setup.jumpSpec != "" {
		args = append(args, "-J", setup.jumpSpec)
	}
	args = append(args, "--", host.Endpoint().Host(), remoteCmd)
	return args
}

// buildSFTPArgs constructs the hardened argument vector for the host sftp binary
// in non-interactive batch mode ("-b -").
//
// # Parameters
//
//   - host: Target Host entity.
//   - setup: Validated transportSetup with key, known_hosts, jump, and askpass state.
//
// # Returns
//
// Slice of sftp CLI arguments.
//
// # Example
//
//	args := c.buildSFTPArgs(host, setup)
//	_ = args
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:443 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (c *Client) buildSFTPArgs(host inventory.Host, setup *transportSetup) []string {
	cfgFile := "/dev/null"
	if setup.sshConfigPath != "" {
		cfgFile = setup.sshConfigPath
	}
	batchMode := "yes"
	if len(setup.askpassEnv) > 0 {
		batchMode = "no"
	}

	args := []string{
		"-b", "-",
		"-F", cfgFile,
		"-P", strconv.Itoa(int(host.Endpoint().Port())),
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile=" + setup.knownHostsPath,
		"-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "IdentitiesOnly=yes",
		"-o", "ConnectTimeout=" + strconv.Itoa(c.connectTimeoutSec()),
		"-o", "ServerAliveInterval=15",
		"-o", "ServerAliveCountMax=3",
		"-o", "PreferredAuthentications=publickey",
		"-o", "PubkeyAuthentication=yes",
		"-o", "PasswordAuthentication=no",
		"-o", "KbdInteractiveAuthentication=no",
		"-o", "BatchMode=" + batchMode,
	}
	if !c.useAgent {
		args = append(args, "-o", "IdentityAgent=none")
	}
	if setup.keyPath != "" {
		args = append(args, "-i", setup.keyPath)
	}
	if setup.jumpSpec != "" {
		args = append(args, "-J", setup.jumpSpec)
	}
	args = append(args, "--", formatSFTPDest(host))
	return args
}

// runSFTPBatch runs sftpBin with args, minimal env, and batchScript on stdin,
// capturing bounded stdout/stderr for diagnostics.
//
// # Parameters
//
//   - ctx: Controls subprocess cancellation and deadline.
//   - sftpBin: Resolved path to the sftp binary.
//   - args: Hardened sftp CLI arguments.
//   - env: Minimal subprocess environment from buildMinimalEnv.
//   - targetAddr: Target address string for trace output.
//   - batchScript: Validated SFTP batch commands fed via stdin.
//
// # Returns
//
// Redacted stderr output and any execution error.
//
// # Example
//
//	stderr, err := c.runSFTPBatch(ctx, sftpBin, args, env, host.Endpoint().Address(), "rm \"/tmp/x\"\n")
//	_, _ = stderr, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:455 (direct call)
//   - internal/infra/ssh/client.go:463 (direct call)
//   - internal/infra/ssh/client.go:477 (direct call)
//   - internal/infra/ssh/client.go:484 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (c *Client) runSFTPBatch(ctx context.Context, sftpBin string, args, env []string, targetAddr, batchScript string) (string, error) {
	cmd := exec.CommandContext(ctx, sftpBin, args...)
	cmd.Env = env
	cmd.WaitDelay = cmdWaitDelay
	cmd.Stdin = strings.NewReader(batchScript)

	stdoutBuf := newBoundedBuffer(execution.DefaultMaxOutputBytes, "", "", nil, nil)
	stderrBuf := newBoundedBuffer(execution.DefaultMaxOutputBytes, "", "", nil, nil)
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	runErr := cmd.Run()
	stderr, _ := stderrBuf.Snapshot()
	stderr = redactSecret(stderr, c.passphrase)
	if runErr != nil {
		c.emitTrace("sftp", targetAddr, fmt.Sprintf("batch error: %v", redactSecret(runErr.Error(), c.passphrase)))
	}
	return stderr, runErr
}

// connectTimeoutSec returns c.dialTimeout rounded to whole seconds with a floor
// of 1 second for OpenSSH ConnectTimeout.
//
// # Parameters
//
// None. Operates on immutable Client configuration.
//
// # Returns
//
// Positive integer seconds (>= 1).
//
// # Example
//
//	sec := c.connectTimeoutSec()
//	_ = sec
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:1285 (direct call)
//   - internal/infra/ssh/client.go:1361 (direct call)
//   - internal/infra/ssh/client.go:1425 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (c *Client) connectTimeoutSec() int {
	sec := int(c.dialTimeout.Seconds())
	if sec < 1 {
		return 1
	}
	return sec
}

// serializedTraceFunc returns a wrapper around c.traceFunc that serializes
// concurrent invocations under c.traceMu (a leaf lock never held across any
// other Client or buffer lock), or nil when TraceFunc is unset.
//
// # Parameters
//
// None. Operates on immutable c.traceFunc via c.traceMu.
//
// # Returns
//
// Synchronized trace callback or nil.
//
// # Example
//
//	fn := c.serializedTraceFunc()
//	if fn != nil {
//	    fn("+ [ssh 127.0.0.1:2201] ok")
//	}
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:534 (direct call)
//   - internal/infra/ssh/client.go:1201 (direct call)
//   - internal/infra/ssh/client.go:1225 (direct call)
//   - internal/infra/ssh/client.go:1247 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (c *Client) serializedTraceFunc() func(string) {
	if c.traceFunc == nil {
		return nil
	}
	return func(line string) {
		c.traceMu.Lock()
		defer c.traceMu.Unlock()
		c.traceFunc(line)
	}
}

// emitTrace sends a redacted trace line to c.traceFunc under c.traceMu when
// TraceFunc is configured.
//
// # Parameters
//
//   - stage: Subsystem stage label (e.g. "ssh", "exec", "sftp", "copy").
//   - target: Target endpoint address.
//   - detail: Non-secret status or command summary; any Passphrase value is
//     replaced with security.Placeholder.
//
// # Returns
//
// None.
//
// # Example
//
//	c.emitTrace("exec", "127.0.0.1:2201", "exit=0 12ms")
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:458 (direct call)
//   - internal/infra/ssh/client.go:494 (direct call)
//   - internal/infra/ssh/client.go:999 (direct call)
//   - internal/infra/ssh/client.go:1021 (direct call)
//   - internal/infra/ssh/client.go:1029 (direct call)
//   - internal/infra/ssh/client.go:1035 (direct call)
//   - internal/infra/ssh/client.go:1046 (direct call)
//   - internal/infra/ssh/client.go:1051 (direct call)
//   - internal/infra/ssh/client.go:1493 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (c *Client) emitTrace(stage, target, detail string) {
	c.traceMu.Lock()
	defer c.traceMu.Unlock()
	if c.traceFunc == nil {
		return
	}
	line := fmt.Sprintf("+ [%s %s] %s", stage, target, detail)
	c.traceFunc(redactSecret(line, c.passphrase))
}

// emitTraceWith sends a redacted trace line to an arbitrary traceFn callback.
//
// # Parameters
//
//   - traceFn: Optional callback; no-op when nil.
//   - pass: Optional passphrase secret redacted from the line.
//   - stage: Subsystem stage label.
//   - target: Target address string.
//   - detail: Trace detail string.
//
// # Returns
//
// None.
//
// # Example
//
//	emitTraceWith(traceFn, security.Secret{}, "keyscan", "127.0.0.1:2201", "done")
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:740 (direct call)
//   - internal/infra/ssh/client.go:904 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func emitTraceWith(traceFn func(string), pass security.Secret, stage, target, detail string) {
	if traceFn == nil {
		return
	}
	line := fmt.Sprintf("+ [%s %s] %s", stage, target, detail)
	traceFn(redactSecret(line, pass))
}

// classifyHostError maps context timeouts, cancellations, and transport errors
// into a consistent HostResult without leaking raw credentials.
//
// # Parameters
//
//   - ctx: Per-host context used during execution.
//   - base: Partially populated HostResult.
//   - start: Operation start instant.
//   - err: Non-nil error returned by transport setup or command run.
//
// # Returns
//
// Finalized HostResult with Duration, Status, and redacted ErrorMessage.
//
// # Example
//
//	res := c.classifyHostError(ctx, base, start, err)
//	_ = res
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:989 (direct call)
//   - internal/infra/ssh/client.go:994 (direct call)
//   - internal/infra/ssh/client.go:1028 (direct call)
//   - internal/infra/ssh/client.go:1034 (direct call)
//   - internal/infra/ssh/client.go:1050 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (c *Client) classifyHostError(ctx context.Context, base execution.HostResult, start time.Time, err error) execution.HostResult {
	base.Duration = time.Since(start)
	switch {
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded):
		base.Status = execution.HostStatusTimedOut
		base.ErrorMessage = redactSecret(fmt.Sprintf("timed out after %s: %v", base.Duration.Round(time.Millisecond), err), c.passphrase)
	case errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled):
		base.Status = execution.HostStatusCancelled
		base.ErrorMessage = redactSecret(fmt.Sprintf("cancelled: %v", err), c.passphrase)
	default:
		base.Status = execution.HostStatusFailed
		base.ErrorMessage = redactSecret(err.Error(), c.passphrase)
	}
	return base
}

// classifyCopyError maps context timeouts, cancellations, and copy failures
// into a consistent CopyResult without leaking raw credentials.
//
// # Parameters
//
//   - ctx: Per-host copy context.
//   - base: Partially populated CopyResult.
//   - start: Operation start instant.
//   - err: Non-nil error describing the copy failure.
//
// # Returns
//
// Finalized CopyResult with Duration, Status, and redacted ErrorMessage.
//
// # Example
//
//	res := c.classifyCopyError(ctx, base, start, err)
//	_ = res
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:384 (direct call)
//   - internal/infra/ssh/client.go:389 (direct call)
//   - internal/infra/ssh/client.go:394 (direct call)
//   - internal/infra/ssh/client.go:398 (direct call)
//   - internal/infra/ssh/client.go:403 (direct call)
//   - internal/infra/ssh/client.go:409 (direct call)
//   - internal/infra/ssh/client.go:416 (direct call)
//   - internal/infra/ssh/client.go:422 (direct call)
//   - internal/infra/ssh/client.go:428 (direct call)
//   - internal/infra/ssh/client.go:432 (direct call)
//   - internal/infra/ssh/client.go:436 (direct call)
//   - internal/infra/ssh/client.go:440 (direct call)
//   - internal/infra/ssh/client.go:464 (direct call)
//   - internal/infra/ssh/client.go:469 (direct call)
//   - internal/infra/ssh/client.go:472 (direct call)
//   - internal/infra/ssh/client.go:479 (direct call)
//   - internal/infra/ssh/client.go:485 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (c *Client) classifyCopyError(ctx context.Context, base execution.CopyResult, start time.Time, err error) execution.CopyResult {
	base.Duration = time.Since(start)
	switch {
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded):
		base.Status = execution.HostStatusTimedOut
		base.ErrorMessage = redactSecret(fmt.Sprintf("timed out after %s: %v", base.Duration.Round(time.Millisecond), err), c.passphrase)
	case errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled):
		base.Status = execution.HostStatusCancelled
		base.ErrorMessage = redactSecret(fmt.Sprintf("cancelled: %v", err), c.passphrase)
	default:
		base.Status = execution.HostStatusFailed
		base.ErrorMessage = redactSecret(err.Error(), c.passphrase)
	}
	return base
}

// buildMinimalEnv constructs a minimal, isolated subprocess environment
// containing only PATH, HOME, optional LANG/LC_ALL, SSH_AUTH_SOCK (iff
// useAgent and agentSockPath is non-empty), and optional askpass variables.
//
// # Parameters
//
//   - useAgent: Enables passing SSH_AUTH_SOCK when agentSockPath is set.
//   - agentSockPath: Validated agent Unix socket path.
//   - askpassEnv: Optional key=value entries for SSH_ASKPASS delivery.
//
// # Returns
//
// Fresh environment slice suitable for exec.Cmd.Env.
//
// # Example
//
//	env := buildMinimalEnv(false, "", nil)
//	_ = env
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:444 (direct call)
//   - internal/infra/ssh/client.go:743 (direct call)
//   - internal/infra/ssh/client.go:908 (direct call)
//   - internal/infra/ssh/client.go:1002 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func buildMinimalEnv(useAgent bool, agentSockPath string, askpassEnv []string) []string {
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.Getenv("HOME"),
	}
	if lang, ok := os.LookupEnv("LANG"); ok && lang != "" {
		env = append(env, "LANG="+lang)
	}
	if lcAll, ok := os.LookupEnv("LC_ALL"); ok && lcAll != "" {
		env = append(env, "LC_ALL="+lcAll)
	}
	if useAgent && strings.TrimSpace(agentSockPath) != "" {
		env = append(env, "SSH_AUTH_SOCK="+strings.TrimSpace(agentSockPath))
	}
	env = append(env, askpassEnv...)
	return env
}

// createAskpassArtifacts writes the passphrase to a 0600 file inside askpassDir
// (clearing the temporary byte slice immediately) and writes an OS-appropriate
// executable helper that reads FLEET_ASKPASS_FILE without interpolating the
// secret into script contents or argv.
//
// # Parameters
//
//   - askpassDir: Existing 0700 temporary directory owned by the caller.
//   - pass: Non-zero redacting passphrase Secret.
//
// # Returns
//
// Environment entries ("FLEET_ASKPASS_FILE", "SSH_ASKPASS",
// "SSH_ASKPASS_REQUIRE=force", "DISPLAY=fleet:0"), or an error.
//
// # Example
//
//	env, err := createAskpassArtifacts(tmpDir, pass)
//	_, _ = env, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:888 (direct call)
//   - internal/infra/ssh/client.go:1306 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func createAskpassArtifacts(askpassDir string, pass security.Secret) ([]string, error) {
	passFile := filepath.Join(askpassDir, "passphrase")
	passBytes := []byte(pass.Reveal() + "\n")
	writeErr := writeRestrictedFile(passFile, passBytes)
	clear(passBytes)
	if writeErr != nil {
		return nil, fmt.Errorf("write ephemeral askpass file: %w", writeErr)
	}

	var helperPath string
	var helperBody string
	var helperMode os.FileMode = 0o700
	if runtime.GOOS == "windows" {
		helperPath = filepath.Join(askpassDir, "askpass.cmd")
		helperBody = "@echo off\r\ntype \"%FLEET_ASKPASS_FILE%\"\r\n"
	} else {
		helperPath = filepath.Join(askpassDir, "askpass.sh")
		helperBody = "#!/bin/sh\nexec cat \"$FLEET_ASKPASS_FILE\"\n"
	}

	if err := os.WriteFile(helperPath, []byte(helperBody), helperMode); err != nil {
		return nil, fmt.Errorf("write askpass helper: %w", err)
	}
	if err := os.Chmod(helperPath, helperMode); err != nil {
		return nil, fmt.Errorf("chmod askpass helper: %w", err)
	}

	return []string{
		"FLEET_ASKPASS_FILE=" + passFile,
		"SSH_ASKPASS=" + helperPath,
		"SSH_ASKPASS_REQUIRE=force",
		"DISPLAY=fleet:0",
	}, nil
}

// validateRestrictedKeyPath expands "~/" in raw and verifies via
// security.ReadRestrictedFile that the key is a 0600 (or stricter) regular
// file, clearing raw key bytes immediately. Empty raw returns ("", nil).
//
// # Parameters
//
//   - raw: Optional SSH private key path.
//
// # Returns
//
// Expanded validated key path (or "" if raw is blank), or an error wrapping
// security.ErrInvalidPath, security.ErrPermissions, security.ErrNotRegular, or
// OS errors.
//
// # Example
//
//	kp, err := validateRestrictedKeyPath("~/.ssh/id_ed25519")
//	_, _ = kp, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:227 (direct call)
//   - internal/infra/ssh/client.go:855 (direct call)
//   - internal/infra/ssh/client.go:1139 (direct call)
//   - internal/infra/ssh/client.go:1145 (direct call)
//   - internal/infra/ssh/client.go:1159 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func validateRestrictedKeyPath(raw string) (string, error) {
	expanded, err := security.ExpandHomePath(raw)
	if err != nil {
		return "", fmt.Errorf("expand ssh private key path: %w", err)
	}
	if expanded == "" {
		return "", nil
	}
	keyBytes, err := security.ReadRestrictedFile(expanded, maxPrivateKeyBytes)
	clear(keyBytes)
	if err != nil {
		return "", fmt.Errorf("validate ssh private key: %w", err)
	}
	return expanded, nil
}

// digestRegularFile opens path, verifies via f.Stat() that it is a regular
// file within maxBytes, and computes its byte count and lowercase SHA-256 hex
// digest in one bounded pass.
//
// # Parameters
//
//   - path: Local filesystem path to read and hash.
//   - maxBytes: Maximum allowed byte size; files larger than maxBytes fail.
//
// # Returns
//
// Exact byte count, lowercase SHA-256 hex digest, and any validation or I/O error.
//
// # Example
//
//	size, sum, err := digestRegularFile("/tmp/app.conf", 1<<20)
//	_, _, _ = size, sum, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:396 (direct call)
//   - internal/infra/ssh/client.go:467 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func digestRegularFile(path string, maxBytes int64) (int64, string, error) {
	// Open first and Stat on the open descriptor to prevent TOCTOU file swaps.
	f, err := os.Open(path)
	if err != nil {
		return 0, "", fmt.Errorf("open file %q: %w", path, err)
	}
	defer func() {
		// Read-only descriptor; close error does not alter computed digest.
		_ = f.Close()
	}()

	fi, err := f.Stat()
	if err != nil {
		return 0, "", fmt.Errorf("stat file %q: %w", path, err)
	}
	if !fi.Mode().IsRegular() {
		return 0, "", fmt.Errorf("file %q is not a regular file: %w", path, ErrCopyFailed)
	}

	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxBytes+1))
	if err != nil {
		return 0, "", fmt.Errorf("hash file %q: %w", path, err)
	}
	if n > maxBytes {
		return 0, "", fmt.Errorf("file %q exceeds max copy bytes %d: %w", path, maxBytes, ErrCopyFailed)
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

// quoteSFTPArg wraps s in double quotes with backslash escaping for SFTP batch
// commands, rejecting any ASCII control bytes.
//
// # Parameters
//
//   - s: Path argument for an SFTP batch line.
//
// # Returns
//
// Quoted SFTP batch argument string, or ErrCopyFailed if control bytes exist.
//
// # Example
//
//	q, err := quoteSFTPArg(`/tmp/my "file".txt`)
//	_, _ = q, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:426 (direct call)
//   - internal/infra/ssh/client.go:430 (direct call)
//   - internal/infra/ssh/client.go:434 (direct call)
//   - internal/infra/ssh/client.go:438 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func quoteSFTPArg(s string) (string, error) {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			return "", fmt.Errorf("sftp argument contains disallowed control byte 0x%02x: %w", c, ErrCopyFailed)
		}
		if c == '\\' || c == '"' {
			b.WriteByte('\\')
		}
		b.WriteByte(c)
	}
	b.WriteByte('"')
	return b.String(), nil
}

// formatSFTPDest formats user@host (bracketing IPv6 addresses) for sftp.
//
// # Parameters
//
//   - host: Validated target Host entity.
//
// # Returns
//
// SFTP destination string ("user@host" or "user@[ipv6]").
//
// # Example
//
//	dest := formatSFTPDest(host)
//	_ = dest
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:1443 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func formatSFTPDest(host inventory.Host) string {
	h := host.Endpoint().Host()
	if strings.Contains(h, ":") && !strings.HasPrefix(h, "[") {
		h = "[" + h + "]"
	}
	return host.Username().String() + "@" + h
}

// buildJumpHostSSHConfig renders an ephemeral 0600 ssh_config containing a
// single Host fleet-bastion stanza with strict host-key and auth settings.
//
// # Parameters
//
//   - jump: Validated JumpHost value object.
//   - keyPath: Optional validated bastion private key path.
//   - knownHostsPath: Required bastion known_hosts path.
//   - useAgent: Whether ssh-agent forwarding/use is enabled.
//   - useAskpass: Whether SSH_ASKPASS is active (sets BatchMode no).
//   - timeoutSec: Positive ConnectTimeout value in seconds.
//
// # Returns
//
// Rendered ssh_config file text, or an error if paths contain newlines/NUL.
//
// # Example
//
//	cfg, err := buildJumpHostSSHConfig(jump, "/k", "/kh", false, false, 10)
//	_, _ = cfg, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:1285 (direct call)
//   - internal/infra/ssh/client.go:2148 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func buildJumpHostSSHConfig(jump inventory.JumpHost, keyPath, knownHostsPath string, useAgent, useAskpass bool, timeoutSec int) (string, error) {
	if err := validateSSHConfigValue(keyPath); err != nil {
		return "", err
	}
	if err := validateSSHConfigValue(knownHostsPath); err != nil {
		return "", err
	}
	batchMode := "yes"
	if useAskpass {
		batchMode = "no"
	}

	var b strings.Builder
	b.WriteString("Host fleet-bastion\n")
	fmt.Fprintf(&b, "    HostName %s\n", jump.Endpoint().Host())
	fmt.Fprintf(&b, "    Port %d\n", jump.Endpoint().Port())
	if jump.Username().String() != "" {
		fmt.Fprintf(&b, "    User %s\n", jump.Username().String())
	}
	if keyPath != "" {
		fmt.Fprintf(&b, "    IdentityFile %q\n", keyPath)
	}
	if !useAgent {
		b.WriteString("    IdentityAgent none\n")
	}
	b.WriteString("    IdentitiesOnly yes\n")
	b.WriteString("    StrictHostKeyChecking yes\n")
	fmt.Fprintf(&b, "    UserKnownHostsFile %q\n", knownHostsPath)
	b.WriteString("    GlobalKnownHostsFile /dev/null\n")
	fmt.Fprintf(&b, "    ConnectTimeout %d\n", timeoutSec)
	b.WriteString("    ServerAliveInterval 15\n")
	b.WriteString("    ServerAliveCountMax 3\n")
	b.WriteString("    PreferredAuthentications publickey\n")
	b.WriteString("    PubkeyAuthentication yes\n")
	b.WriteString("    PasswordAuthentication no\n")
	b.WriteString("    KbdInteractiveAuthentication no\n")
	fmt.Fprintf(&b, "    BatchMode %s\n", batchMode)
	return b.String(), nil
}

// buildBastionScanSSHConfig renders an ephemeral 0600 ssh_config with separate
// Host fleet-bastion (strict known_hosts + pubkey auth) and Host fleet-target
// (ProxyJump fleet-bastion + accept-new into tempEmptyKH + no auth) stanzas.
//
// # Parameters
//
//   - host: Target Host with non-zero JumpHost().
//   - bastionKey: Optional validated bastion private key path.
//   - bastionKH: Required bastion known_hosts path.
//   - tempEmptyKH: Ephemeral 0600 file capturing the target's host key.
//   - useAgent: Whether ssh-agent is enabled for the bastion hop.
//   - useAskpass: Whether SSH_ASKPASS is active for the bastion key.
//   - timeoutSec: Positive ConnectTimeout value in seconds.
//
// # Returns
//
// Rendered ssh_config file text, or an error if paths contain newlines/NUL.
//
// # Example
//
//	cfg, err := buildBastionScanSSHConfig(host, "/k", "/bkh", "/tmp/tkh", false, false, 10)
//	_, _ = cfg, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:895 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func buildBastionScanSSHConfig(host inventory.Host, bastionKey, bastionKH, tempEmptyKH string, useAgent, useAskpass bool, timeoutSec int) (string, error) {
	if err := validateSSHConfigValue(bastionKey); err != nil {
		return "", err
	}
	if err := validateSSHConfigValue(bastionKH); err != nil {
		return "", err
	}
	if err := validateSSHConfigValue(tempEmptyKH); err != nil {
		return "", err
	}

	bastionCfg, err := buildJumpHostSSHConfig(host.JumpHost(), bastionKey, bastionKH, useAgent, useAskpass, timeoutSec)
	if err != nil {
		return "", err
	}

	var b strings.Builder
	b.WriteString(bastionCfg)
	b.WriteByte('\n')
	b.WriteString("Host fleet-target\n")
	fmt.Fprintf(&b, "    HostName %s\n", host.Endpoint().Host())
	fmt.Fprintf(&b, "    Port %d\n", host.Endpoint().Port())
	fmt.Fprintf(&b, "    User %s\n", host.Username().String())
	b.WriteString("    ProxyJump fleet-bastion\n")
	b.WriteString("    StrictHostKeyChecking accept-new\n")
	fmt.Fprintf(&b, "    UserKnownHostsFile %q\n", tempEmptyKH)
	b.WriteString("    GlobalKnownHostsFile /dev/null\n")
	b.WriteString("    PreferredAuthentications none\n")
	b.WriteString("    BatchMode yes\n")
	fmt.Fprintf(&b, "    ConnectTimeout %d\n", timeoutSec)
	return b.String(), nil
}

// validateSSHConfigValue rejects control bytes and quotes in paths written to
// ephemeral ssh_config files.
//
// # Parameters
//
//   - v: Path value to embed in ssh_config.
//
// # Returns
//
// nil if safe, or security.ErrInvalidPath.
//
// # Example
//
//	err := validateSSHConfigValue("/tmp/id_ed25519")
//	_ = err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:2068 (direct call)
//   - internal/infra/ssh/client.go:2071 (direct call)
//   - internal/infra/ssh/client.go:2138 (direct call)
//   - internal/infra/ssh/client.go:2141 (direct call)
//   - internal/infra/ssh/client.go:2144 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func validateSSHConfigValue(v string) error {
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] == 0x7f || v[i] == '"' {
			return fmt.Errorf("unsafe character in ssh_config value: %w", security.ErrInvalidPath)
		}
	}
	return nil
}

// lookupPin finds a SHA-256 host-key pin for ep across normalized formats
// ("host:port", "[host]:port" / "host", and bare "host" on port 22).
//
// # Parameters
//
//   - policy: Pinned HostKeyPolicy.
//   - ep: Target Endpoint.
//
// # Returns
//
// Expected "SHA256:..." fingerprint and true if configured, else ("", false).
//
// # Example
//
//	fp, ok := lookupPin(policy, ep)
//	_, _ = fp, ok
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:1197 (direct call)
//   - internal/infra/ssh/client.go:1216 (direct call)
//   - internal/infra/ssh/client.go:1220 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func lookupPin(policy security.HostKeyPolicy, ep inventory.Endpoint) (string, bool) {
	if fp, ok := policy.PinFor(ep.Address()); ok {
		return fp, true
	}
	norm := FormatKnownHostsHost(ep.Host(), ep.Port())
	if fp, ok := policy.PinFor(norm); ok {
		return fp, true
	}
	if ep.Port() == inventory.DefaultSSHPort {
		if fp, ok := policy.PinFor(ep.Host()); ok {
			return fp, true
		}
	}
	return "", false
}

// filterEntriesByPin returns all entries whose SHA-256 fingerprint matches
// expectedPin using subtle.ConstantTimeCompare.
//
// # Parameters
//
//   - entries: Scanned HostKeyEntry slice.
//   - expectedPin: Expected "SHA256:..." fingerprint.
//
// # Returns
//
// Slice of matching HostKeyEntry items (may be empty).
//
// # Example
//
//	matched := filterEntriesByPin(entries, expectedPin)
//	_ = matched
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:1205 (direct call)
//   - internal/infra/ssh/client.go:1229 (direct call)
//   - internal/infra/ssh/client.go:1252 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func filterEntriesByPin(entries []HostKeyEntry, expectedPin string) []HostKeyEntry {
	want := []byte(expectedPin)
	matched := make([]HostKeyEntry, 0, len(entries))
	for _, e := range entries {
		if subtle.ConstantTimeCompare([]byte(e.Fingerprint), want) == 1 {
			matched = append(matched, e)
		}
	}
	return matched
}

// writeKnownHostsFile writes normalized known_hosts lines to path with 0600
// permissions.
//
// # Parameters
//
//   - path: Destination file path inside a 0700 temp directory.
//   - entries: Verified HostKeyEntry items to serialize.
//
// # Returns
//
// nil on success, or an OS write/chmod error.
//
// # Example
//
//	err := writeKnownHostsFile(khPath, entries)
//	_ = err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:1211 (direct call)
//   - internal/infra/ssh/client.go:1235 (direct call)
//   - internal/infra/ssh/client.go:1259 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func writeKnownHostsFile(path string, entries []HostKeyEntry) error {
	var b strings.Builder
	for _, e := range entries {
		b.WriteString(e.Line)
		b.WriteByte('\n')
	}
	return writeRestrictedFile(path, []byte(b.String()))
}

// writeRestrictedFile creates or truncates path with mode 0600 and writes data,
// explicitly closing and checking any write or close error.
//
// # Parameters
//
//   - path: Destination regular file path.
//   - data: Payload bytes to write.
//
// # Returns
//
// nil on success, or an OS error.
//
// # Example
//
//	err := writeRestrictedFile(path, []byte("secret\n"))
//	_ = err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:881 (direct call)
//   - internal/infra/ssh/client.go:900 (direct call)
//   - internal/infra/ssh/client.go:1290 (direct call)
//   - internal/infra/ssh/client.go:1830 (direct call)
//   - internal/infra/ssh/client.go:2317 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func writeRestrictedFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// classifyCommandFailure enriches subprocess errors with ErrHostKeyMismatch
// when OpenSSH stderr indicates host-key verification failure.
//
// # Parameters
//
//   - op: Operation label for context wrapping.
//   - err: Non-nil subprocess error.
//   - stderr: Captured stderr text.
//
// # Returns
//
// Wrapped error matching ErrHostKeyMismatch when stderr reports verification
// failure, or fmt.Errorf wrapping err otherwise.
//
// # Example
//
//	err := classifyCommandFailure("sftp upload", runErr, stderr)
//	_ = err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:464 (direct call)
//   - internal/infra/ssh/client.go:479 (direct call)
//   - internal/infra/ssh/client.go:485 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func classifyCommandFailure(op string, err error, stderr string) error {
	detail := strings.TrimSpace(stderr)
	if isHostKeyMismatchStderr(detail) {
		return fmt.Errorf("%s (%s): %w: %w", op, detail, ErrHostKeyMismatch, err)
	}
	if detail != "" {
		return fmt.Errorf("%s (%s): %w", op, detail, err)
	}
	return fmt.Errorf("%s: %w", op, err)
}

// isHostKeyMismatchStderr reports whether stderr contains OpenSSH host-key
// verification failure diagnostics.
//
// # Parameters
//
//   - stderr: Captured stderr text from ssh, sftp, or ssh-keyscan.
//
// # Returns
//
// true if stderr indicates host-key verification failed or mismatched.
//
// # Example
//
//	_ = isHostKeyMismatchStderr("Host key verification failed.")
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:478 (direct call)
//   - internal/infra/ssh/client.go:917 (direct call)
//   - internal/infra/ssh/client.go:1033 (direct call)
//   - internal/infra/ssh/client.go:2394 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func isHostKeyMismatchStderr(stderr string) bool {
	lower := strings.ToLower(stderr)
	return strings.Contains(lower, "host key verification failed") ||
		strings.Contains(lower, "remote host identification has changed") ||
		strings.Contains(lower, "key verification failed") ||
		strings.Contains(lower, "no matching host key") ||
		strings.Contains(lower, "offending ")
}

// isSFTPRenameExistsStderr reports whether SFTP rename stderr indicates the
// destination path already exists (SFTP v3 rename-no-overwrite behavior).
//
// # Parameters
//
//   - stderr: Captured sftp stderr text from rename batch.
//
// # Returns
//
// true when stderr indicates an existing-target rename failure.
//
// # Example
//
//	_ = isSFTPRenameExistsStderr("Couldn't rename file: Failure")
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:478 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func isSFTPRenameExistsStderr(stderr string) bool {
	lower := strings.ToLower(stderr)
	return strings.Contains(lower, "already exists") ||
		strings.Contains(lower, "file exists") ||
		strings.Contains(lower, "couldn't rename") ||
		strings.Contains(lower, "failure")
}

// redactSecret replaces any non-empty Secret.Reveal() occurrence in s with
// security.Placeholder.
//
// # Parameters
//
//   - s: Diagnostic or trace string.
//   - secret: Secret whose raw value must never appear in output.
//
// # Returns
//
// Redacted string safe for logs, errors, and TraceFunc.
//
// # Example
//
//	clean := redactSecret("failed with pass123", security.NewSecret("pass123"))
//	_ = clean
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:759 (direct call)
//   - internal/infra/ssh/client.go:918 (direct call)
//   - internal/infra/ssh/client.go:943 (direct call)
//   - internal/infra/ssh/client.go:1044 (direct call)
//   - internal/infra/ssh/client.go:1491 (direct call)
//   - internal/infra/ssh/client.go:1493 (direct call)
//   - internal/infra/ssh/client.go:1611 (direct call)
//   - internal/infra/ssh/client.go:1645 (direct call)
//   - internal/infra/ssh/client.go:1683 (direct call)
//   - internal/infra/ssh/client.go:1686 (direct call)
//   - internal/infra/ssh/client.go:1689 (direct call)
//   - internal/infra/ssh/client.go:1741 (direct call)
//   - internal/infra/ssh/client.go:1744 (direct call)
//   - internal/infra/ssh/client.go:1747 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func redactSecret(s string, secret security.Secret) string {
	if secret.IsZero() || s == "" {
		return s
	}
	return strings.ReplaceAll(s, secret.Reveal(), security.Placeholder)
}

// randomHex8 returns 16 cryptographically random lowercase hex characters for
// staging filenames.
//
// # Parameters
//
// None.
//
// # Returns
//
// 16-char hex string or a crypto/rand read error.
//
// # Example
//
//	tag, err := randomHex8()
//	_, _ = tag, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:420 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func randomHex8() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate staging suffix: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// firstNonEmpty returns the first trimmed non-empty string in vals.
//
// # Parameters
//
//   - vals: Candidate strings ordered by priority.
//
// # Returns
//
// First trimmed non-empty string, or "".
//
// # Example
//
//	v := firstNonEmpty("", "  ", "/fallback")
//	_ = v
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:844 (direct call)
//   - internal/infra/ssh/client.go:854 (direct call)
//   - internal/infra/ssh/client.go:1168 (direct call)
//   - internal/infra/ssh/client.go:1242 (direct call)
//   - internal/infra/ssh/client.go:1283 (direct call)
//   - internal/infra/ssh/client.go:1284 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

// boundedBuffer is a thread-safe io.Writer that retains at most limit bytes,
// drains excess writes without blocking subprocess pipes, and optionally emits
// complete lines to OutputLineSink outside b.mu under sinkMu.
type boundedBuffer struct {
	mu        sync.Mutex
	limit     int64
	buf       bytes.Buffer // guarded by mu
	truncated bool         // guarded by mu
	lineCarry string       // guarded by mu

	hostID string
	stream string
	sink   execution.OutputLineSink
	sinkMu *sync.Mutex
}

// newBoundedBuffer initializes a boundedBuffer capped at limit bytes with an
// optional synchronized line sink.
//
// # Parameters
//
//   - limit: Maximum retained bytes; values <= 0 default to execution.DefaultMaxOutputBytes.
//   - hostID: Host identifier passed to sink (empty when sink is nil).
//   - stream: Stream label ("stdout" or "stderr").
//   - sink: Optional line callback invoked outside mu under sinkMu.
//   - sinkMu: Mutex serializing sink invocations when sink is non-nil.
//
// # Returns
//
// A *boundedBuffer safe for concurrent Write, FlushLines, and Snapshot calls.
//
// # Example
//
//	b := newBoundedBuffer(1024, "node-1", "stdout", nil, nil)
//	_, _ = b.Write([]byte("hello\n"))
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:745 (direct call)
//   - internal/infra/ssh/client.go:746 (direct call)
//   - internal/infra/ssh/client.go:910 (direct call)
//   - internal/infra/ssh/client.go:911 (direct call)
//   - internal/infra/ssh/client.go:1005 (direct call)
//   - internal/infra/ssh/client.go:1006 (direct call)
//   - internal/infra/ssh/client.go:1484 (direct call)
//   - internal/infra/ssh/client.go:1485 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func newBoundedBuffer(limit int64, hostID, stream string, sink execution.OutputLineSink, sinkMu *sync.Mutex) *boundedBuffer {
	if limit <= 0 {
		limit = execution.DefaultMaxOutputBytes
	}
	return &boundedBuffer{
		limit:  limit,
		hostID: hostID,
		stream: stream,
		sink:   sink,
		sinkMu: sinkMu,
	}
}

// Write appends up to the remaining capacity of b, discards excess bytes while
// recording truncation, and emits any complete newline-terminated lines to sink
// after releasing b.mu.
//
// # Parameters
//
//   - p: Incoming output chunk from the subprocess stream.
//
// # Returns
//
// len(p) and a nil error per io.Writer semantics.
//
// # Example
//
//	n, err := buf.Write([]byte("line\n"))
//	_, _ = n, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - No statically resolvable in-repo references found in the stated scope.
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (b *boundedBuffer) Write(p []byte) (int, error) {
	var lines []string

	b.mu.Lock()
	remaining := b.limit - int64(b.buf.Len())
	if remaining <= 0 {
		if len(p) > 0 {
			b.truncated = true
		}
	} else if int64(len(p)) > remaining {
		_, _ = b.buf.Write(p[:remaining])
		b.truncated = true
	} else {
		_, _ = b.buf.Write(p)
	}

	if b.sink != nil && len(p) > 0 {
		// Bound carried partial line length so hostile un-newlined output cannot
		// allocate unbounded memory before a newline arrives.
		rest := p
		for len(rest) > 0 {
			if nl := bytes.IndexByte(rest, '\n'); nl >= 0 {
				avail := max(0, maxLineCarryBytes-len(b.lineCarry))
				take := rest[:min(nl, avail)]
				line := strings.TrimSuffix(b.lineCarry+string(take), "\r")
				lines = append(lines, line)
				b.lineCarry = ""
				rest = rest[nl+1:]
				continue
			}
			avail := max(0, maxLineCarryBytes-len(b.lineCarry))
			if avail == 0 {
				lines = append(lines, strings.TrimSuffix(b.lineCarry, "\r"))
				b.lineCarry = ""
				avail = maxLineCarryBytes
			}
			take := min(len(rest), avail)
			b.lineCarry += string(rest[:take])
			rest = rest[take:]
		}
	}
	b.mu.Unlock()

	if len(lines) > 0 && b.sink != nil {
		b.deliverLines(lines)
	}
	return len(p), nil
}

// FlushLines emits any trailing non-empty partial line buffered in b after the
// subprocess stream closes.
//
// # Parameters
//
// None. Synchronized under b.mu, invoking sink outside b.mu.
//
// # Returns
//
// None.
//
// # Example
//
//	buf.FlushLines()
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:1011 (direct call)
//   - internal/infra/ssh/client.go:1012 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (b *boundedBuffer) FlushLines() {
	b.mu.Lock()
	var tail string
	if b.sink != nil && b.lineCarry != "" {
		tail = strings.TrimSuffix(b.lineCarry, "\r")
		b.lineCarry = ""
	}
	b.mu.Unlock()

	if tail != "" && b.sink != nil {
		b.deliverLines([]string{tail})
	}
}

// deliverLines invokes b.sink for each line under b.sinkMu when provided.
//
// # Parameters
//
//   - lines: Complete lines extracted outside b.mu.
//
// # Returns
//
// None.
//
// # Example
//
//	b.deliverLines([]string{"ok"})
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:2709 (direct call)
//   - internal/infra/ssh/client.go:2747 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (b *boundedBuffer) deliverLines(lines []string) {
	if b.sinkMu != nil {
		b.sinkMu.Lock()
		defer b.sinkMu.Unlock()
	}
	for _, line := range lines {
		b.sink(b.hostID, b.stream, line)
	}
}

// Snapshot returns the accumulated UTF-8/text output and whether any bytes
// were dropped past the configured cap.
//
// # Parameters
//
// None. Synchronized under b.mu.
//
// # Returns
//
// Output string and truncation boolean.
//
// # Example
//
//	out, truncated := buf.Snapshot()
//	_, _ = out, truncated
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client.go:751 (direct call)
//   - internal/infra/ssh/client.go:752 (direct call)
//   - internal/infra/ssh/client.go:916 (direct call)
//   - internal/infra/ssh/client.go:1014 (direct call)
//   - internal/infra/ssh/client.go:1015 (direct call)
//   - internal/infra/ssh/client.go:1490 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (b *boundedBuffer) Snapshot() (string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String(), b.truncated
}
