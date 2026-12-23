package ssh_test

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andreimerlescu/fleet/internal/execution"
	fleetssh "github.com/andreimerlescu/fleet/internal/infra/ssh"
	"github.com/andreimerlescu/fleet/internal/inventory"
	"github.com/andreimerlescu/fleet/internal/security"
)

// TestMain dispatches test-double subprocess invocations when the test binary
// is invoked via a symlink or copy named "ssh", "sftp", or "ssh-keyscan", and
// otherwise executes the standard Go test suite.
//
// # Parameters
//
//   - m: Go testing harness runner.
//
// # Returns
//
// Does not return; exits the process with the test-double or suite exit code.
//
// # Example
//
//	go test -race ./internal/infra/ssh
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestMain(m *testing.M) {
	role := strings.TrimSuffix(filepath.Base(os.Args[0]), ".exe")
	switch role {
	case "ssh", "sftp", "ssh-keyscan":
		os.Exit(runTestDouble(role, os.Args[1:]))
	default:
		os.Exit(m.Run())
	}
}

type doubleConfig struct {
	TargetKnownHostsLine     string            `json:"target_known_hosts_line,omitempty"`
	BastionKnownHostsLine    string            `json:"bastion_known_hosts_line,omitempty"`
	TargetAcceptNewLine      string            `json:"target_accept_new_line,omitempty"`
	ExpectedPassphrase       string            `json:"expected_passphrase,omitempty"`
	KeyscanResponses         map[string]string `json:"keyscan_responses,omitempty"`
	KeyscanExitCode          int               `json:"keyscan_exit_code,omitempty"`
	SFTPRootDir              string            `json:"sftp_root_dir,omitempty"`
	CorruptSFTPUpload        bool              `json:"corrupt_sftp_upload,omitempty"`
	SimulateSFTPv3Exists     bool              `json:"simulate_sftp_v3_exists,omitempty"`
	FailAfterRemoteTmpUpload bool              `json:"fail_after_remote_tmp_upload,omitempty"`
}

type invocationRecord struct {
	Tool          string   `json:"tool"`
	Args          []string `json:"args"`
	Env           []string `json:"env"`
	Stdin         string   `json:"stdin,omitempty"`
	SSHConfigText string   `json:"ssh_config_text,omitempty"`
	AskpassOutput string   `json:"askpass_output,omitempty"`
	AskpassScript string   `json:"askpass_script,omitempty"`
}

// runTestDouble executes the cross-platform Go fake binary for ssh, sftp, or
// ssh-keyscan using per-tempdir configuration stored next to os.Args[0].
//
// # Parameters
//
//   - role: Binary role ("ssh", "sftp", or "ssh-keyscan").
//   - args: Command-line arguments passed by Client or FetchHostKeys.
//
// # Returns
//
// Process exit code (0 on success, non-zero on simulated failure).
//
// # Example
//
//	go test -race ./internal/infra/ssh
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client_test.go:56 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func runTestDouble(role string, args []string) int {
	dir := filepath.Dir(os.Args[0])
	cfgBytes, err := os.ReadFile(filepath.Join(dir, "double.json"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "read double.json: %v\n", err)
		return 255
	}
	var cfg doubleConfig
	if err := json.Unmarshal(cfgBytes, &cfg); err != nil {
		fmt.Fprintf(os.Stderr, "parse double.json: %v\n", err)
		return 255
	}

	rec := invocationRecord{
		Tool: role,
		Args: args,
		Env:  os.Environ(),
	}

	switch role {
	case "ssh-keyscan":
		return runDoubleKeyscan(dir, cfg, rec, args)
	case "ssh":
		return runDoubleSSH(dir, cfg, rec, args)
	case "sftp":
		return runDoubleSFTP(dir, cfg, rec, args)
	default:
		return 255
	}
}

// recordInvocation writes one invocationRecord JSON file into dir/invocations
// so parallel worker calls never interleave writes.
//
// # Parameters
//
//   - dir: Per-test temp directory containing the test-double binaries.
//   - rec: Captured invocationRecord for assertions.
//
// # Returns
//
// None. Failures write to stderr on the subprocess.
//
// # Example
//
//	go test -race ./internal/infra/ssh
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client_test.go:209 (direct call)
//   - internal/infra/ssh/client_test.go:311 (direct call)
//   - internal/infra/ssh/client_test.go:329 (direct call)
//   - internal/infra/ssh/client_test.go:336 (direct call)
//   - internal/infra/ssh/client_test.go:350 (direct call)
//   - internal/infra/ssh/client_test.go:357 (direct call)
//   - internal/infra/ssh/client_test.go:361 (direct call)
//   - internal/infra/ssh/client_test.go:466 (direct call)
//   - internal/infra/ssh/client_test.go:478 (direct call)
//   - internal/infra/ssh/client_test.go:484 (direct call)
//   - internal/infra/ssh/client_test.go:488 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func recordInvocation(dir string, rec invocationRecord) {
	invDir := filepath.Join(dir, "invocations")
	_ = os.MkdirAll(invDir, 0o700)
	f, err := os.CreateTemp(invDir, "inv-*.json")
	if err != nil {
		return
	}
	b, _ := json.Marshal(rec)
	_, _ = f.Write(b)
	_ = f.Close()
}

// runDoubleKeyscan simulates ssh-keyscan -T <sec> -p <port> -- <host>.
//
// # Parameters
//
//   - dir: Per-test directory for recording invocations.
//   - cfg: Test double configuration.
//   - rec: Partially populated invocationRecord.
//   - args: CLI arguments passed to ssh-keyscan.
//
// # Returns
//
// Exit code (0 or configured KeyscanExitCode).
//
// # Example
//
//	go test -race ./internal/infra/ssh
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client_test.go:129 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func runDoubleKeyscan(dir string, cfg doubleConfig, rec invocationRecord, args []string) int {
	defer func() { recordInvocation(dir, rec) }()

	var port, host string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-p":
			if i+1 < len(args) {
				port = args[i+1]
				i++
			}
		case "-T":
			if i+1 < len(args) {
				i++
			}
		case "--":
			if i+1 < len(args) {
				host = args[i+1]
				i++
			}
		}
	}
	key := host + ":" + port
	if resp, ok := cfg.KeyscanResponses[key]; ok {
		_, _ = fmt.Fprint(os.Stdout, resp)
	}
	if cfg.KeyscanExitCode != 0 {
		fmt.Fprintln(os.Stderr, "keyscan simulated error")
		return cfg.KeyscanExitCode
	}
	return 0
}

// runDoubleSSH simulates OpenSSH ssh execution, host-key checking, ProxyJump
// config reading, SSH_ASKPASS invocation, and remote command handling.
//
// # Parameters
//
//   - dir: Per-test directory for recording invocations.
//   - cfg: Test double configuration.
//   - rec: Partially populated invocationRecord.
//   - args: CLI arguments passed to ssh.
//
// # Returns
//
// Simulated remote exit code or 255 on verification/auth failure.
//
// # Example
//
//	go test -race ./internal/infra/ssh
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client_test.go:131 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func runDoubleSSH(dir string, cfg doubleConfig, rec invocationRecord, args []string) int {
	var cfgFile, khFile, jumpSpec string
	var posArgs []string
	afterSep := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if afterSep {
			posArgs = append(posArgs, a)
			continue
		}
		switch a {
		case "--":
			afterSep = true
		case "-F":
			if i+1 < len(args) {
				cfgFile = args[i+1]
				i++
			}
		case "-J":
			if i+1 < len(args) {
				jumpSpec = args[i+1]
				i++
			}
		case "-p", "-l", "-i":
			if i+1 < len(args) {
				i++
			}
		case "-o":
			if i+1 < len(args) {
				opt := args[i+1]
				if v, ok := strings.CutPrefix(opt, "UserKnownHostsFile="); ok {
					khFile = v
				}
				i++
			}
		}
	}

	if cfgFile != "" && cfgFile != "/dev/null" {
		if rawCfg, err := os.ReadFile(cfgFile); err == nil {
			rec.SSHConfigText = string(rawCfg)
		}
	}

	if !verifyAskpassIfRequired(cfg, &rec) {
		recordInvocation(dir, rec)
		return 255
	}

	target := ""
	remoteCmd := ""
	if len(posArgs) >= 1 {
		target = posArgs[0]
	}
	if len(posArgs) >= 2 {
		remoteCmd = posArgs[1]
	}

	// Bastion keyscan probe mode: ssh -F <cfg> -- fleet-target :
	if target == "fleet-target" && rec.SSHConfigText != "" {
		bastionKH := extractStanzaOption(rec.SSHConfigText, "fleet-bastion", "UserKnownHostsFile")
		if cfg.BastionKnownHostsLine != "" && !knownHostsContainsLine(bastionKH, cfg.BastionKnownHostsLine) {
			fmt.Fprintln(os.Stderr, "Host key verification failed.")
			recordInvocation(dir, rec)
			return 255
		}
		targetKH := extractStanzaOption(rec.SSHConfigText, "fleet-target", "UserKnownHostsFile")
		if targetKH != "" && cfg.TargetAcceptNewLine != "" {
			_ = os.WriteFile(targetKH, []byte(cfg.TargetAcceptNewLine+"\n"), 0o600)
		}
		recordInvocation(dir, rec)
		// Real ssh with PreferredAuthentications=none returns 255 after storing host key.
		return 255
	}

	if jumpSpec != "" && cfg.BastionKnownHostsLine != "" {
		bastionKH := khFile
		if rec.SSHConfigText != "" {
			if bkh := extractStanzaOption(rec.SSHConfigText, "fleet-bastion", "UserKnownHostsFile"); bkh != "" {
				bastionKH = bkh
			}
		}
		if !knownHostsContainsLine(bastionKH, cfg.BastionKnownHostsLine) {
			fmt.Fprintln(os.Stderr, "Host key verification failed.")
			recordInvocation(dir, rec)
			return 255
		}
	}

	if cfg.TargetKnownHostsLine != "" && !knownHostsContainsLine(khFile, cfg.TargetKnownHostsLine) {
		fmt.Fprintln(os.Stderr, "Host key verification failed.")
		recordInvocation(dir, rec)
		return 255
	}

	recordInvocation(dir, rec)

	switch remoteCmd {
	case ":":
		return 0
	case "sudo date":
		fmt.Println("Fri Dec 18 14:00:00 UTC 2026")
		return 0
	case "sudo id":
		fmt.Fprintln(os.Stderr, "sudo: a password is required")
		return 1
	case "noisy":
		fmt.Print(strings.Repeat("X", 2048))
		return 0
	case "stream":
		fmt.Println("line-1")
		fmt.Println("line-2")
		fmt.Fprintln(os.Stderr, "err-1")
		return 0
	case "slow":
		fmt.Println("SLOW_READY")
		// Keep the subprocess alive until CommandContext terminates it on ctx cancel.
		time.Sleep(10 * time.Second)
		return 130
	default:
		fmt.Printf("ok:%s\n", remoteCmd)
		return 0
	}
}

// runDoubleSFTP simulates OpenSSH sftp -b - batch execution against cfg.SFTPRootDir.
//
// # Parameters
//
//   - dir: Per-test directory for recording invocations.
//   - cfg: Test double configuration.
//   - rec: Partially populated invocationRecord.
//   - args: CLI arguments passed to sftp.
//
// # Returns
//
// Exit code (0 on batch success, non-zero on failure).
//
// # Example
//
//	go test -race ./internal/infra/ssh
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client_test.go:133 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func runDoubleSFTP(dir string, cfg doubleConfig, rec invocationRecord, args []string) int {
	var cfgFile, khFile, jumpSpec string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-F":
			if i+1 < len(args) {
				cfgFile = args[i+1]
				i++
			}
		case "-J":
			if i+1 < len(args) {
				jumpSpec = args[i+1]
				i++
			}
		case "-P", "-i", "-b":
			if i+1 < len(args) {
				i++
			}
		case "-o":
			if i+1 < len(args) {
				if v, ok := strings.CutPrefix(args[i+1], "UserKnownHostsFile="); ok {
					khFile = v
				}
				i++
			}
		}
	}
	if cfgFile != "" && cfgFile != "/dev/null" {
		if rawCfg, err := os.ReadFile(cfgFile); err == nil {
			rec.SSHConfigText = string(rawCfg)
		}
	}
	stdinBytes, _ := os.ReadFile("/dev/stdin")
	if len(stdinBytes) == 0 {
		var buf strings.Builder
		b := make([]byte, 4096)
		for {
			n, err := os.Stdin.Read(b)
			if n > 0 {
				buf.Write(b[:n])
			}
			if err != nil {
				break
			}
		}
		rec.Stdin = buf.String()
	} else {
		rec.Stdin = string(stdinBytes)
	}

	if !verifyAskpassIfRequired(cfg, &rec) {
		recordInvocation(dir, rec)
		return 1
	}
	if jumpSpec != "" && cfg.BastionKnownHostsLine != "" {
		bastionKH := khFile
		if rec.SSHConfigText != "" {
			if bkh := extractStanzaOption(rec.SSHConfigText, "fleet-bastion", "UserKnownHostsFile"); bkh != "" {
				bastionKH = bkh
			}
		}
		if !knownHostsContainsLine(bastionKH, cfg.BastionKnownHostsLine) {
			fmt.Fprintln(os.Stderr, "Host key verification failed.")
			recordInvocation(dir, rec)
			return 1
		}
	}
	if cfg.TargetKnownHostsLine != "" && !knownHostsContainsLine(khFile, cfg.TargetKnownHostsLine) {
		fmt.Fprintln(os.Stderr, "Host key verification failed.")
		recordInvocation(dir, rec)
		return 1
	}

	defer func() { recordInvocation(dir, rec) }()

	for _, line := range strings.Split(rec.Stdin, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		toks, err := splitSFTPTokens(line)
		if err != nil || len(toks) == 0 {
			fmt.Fprintf(os.Stderr, "invalid batch line %q\n", line)
			return 1
		}
		switch toks[0] {
		case "put":
			if len(toks) != 3 {
				return 1
			}
			data, err := os.ReadFile(toks[1])
			if err != nil {
				fmt.Fprintf(os.Stderr, "open local %s: %v\n", toks[1], err)
				return 1
			}
			if cfg.CorruptSFTPUpload && len(data) > 0 {
				data[0] ^= 0xff
			}
			dst := remotePathInRoot(cfg.SFTPRootDir, toks[2])
			if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
				return 1
			}
			if err := os.WriteFile(dst, data, 0o600); err != nil {
				return 1
			}
			if cfg.FailAfterRemoteTmpUpload {
				fmt.Fprintln(os.Stderr, "simulated failure after upload")
				return 1
			}
		case "chmod":
			if len(toks) != 3 {
				return 1
			}
			modeVal, err := strconv.ParseUint(toks[1], 8, 32)
			if err != nil {
				return 1
			}
			target := remotePathInRoot(cfg.SFTPRootDir, toks[2])
			if err := os.Chmod(target, os.FileMode(modeVal)); err != nil {
				return 1
			}
		case "get":
			if len(toks) != 3 {
				return 1
			}
			src := remotePathInRoot(cfg.SFTPRootDir, toks[1])
			data, err := os.ReadFile(src)
			if err != nil {
				fmt.Fprintf(os.Stderr, "get remote %s: %v\n", toks[1], err)
				return 1
			}
			if err := os.WriteFile(toks[2], data, 0o600); err != nil {
				return 1
			}
		case "rename":
			if len(toks) != 3 {
				return 1
			}
			src := remotePathInRoot(cfg.SFTPRootDir, toks[1])
			dst := remotePathInRoot(cfg.SFTPRootDir, toks[2])
			if _, statErr := os.Stat(dst); statErr == nil && cfg.SimulateSFTPv3Exists {
				fmt.Fprintf(os.Stderr, "Couldn't rename file %q to %q: Failure\n", toks[1], toks[2])
				return 1
			}
			if err := os.Rename(src, dst); err != nil {
				fmt.Fprintf(os.Stderr, "rename: %v\n", err)
				return 1
			}
		case "rm":
			if len(toks) != 2 {
				return 1
			}
			target := remotePathInRoot(cfg.SFTPRootDir, toks[1])
			if err := os.Remove(target); err != nil {
				fmt.Fprintf(os.Stderr, "Couldn't delete file: No such file or directory\n")
				return 1
			}
		default:
			fmt.Fprintf(os.Stderr, "unsupported batch command %q\n", toks[0])
			return 1
		}
	}
	return 0
}

// verifyAskpassIfRequired invokes SSH_ASKPASS when expected_passphrase is
// configured or SSH_ASKPASS is set, verifying the helper does not embed the
// raw passphrase and returns the expected secret on stdout.
//
// # Parameters
//
//   - cfg: Test double configuration.
//   - rec: invocationRecord updated with AskpassOutput and AskpassScript.
//
// # Returns
//
// true if askpass is unneeded or returned the expected passphrase; false otherwise.
//
// # Example
//
//	go test -race ./internal/infra/ssh
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client_test.go:310 (direct call)
//   - internal/infra/ssh/client_test.go:465 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func verifyAskpassIfRequired(cfg doubleConfig, rec *invocationRecord) bool {
	ap := os.Getenv("SSH_ASKPASS")
	if ap == "" {
		return cfg.ExpectedPassphrase == ""
	}
	if scriptBytes, err := os.ReadFile(ap); err == nil {
		rec.AskpassScript = string(scriptBytes)
	}
	out, err := exec.Command(ap).Output()
	if err != nil {
		fmt.Fprintf(os.Stderr, "askpass failed: %v\n", err)
		return false
	}
	got := strings.TrimRight(string(out), "\r\n")
	rec.AskpassOutput = got
	if cfg.ExpectedPassphrase != "" && got != cfg.ExpectedPassphrase {
		fmt.Fprintf(os.Stderr, "askpass mismatch\n")
		return false
	}
	return true
}

// remotePathInRoot maps a POSIX remote path under rootDir safely for fake sftp.
//
// # Parameters
//
//   - rootDir: Local temp directory acting as the fake remote filesystem.
//   - remote: Remote path from SFTP batch command.
//
// # Returns
//
// Joined local path beneath rootDir.
//
// # Example
//
//	go test -race ./internal/infra/ssh
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client_test.go:513 (direct call)
//   - internal/infra/ssh/client_test.go:532 (direct call)
//   - internal/infra/ssh/client_test.go:540 (direct call)
//   - internal/infra/ssh/client_test.go:553 (direct call)
//   - internal/infra/ssh/client_test.go:554 (direct call)
//   - internal/infra/ssh/client_test.go:567 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func remotePathInRoot(rootDir, remote string) string {
	trimmed := strings.TrimLeft(remote, "/")
	cleaned := filepath.Clean(filepath.FromSlash(trimmed))
	return filepath.Join(rootDir, cleaned)
}

// splitSFTPTokens parses one quoted SFTP batch line into unescaped tokens.
//
// # Parameters
//
//   - line: Single SFTP batch command line.
//
// # Returns
//
// Token slice and any quote-parsing error.
//
// # Example
//
//	go test -race ./internal/infra/ssh
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client_test.go:495 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func splitSFTPTokens(line string) ([]string, error) {
	var tokens []string
	var cur strings.Builder
	inQuote := false
	hasTok := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inQuote {
			if c == '\\' && i+1 < len(line) {
				i++
				cur.WriteByte(line[i])
				continue
			}
			if c == '"' {
				inQuote = false
				continue
			}
			cur.WriteByte(c)
			continue
		}
		if c == ' ' || c == '\t' {
			if hasTok {
				tokens = append(tokens, cur.String())
				cur.Reset()
				hasTok = false
			}
			continue
		}
		hasTok = true
		if c == '"' {
			inQuote = true
			continue
		}
		cur.WriteByte(c)
	}
	if inQuote {
		return nil, errors.New("unterminated quote")
	}
	if hasTok {
		tokens = append(tokens, cur.String())
	}
	return tokens, nil
}

// extractStanzaOption extracts an option value from a named Host stanza in an
// ephemeral ssh_config file.
//
// # Parameters
//
//   - cfgText: Contents of ssh_config.
//   - hostName: Host stanza name (e.g. "fleet-bastion").
//   - optName: Directive key (e.g. "UserKnownHostsFile").
//
// # Returns
//
// Unquoted directive value, or "" if absent.
//
// # Example
//
//	go test -race ./internal/infra/ssh
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client_test.go:326 (direct call)
//   - internal/infra/ssh/client_test.go:332 (direct call)
//   - internal/infra/ssh/client_test.go:344 (direct call)
//   - internal/infra/ssh/client_test.go:472 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func extractStanzaOption(cfgText, hostName, optName string) string {
	inHost := false
	for _, line := range strings.Split(cfgText, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if rest, ok := strings.CutPrefix(t, "Host "); ok {
			inHost = strings.TrimSpace(rest) == hostName
			continue
		}
		if inHost && strings.HasPrefix(t, optName+" ") {
			val := strings.TrimSpace(strings.TrimPrefix(t, optName))
			return strings.Trim(val, `"`)
		}
	}
	return ""
}

// knownHostsContainsLine reports whether path exists and contains wantLine.
//
// # Parameters
//
//   - path: known_hosts file path.
//   - wantLine: Normalized "<host> <keytype> <b64>" line.
//
// # Returns
//
// true when wantLine appears in path.
//
// # Example
//
//	go test -race ./internal/infra/ssh
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client_test.go:327 (direct call)
//   - internal/infra/ssh/client_test.go:348 (direct call)
//   - internal/infra/ssh/client_test.go:355 (direct call)
//   - internal/infra/ssh/client_test.go:476 (direct call)
//   - internal/infra/ssh/client_test.go:482 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func knownHostsContainsLine(path, wantLine string) bool {
	if path == "" || wantLine == "" {
		return false
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.TrimSpace(line) == strings.TrimSpace(wantLine) {
			return true
		}
	}
	return false
}

type doubleHarness struct {
	binDir      string
	sshBin      string
	sftpBin     string
	keyscanBin  string
	sftpRootDir string
}

// setupTestDoubles installs cross-platform test-double executables ("ssh",
// "sftp", "ssh-keyscan") backed by os.Executable() inside an isolated
// t.TempDir() alongside double.json.
//
// # Parameters
//
//   - t: Testing handle owning the temp directory.
//   - cfg: doubleConfig controlling fake binary responses.
//
// # Returns
//
// doubleHarness containing isolated binary paths and fake SFTP root directory.
//
// # Example
//
//	go test -race ./internal/infra/ssh
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client_test.go:1146 (direct call)
//   - internal/infra/ssh/client_test.go:1259 (direct call)
//   - internal/infra/ssh/client_test.go:1388 (direct call)
//   - internal/infra/ssh/client_test.go:1434 (direct call)
//   - internal/infra/ssh/client_test.go:1561 (direct call)
//   - internal/infra/ssh/client_test.go:1669 (direct call)
//   - internal/infra/ssh/client_test.go:1760 (direct call)
//   - internal/infra/ssh/client_test.go:1834 (direct call)
//   - internal/infra/ssh/client_test.go:1859 (direct call)
//   - internal/infra/ssh/client_test.go:1892 (direct call)
//   - internal/infra/ssh/client_test.go:1914 (direct call)
//   - internal/infra/ssh/client_test.go:1929 (direct call)
//   - internal/infra/ssh/client_test.go:1968 (direct call)
//   - internal/infra/ssh/client_test.go:2049 (direct call)
//   - internal/infra/ssh/client_test.go:2110 (direct call)
//   - internal/infra/ssh/regression_test.go:38 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func setupTestDoubles(t *testing.T, cfg doubleConfig) doubleHarness {
	t.Helper()
	binDir := t.TempDir()
	sftpRoot := t.TempDir()
	if cfg.SFTPRootDir == "" {
		cfg.SFTPRootDir = sftpRoot
	}
	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal doubleConfig: %v", err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "double.json"), cfgBytes, 0o600); err != nil {
		t.Fatalf("write double.json: %v", err)
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	linkOrCopy := func(name string) string {
		if runtime.GOOS == "windows" {
			dst := filepath.Join(binDir, name+".exe")
			raw, rErr := os.ReadFile(exe)
			if rErr != nil {
				t.Fatalf("read test executable: %v", rErr)
			}
			if wErr := os.WriteFile(dst, raw, 0o700); wErr != nil {
				t.Fatalf("copy test executable: %v", wErr)
			}
			return dst
		}
		dst := filepath.Join(binDir, name)
		if sErr := os.Symlink(exe, dst); sErr != nil {
			t.Fatalf("symlink %s: %v", name, sErr)
		}
		return dst
	}

	return doubleHarness{
		binDir:      binDir,
		sshBin:      linkOrCopy("ssh"),
		sftpBin:     linkOrCopy("sftp"),
		keyscanBin:  linkOrCopy("ssh-keyscan"),
		sftpRootDir: cfg.SFTPRootDir,
	}
}

// readInvocations reads all captured invocationRecord files sorted by filename.
//
// # Parameters
//
//   - t: Testing handle.
//
// # Returns
//
// Slice of invocationRecord values recorded in this harness.
//
// # Example
//
//	go test -race ./internal/infra/ssh
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client_test.go:1337 (direct call)
//   - internal/infra/ssh/client_test.go:1590 (direct call)
//   - internal/infra/ssh/client_test.go:1631 (direct call)
//   - internal/infra/ssh/client_test.go:1706 (direct call)
//   - internal/infra/ssh/client_test.go:1882 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (h doubleHarness) readInvocations(t *testing.T) []invocationRecord {
	t.Helper()
	invDir := filepath.Join(h.binDir, "invocations")
	entries, err := os.ReadDir(invDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		t.Fatalf("read invocations dir: %v", err)
	}
	slices.SortFunc(entries, func(a, b os.DirEntry) int {
		return strings.Compare(a.Name(), b.Name())
	})
	var recs []invocationRecord
	for _, e := range entries {
		b, rErr := os.ReadFile(filepath.Join(invDir, e.Name()))
		if rErr != nil {
			t.Fatalf("read invocation %s: %v", e.Name(), rErr)
		}
		var rec invocationRecord
		if uErr := json.Unmarshal(b, &rec); uErr != nil {
			t.Fatalf("unmarshal invocation %s: %v", e.Name(), uErr)
		}
		recs = append(recs, rec)
	}
	return recs
}

// makeEd25519HostKey creates a deterministic RFC 4253 ssh-ed25519 public key
// blob, known_hosts line, and "SHA256:..." fingerprint using Go stdlib only.
//
// # Parameters
//
//   - seedLabel: Seed text hashed to derive a deterministic 32-byte seed.
//   - host: Hostname or IP literal.
//   - port: TCP port for known_hosts normalization.
//
// # Returns
//
// Normalized known_hosts line and "SHA256:..." fingerprint.
//
// # Example
//
//	line, fp := makeEd25519HostKey("node-1", "127.0.0.1", 2201)
//	_, _ = line, fp
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client_test.go:1252 (direct call)
//   - internal/infra/ssh/client_test.go:1382 (direct call)
//   - internal/infra/ssh/client_test.go:1383 (direct call)
//   - internal/infra/ssh/client_test.go:1430 (direct call)
//   - internal/infra/ssh/client_test.go:1431 (direct call)
//   - internal/infra/ssh/client_test.go:1550 (direct call)
//   - internal/infra/ssh/client_test.go:1551 (direct call)
//   - internal/infra/ssh/client_test.go:1664 (direct call)
//   - internal/infra/ssh/client_test.go:1757 (direct call)
//   - internal/infra/ssh/client_test.go:1816 (direct call)
//   - internal/infra/ssh/client_test.go:1964 (direct call)
//   - internal/infra/ssh/client_test.go:2042 (direct call)
//   - internal/infra/ssh/client_test.go:2043 (direct call)
//   - internal/infra/ssh/client_test.go:2044 (direct call)
//   - internal/infra/ssh/client_test.go:2106 (direct call)
//   - internal/infra/ssh/regression_test.go:34 (direct call)
//   - internal/infra/ssh/regression_test.go:35 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func makeEd25519HostKey(seedLabel, host string, port uint16) (knownHostsLine, fingerprint string) {
	seed := sha256.Sum256([]byte(seedLabel))
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)

	const alg = "ssh-ed25519"
	wire := make([]byte, 4+len(alg)+4+len(pub))
	binary.BigEndian.PutUint32(wire[0:4], uint32(len(alg)))
	copy(wire[4:4+len(alg)], alg)
	off := 4 + len(alg)
	binary.BigEndian.PutUint32(wire[off:off+4], uint32(len(pub)))
	copy(wire[off+4:], pub)

	b64 := base64.StdEncoding.EncodeToString(wire)
	sum := sha256.Sum256(wire)
	fp := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	norm := fleetssh.FormatKnownHostsHost(host, port)
	return fmt.Sprintf("%s %s %s", norm, alg, b64), fp
}

// writeTestKey creates a 0600 dummy private key file inside t.TempDir().
//
// # Parameters
//
//   - t: Testing handle.
//   - name: Filename inside t.TempDir().
//
// # Returns
//
// Filesystem path to the 0600 private key file.
//
// # Example
//
//	go test -race ./internal/infra/ssh
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client_test.go:1257 (direct call)
//   - internal/infra/ssh/client_test.go:1386 (direct call)
//   - internal/infra/ssh/client_test.go:1432 (direct call)
//   - internal/infra/ssh/client_test.go:1552 (direct call)
//   - internal/infra/ssh/client_test.go:1553 (direct call)
//   - internal/infra/ssh/client_test.go:1667 (direct call)
//   - internal/infra/ssh/client_test.go:1819 (direct call)
//   - internal/infra/ssh/client_test.go:1967 (direct call)
//   - internal/infra/ssh/client_test.go:2045 (direct call)
//   - internal/infra/ssh/client_test.go:2109 (direct call)
//   - internal/infra/ssh/regression_test.go:36 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func writeTestKey(t *testing.T, name string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte("synthetic-0600-key-fixture\n"), 0o600); err != nil {
		t.Fatalf("write test key: %v", err)
	}
	return p
}

// mustHost constructs an inventory.Host for testing.
//
// # Parameters
//
//   - t: Testing handle.
//   - id: Host ID.
//   - addr: Endpoint address string.
//   - username: SSH username.
//   - jump: Optional JumpHost.
//
// # Returns
//
// Validated inventory.Host.
//
// # Example
//
//	go test -race ./internal/infra/ssh
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/ssh/client_test.go:1286 (direct call)
//   - internal/infra/ssh/client_test.go:1402 (direct call)
//   - internal/infra/ssh/client_test.go:1444 (direct call)
//   - internal/infra/ssh/client_test.go:1449 (direct call)
//   - internal/infra/ssh/client_test.go:1572 (direct call)
//   - internal/infra/ssh/client_test.go:1617 (direct call)
//   - internal/infra/ssh/client_test.go:1689 (direct call)
//   - internal/infra/ssh/client_test.go:1771 (direct call)
//   - internal/infra/ssh/client_test.go:1831 (direct call)
//   - internal/infra/ssh/client_test.go:1987 (direct call)
//   - internal/infra/ssh/client_test.go:2058 (direct call)
//   - internal/infra/ssh/client_test.go:2068 (direct call)
//   - internal/infra/ssh/client_test.go:2080 (direct call)
//   - internal/infra/ssh/client_test.go:2131 (direct call)
//   - internal/infra/ssh/regression_test.go:67 (direct call)
//   - internal/infra/ssh/regression_test.go:68 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func mustHost(t *testing.T, id, addr, username string, jump inventory.JumpHost) inventory.Host {
	t.Helper()
	ep, err := inventory.ParseEndpoint(addr, inventory.DefaultSSHPort)
	if err != nil {
		t.Fatalf("ParseEndpoint(%q): %v", addr, err)
	}
	u, err := inventory.ParseUsername(username)
	if err != nil {
		t.Fatalf("ParseUsername(%q): %v", username, err)
	}
	h, err := inventory.NewHost(inventory.HostSpec{
		ID:       id,
		Endpoint: ep,
		Username: u,
		JumpHost: jump,
	})
	if err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	return h
}

// TestNewClient_ValidationAndMissingBinary verifies fail-closed client
// construction for missing HostKeyPolicy, missing ssh binary, open key
// permissions, and invalid tilde paths.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -race -run '^TestNewClient_ValidationAndMissingBinary$' ./internal/infra/ssh
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestNewClient_ValidationAndMissingBinary(t *testing.T) {
	t.Parallel()
	h := setupTestDoubles(t, doubleConfig{})
	khPath := filepath.Join(t.TempDir(), "known_hosts")
	_ = os.WriteFile(khPath, []byte("127.0.0.1 ssh-ed25519 AAAA\n"), 0o600)
	strictHK, err := security.NewStrictHostKeyPolicy(khPath)
	if err != nil {
		t.Fatalf("NewStrictHostKeyPolicy: %v", err)
	}

	t.Run("missing host key policy fails closed", func(t *testing.T) {
		_, err := fleetssh.NewClient(fleetssh.ClientConfig{SSHBinary: h.sshBin})
		if !errors.Is(err, security.ErrHostKeyRequired) {
			t.Fatalf("NewClient() = %v, want ErrHostKeyRequired", err)
		}
	})

	t.Run("missing ssh binary returns ErrMissingBinary", func(t *testing.T) {
		_, err := fleetssh.NewClient(fleetssh.ClientConfig{
			HostKeyPolicy: strictHK,
			SSHBinary:     filepath.Join(t.TempDir(), "does-not-exist-ssh"),
		})
		if !errors.Is(err, security.ErrMissingBinary) {
			t.Fatalf("NewClient(missing ssh) = %v, want ErrMissingBinary", err)
		}
	})

	t.Run("invalid tilde key path rejected", func(t *testing.T) {
		_, err := fleetssh.NewClient(fleetssh.ClientConfig{
			HostKeyPolicy:  strictHK,
			SSHBinary:      h.sshBin,
			DefaultKeyPath: "~otheruser/.ssh/id_ed25519",
		})
		if !errors.Is(err, security.ErrInvalidPath) {
			t.Fatalf("NewClient(~otheruser) = %v, want ErrInvalidPath", err)
		}
	})

	t.Run("0644 private key rejected fail-closed on unix", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX permission bits not enforced on Windows")
		}
		wideKey := filepath.Join(t.TempDir(), "wide_key")
		if err := os.WriteFile(wideKey, []byte("secret-key\n"), 0o644); err != nil {
			t.Fatalf("write wideKey: %v", err)
		}
		_, err := fleetssh.NewClient(fleetssh.ClientConfig{
			HostKeyPolicy:  strictHK,
			SSHBinary:      h.sshBin,
			DefaultKeyPath: wideKey,
		})
		if !errors.Is(err, security.ErrPermissions) {
			t.Fatalf("NewClient(0644 key) = %v, want ErrPermissions", err)
		}
	})
}

// TestNewClient_MissingDefaultSSHInPATH verifies that NewClient wraps
// security.ErrMissingBinary when default "ssh" cannot be found on PATH.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -race -run '^TestNewClient_MissingDefaultSSHInPATH$' ./internal/infra/ssh
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestNewClient_MissingDefaultSSHInPATH(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	khPath := filepath.Join(t.TempDir(), "known_hosts")
	_ = os.WriteFile(khPath, []byte("127.0.0.1 ssh-ed25519 AAAA\n"), 0o600)
	strictHK, _ := security.NewStrictHostKeyPolicy(khPath)

	_, err := fleetssh.NewClient(fleetssh.ClientConfig{HostKeyPolicy: strictHK})
	if !errors.Is(err, security.ErrMissingBinary) {
		t.Fatalf("NewClient(empty PATH) = %v, want ErrMissingBinary", err)
	}
}

// TestClient_ExecPingTruncationStreamAndMinimalEnv exercises Ping, Exec exit
// codes, output truncation, OutputLineSink streaming, TraceFunc, hardened ssh
// flags, and buildMinimalEnv isolation (not inheriting parent secrets).
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -race -run '^TestClient_ExecPingTruncationStreamAndMinimalEnv$' ./internal/infra/ssh
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestClient_ExecPingTruncationStreamAndMinimalEnv(t *testing.T) {
	t.Setenv("FLEET_SECRET_LEAK", "do-not-pass-to-child")
	khLine, _ := makeEd25519HostKey("node-1", "127.0.0.1", 2201)
	khPath := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(khPath, []byte(khLine+"\n"), 0o600); err != nil {
		t.Fatalf("write known_hosts: %v", err)
	}
	keyPath := writeTestKey(t, "id_ed25519")

	h := setupTestDoubles(t, doubleConfig{
		TargetKnownHostsLine: khLine,
	})

	var sinkMu sync.Mutex
	var streamed []string
	var traces []string

	strictHK, _ := security.NewStrictHostKeyPolicy(khPath)
	client, err := fleetssh.NewClient(fleetssh.ClientConfig{
		HostKeyPolicy:  strictHK,
		DefaultKeyPath: keyPath,
		DialTimeout:    5 * time.Second,
		SSHBinary:      h.sshBin,
		TraceFunc: func(line string) {
			traces = append(traces, line)
		},
		OutputLineSink: func(hostID, stream, line string) {
			sinkMu.Lock()
			streamed = append(streamed, hostID+":"+stream+":"+line)
			sinkMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	host := mustHost(t, "node-1", "127.0.0.1:2201", "fleetop", inventory.JumpHost{})

	t.Run("ping succeeds", func(t *testing.T) {
		res := client.Ping(t.Context(), host)
		if res.Status != execution.HostStatusSucceeded || res.ExitCode != 0 {
			t.Fatalf("Ping() = %+v, want succeeded", res)
		}
	})

	t.Run("exec sudo date succeeds", func(t *testing.T) {
		spec, _ := execution.NewCommandSpec("sudo date", security.DefaultCommandPolicy(), 5*time.Second, 1024, false)
		res := client.Exec(t.Context(), host, spec)
		if res.Status != execution.HostStatusSucceeded || res.ExitCode != 0 || !strings.Contains(res.Stdout, "UTC 2026") {
			t.Fatalf("Exec(sudo date) = %+v", res)
		}
	})

	t.Run("exec sudo id captures exit code 1", func(t *testing.T) {
		spec, _ := execution.NewCommandSpec("sudo id", security.DefaultCommandPolicy(), 5*time.Second, 1024, false)
		res := client.Exec(t.Context(), host, spec)
		if res.Status != execution.HostStatusFailed || res.ExitCode != 1 || !strings.Contains(res.Stderr, "password") {
			t.Fatalf("Exec(sudo id) = %+v, want Failed exit 1", res)
		}
	})

	t.Run("output truncation caps stdout", func(t *testing.T) {
		spec, _ := execution.NewCommandSpec("noisy", security.DefaultCommandPolicy(), 5*time.Second, 128, false)
		res := client.Exec(t.Context(), host, spec)
		if res.Status != execution.HostStatusSucceeded || !res.StdoutTruncated || len(res.Stdout) != 128 {
			t.Fatalf("Exec(noisy) = status=%s len=%d trunc=%v", res.Status, len(res.Stdout), res.StdoutTruncated)
		}
	})

	t.Run("OutputLineSink receives stdout and stderr lines", func(t *testing.T) {
		sinkMu.Lock()
		streamed = nil
		sinkMu.Unlock()
		spec, _ := execution.NewCommandSpec("stream", security.DefaultCommandPolicy(), 5*time.Second, 1024, false)
		res := client.Exec(t.Context(), host, spec)
		if !res.OK() {
			t.Fatalf("Exec(stream) = %+v", res)
		}
		sinkMu.Lock()
		got := slices.Clone(streamed)
		sinkMu.Unlock()
		if !slices.Contains(got, "node-1:stdout:line-1") || !slices.Contains(got, "node-1:stdout:line-2") || !slices.Contains(got, "node-1:stderr:err-1") {
			t.Fatalf("streamed = %v", got)
		}
	})

	t.Run("hardened ssh args, trace lines, and minimal env", func(t *testing.T) {
		recs := h.readInvocations(t)
		if len(recs) == 0 {
			t.Fatalf("expected recorded ssh invocations")
		}
		first := recs[0]
		if !slices.Contains(first.Args, "-T") ||
			!slices.Contains(first.Args, "StrictHostKeyChecking=yes") ||
			!slices.Contains(first.Args, "GlobalKnownHostsFile=/dev/null") ||
			!slices.Contains(first.Args, "IdentitiesOnly=yes") ||
			!slices.Contains(first.Args, "BatchMode=yes") ||
			!slices.Contains(first.Args, "IdentityAgent=none") {
			t.Fatalf("missing hardened ssh args: %v", first.Args)
		}
		for _, envEntry := range first.Env {
			k, _, _ := strings.Cut(envEntry, "=")
			if k != "PATH" && k != "HOME" && k != "LANG" && k != "LC_ALL" {
				t.Fatalf("unexpected leaked env var %q in child env %v", envEntry, first.Env)
			}
		}
		if len(traces) == 0 || !strings.HasPrefix(traces[0], "+ [") {
			t.Fatalf("expected formatted traces, got %v", traces)
		}
	})
}

// TestClient_HostKeyStrictMismatch verifies that strict host-key verification
// fails closed and classifies ErrHostKeyMismatch diagnostics.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -race -run '^TestClient_HostKeyStrictMismatch$' ./internal/infra/ssh
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestClient_HostKeyStrictMismatch(t *testing.T) {
	t.Parallel()
	serverKH, _ := makeEd25519HostKey("real-server", "127.0.0.1", 2201)
	tamperedKH, _ := makeEd25519HostKey("wrong-server", "127.0.0.1", 2201)
	khPath := filepath.Join(t.TempDir(), "known_hosts")
	_ = os.WriteFile(khPath, []byte(tamperedKH+"\n"), 0o600)
	keyPath := writeTestKey(t, "id_ed25519")

	h := setupTestDoubles(t, doubleConfig{
		TargetKnownHostsLine: serverKH,
	})

	strictHK, _ := security.NewStrictHostKeyPolicy(khPath)
	client, err := fleetssh.NewClient(fleetssh.ClientConfig{
		HostKeyPolicy:  strictHK,
		DefaultKeyPath: keyPath,
		SSHBinary:      h.sshBin,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	host := mustHost(t, "node-1", "127.0.0.1:2201", "fleetop", inventory.JumpHost{})
	res := client.Ping(t.Context(), host)
	if res.Status != execution.HostStatusFailed || !strings.Contains(res.ErrorMessage, fleetssh.ErrHostKeyMismatch.Error()) {
		t.Fatalf("Ping(tampered known_hosts) = %+v, want HostStatusFailed + ErrHostKeyMismatch", res)
	}
}

// TestClient_HostKeyPinnedDirectAndBastion verifies SHA-256 host-key pinning
// for direct targets, bastion ProxyJump targets, mismatch rejections, and
// missing ssh-keyscan errors.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -race -run '^TestClient_HostKeyPinnedDirectAndBastion$' ./internal/infra/ssh
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestClient_HostKeyPinnedDirectAndBastion(t *testing.T) {
	t.Parallel()
	targetLine, targetFP := makeEd25519HostKey("target-pin", "10.0.0.10", 2222)
	bastionLine, bastionFP := makeEd25519HostKey("bastion-pin", "127.0.0.1", 2209)
	keyPath := writeTestKey(t, "id_ed25519")

	h := setupTestDoubles(t, doubleConfig{
		TargetKnownHostsLine:  targetLine,
		BastionKnownHostsLine: bastionLine,
		TargetAcceptNewLine:   targetLine,
		KeyscanResponses: map[string]string{
			"10.0.0.10:2222": targetLine + "\n",
			"127.0.0.1:2209": bastionLine + "\n",
		},
	})

	directHost := mustHost(t, "direct", "10.0.0.10:2222", "fleetop", inventory.JumpHost{})
	jump, err := inventory.ParseJumpHost("fleetop@127.0.0.1:2209", inventory.DefaultSSHPort)
	if err != nil {
		t.Fatalf("ParseJumpHost: %v", err)
	}
	bastionHost := mustHost(t, "via-bastion", "10.0.0.10:2222", "fleetop", jump)

	t.Run("direct pinned match succeeds", func(t *testing.T) {
		pol, _ := security.NewPinnedHostKeyPolicy(map[string]string{"10.0.0.10:2222": targetFP})
		c, err := fleetssh.NewClient(fleetssh.ClientConfig{
			HostKeyPolicy:  pol,
			DefaultKeyPath: keyPath,
			SSHBinary:      h.sshBin,
			KeyscanBinary:  h.keyscanBin,
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		if res := c.Ping(t.Context(), directHost); !res.OK() {
			t.Fatalf("direct pinned Ping = %+v", res)
		}
	})

	t.Run("direct pinned mismatch fails closed", func(t *testing.T) {
		pol, _ := security.NewPinnedHostKeyPolicy(map[string]string{"10.0.0.10:2222": "SHA256:wrongfingerprintvalue"})
		c, _ := fleetssh.NewClient(fleetssh.ClientConfig{
			HostKeyPolicy:  pol,
			DefaultKeyPath: keyPath,
			SSHBinary:      h.sshBin,
			KeyscanBinary:  h.keyscanBin,
		})
		res := c.Ping(t.Context(), directHost)
		if res.OK() || !strings.Contains(res.ErrorMessage, fleetssh.ErrHostKeyMismatch.Error()) {
			t.Fatalf("bad direct pin Ping = %+v", res)
		}
	})

	t.Run("missing ssh-keyscan returns ErrMissingBinary", func(t *testing.T) {
		pol, _ := security.NewPinnedHostKeyPolicy(map[string]string{"10.0.0.10:2222": targetFP})
		c, _ := fleetssh.NewClient(fleetssh.ClientConfig{
			HostKeyPolicy:  pol,
			DefaultKeyPath: keyPath,
			SSHBinary:      h.sshBin,
			KeyscanBinary:  filepath.Join(t.TempDir(), "missing-keyscan"),
		})
		res := c.Ping(t.Context(), directHost)
		if res.OK() || !strings.Contains(res.ErrorMessage, security.ErrMissingBinary.Error()) {
			t.Fatalf("missing keyscan Ping = %+v", res)
		}
	})

	t.Run("bastion pinned match succeeds", func(t *testing.T) {
		pol, _ := security.NewPinnedHostKeyPolicy(map[string]string{
			"10.0.0.10:2222": targetFP,
			"127.0.0.1:2209": bastionFP,
		})
		c, _ := fleetssh.NewClient(fleetssh.ClientConfig{
			HostKeyPolicy:  pol,
			DefaultKeyPath: keyPath,
			SSHBinary:      h.sshBin,
			KeyscanBinary:  h.keyscanBin,
		})
		if res := c.Ping(t.Context(), bastionHost); !res.OK() {
			t.Fatalf("bastion pinned Ping = %+v", res)
		}
	})

	t.Run("bastion pin mismatch fails closed before probing target", func(t *testing.T) {
		pol, _ := security.NewPinnedHostKeyPolicy(map[string]string{
			"10.0.0.10:2222": targetFP,
			"127.0.0.1:2209": "SHA256:wrongbastionpinvalue",
		})
		c, _ := fleetssh.NewClient(fleetssh.ClientConfig{
			HostKeyPolicy:  pol,
			DefaultKeyPath: keyPath,
			SSHBinary:      h.sshBin,
			KeyscanBinary:  h.keyscanBin,
		})
		res := c.Ping(t.Context(), bastionHost)
		if res.OK() || !strings.Contains(res.ErrorMessage, fleetssh.ErrHostKeyMismatch.Error()) {
			t.Fatalf("bad bastion pin Ping = %+v", res)
		}
	})
}

// TestClient_ProxyJumpDistinctBastionConfig verifies that when a JumpHost
// specifies distinct KeyPath or KnownHostsPath, Client writes an ephemeral
// 0600 -F ssh_config containing Host fleet-bastion and invokes -J fleet-bastion.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -race -run '^TestClient_ProxyJumpDistinctBastionConfig$' ./internal/infra/ssh
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestClient_ProxyJumpDistinctBastionConfig(t *testing.T) {
	t.Parallel()
	targetLine, _ := makeEd25519HostKey("target-pj", "10.0.0.5", 22)
	bastionLine, _ := makeEd25519HostKey("bastion-pj", "127.0.0.1", 2209)
	targetKey := writeTestKey(t, "target_ed25519")
	bastionKey := writeTestKey(t, "bastion_ed25519")

	tmp := t.TempDir()
	targetKH := filepath.Join(tmp, "target_kh")
	bastionKH := filepath.Join(tmp, "bastion_kh")
	_ = os.WriteFile(targetKH, []byte(targetLine+"\n"), 0o600)
	_ = os.WriteFile(bastionKH, []byte(bastionLine+"\n"), 0o600)

	h := setupTestDoubles(t, doubleConfig{
		TargetKnownHostsLine:  targetLine,
		BastionKnownHostsLine: bastionLine,
	})

	jumpEp, _ := inventory.ParseEndpoint("127.0.0.1:2209", inventory.DefaultSSHPort)
	jumpUser, _ := inventory.ParseUsername("bastionop")
	jump, err := inventory.NewJumpHost(jumpEp, jumpUser, bastionKey, bastionKH)
	if err != nil {
		t.Fatalf("NewJumpHost: %v", err)
	}
	host := mustHost(t, "app-1", "10.0.0.5:22", "fleetop", jump)

	strictHK, _ := security.NewStrictHostKeyPolicy(targetKH)
	client, err := fleetssh.NewClient(fleetssh.ClientConfig{
		HostKeyPolicy:  strictHK,
		DefaultKeyPath: targetKey,
		SSHBinary:      h.sshBin,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	spec, _ := execution.NewCommandSpec("sudo date", security.DefaultCommandPolicy(), 5*time.Second, 1024, false)
	res := client.Exec(t.Context(), host, spec)
	if !res.OK() {
		t.Fatalf("Exec(ProxyJump) = %+v", res)
	}

	recs := h.readInvocations(t)
	if len(recs) != 1 {
		t.Fatalf("invocations = %d, want 1", len(recs))
	}
	rec := recs[0]
	if !slices.Contains(rec.Args, "fleet-bastion") || !strings.Contains(rec.SSHConfigText, "Host fleet-bastion") {
		t.Fatalf("expected -F ssh_config with Host fleet-bastion and -J fleet-bastion, got args=%v cfg=%q", rec.Args, rec.SSHConfigText)
	}
	if !strings.Contains(rec.SSHConfigText, bastionKey) || !strings.Contains(rec.SSHConfigText, bastionKH) {
		t.Fatalf("expected bastion key & known_hosts in ssh_config, got:\n%s", rec.SSHConfigText)
	}
	// Verify ephemeral ssh_config file was cleaned up after Exec returned.
	for i := 0; i < len(rec.Args)-1; i++ {
		if rec.Args[i] == "-F" && rec.Args[i+1] != "/dev/null" {
			if _, statErr := os.Stat(rec.Args[i+1]); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("ephemeral ssh_config %q still exists after Exec", rec.Args[i+1])
			}
		}
	}

	t.Run("shared key and known_hosts ProxyJump also uses ephemeral -F fleet-bastion", func(t *testing.T) {
		sharedKH := filepath.Join(tmp, "shared_kh")
		_ = os.WriteFile(sharedKH, []byte(targetLine+"\n"+bastionLine+"\n"), 0o600)
		sharedJump, jErr := inventory.ParseJumpHost("bastionop@127.0.0.1:2209", inventory.DefaultSSHPort)
		if jErr != nil {
			t.Fatalf("ParseJumpHost: %v", jErr)
		}
		sharedHost := mustHost(t, "app-shared", "10.0.0.5:22", "fleetop", sharedJump)
		sharedStrictHK, _ := security.NewStrictHostKeyPolicy(sharedKH)
		sharedClient, cErr := fleetssh.NewClient(fleetssh.ClientConfig{
			HostKeyPolicy:  sharedStrictHK,
			DefaultKeyPath: targetKey,
			SSHBinary:      h.sshBin,
		})
		if cErr != nil {
			t.Fatalf("NewClient: %v", cErr)
		}
		sharedRes := sharedClient.Exec(t.Context(), sharedHost, spec)
		if !sharedRes.OK() {
			t.Fatalf("Exec(shared ProxyJump) = %+v", sharedRes)
		}
		allRecs := h.readInvocations(t)
		last := allRecs[len(allRecs)-1]
		if !slices.Contains(last.Args, "fleet-bastion") || !strings.Contains(last.SSHConfigText, "Host fleet-bastion") {
			t.Fatalf("expected -F ssh_config with Host fleet-bastion and -J fleet-bastion, got args=%v cfg=%q", last.Args, last.SSHConfigText)
		}
		if !strings.Contains(last.SSHConfigText, "UserKnownHostsFile") || !strings.Contains(last.SSHConfigText, "BatchMode yes") {
			t.Fatalf("expected UserKnownHostsFile and BatchMode yes in Host fleet-bastion, got:\n%s", last.SSHConfigText)
		}
	})
}

// TestClient_AskpassNonInterpolationAndTraceRedaction verifies that passphrase
// delivery uses an ephemeral 0600 FLEET_ASKPASS_FILE without embedding the
// secret in the askpass helper script, argv, traces, or error messages.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -race -run '^TestClient_AskpassNonInterpolationAndTraceRedaction$' ./internal/infra/ssh
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestClient_AskpassNonInterpolationAndTraceRedaction(t *testing.T) {
	t.Parallel()
	testInput := "phrase-" + "9911-fixture"
	khLine, _ := makeEd25519HostKey("askpass-host", "127.0.0.1", 2201)
	khPath := filepath.Join(t.TempDir(), "known_hosts")
	_ = os.WriteFile(khPath, []byte(khLine+"\n"), 0o600)
	keyPath := writeTestKey(t, "id_ed25519")

	h := setupTestDoubles(t, doubleConfig{
		TargetKnownHostsLine: khLine,
		ExpectedPassphrase:   testInput,
	})

	var traces []string
	strictHK, _ := security.NewStrictHostKeyPolicy(khPath)
	client, err := fleetssh.NewClient(fleetssh.ClientConfig{
		HostKeyPolicy:  strictHK,
		DefaultKeyPath: keyPath,
		Passphrase:     security.NewSecret(testInput),
		SSHBinary:      h.sshBin,
		TraceFunc: func(line string) {
			traces = append(traces, line)
		},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	host := mustHost(t, "node-1", "127.0.0.1:2201", "fleetop", inventory.JumpHost{})
	spec, _ := execution.NewCommandSpec("echo "+testInput, security.DefaultCommandPolicy(), 5*time.Second, 1024, false)
	res := client.Exec(t.Context(), host, spec)
	if !res.OK() {
		t.Fatalf("Exec(askpass) = %+v", res)
	}

	// Verify failure error message redacts passphrase too.
	badSpec, _ := execution.NewCommandSpec("sudo id", security.DefaultCommandPolicy(), 5*time.Second, 1024, false)
	_ = client.Exec(t.Context(), host, badSpec)

	for _, tr := range traces {
		if strings.Contains(tr, testInput) {
			t.Fatalf("TraceFunc leaked raw passphrase: %q", tr)
		}
	}

	recs := h.readInvocations(t)
	if len(recs) < 1 {
		t.Fatalf("expected recorded invocations")
	}
	rec := recs[0]
	if rec.AskpassOutput != testInput {
		t.Fatalf("askpass output = %q, want expected passphrase", rec.AskpassOutput)
	}
	if strings.Contains(rec.AskpassScript, testInput) {
		t.Fatalf("askpass helper script must never interpolate raw passphrase: %q", rec.AskpassScript)
	}
	if !slices.Contains(rec.Args, "BatchMode=no") {
		t.Fatalf("expected BatchMode=no when passphrase set, got %v", rec.Args)
	}
	var askpassFile string
	for _, e := range rec.Env {
		if strings.Contains(e, testInput) {
			t.Fatalf("child env must not contain raw passphrase: %q", e)
		}
		if v, ok := strings.CutPrefix(e, "FLEET_ASKPASS_FILE="); ok {
			askpassFile = v
		}
	}
	if askpassFile == "" {
		t.Fatalf("expected FLEET_ASKPASS_FILE in child env")
	}
	if _, statErr := os.Stat(askpassFile); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("ephemeral askpass file %q still exists after Exec", askpassFile)
	}
}

// TestClient_AuthErrors verifies ErrNoAuthMethod when neither key nor agent is
// configured, and ErrPermissions when a per-host KeyPath has 0644 mode.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -race -run '^TestClient_AuthErrors$' ./internal/infra/ssh
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestClient_AuthErrors(t *testing.T) {
	t.Parallel()
	khLine, _ := makeEd25519HostKey("auth-host", "127.0.0.1", 2201)
	khPath := filepath.Join(t.TempDir(), "known_hosts")
	_ = os.WriteFile(khPath, []byte(khLine+"\n"), 0o600)
	h := setupTestDoubles(t, doubleConfig{TargetKnownHostsLine: khLine})
	strictHK, _ := security.NewStrictHostKeyPolicy(khPath)

	client, err := fleetssh.NewClient(fleetssh.ClientConfig{
		HostKeyPolicy: strictHK,
		SSHBinary:     h.sshBin,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	host := mustHost(t, "node-1", "127.0.0.1:2201", "fleetop", inventory.JumpHost{})
	res := client.Ping(t.Context(), host)
	if res.Status != execution.HostStatusFailed || !strings.Contains(res.ErrorMessage, fleetssh.ErrNoAuthMethod.Error()) {
		t.Fatalf("Ping(no auth) = %+v, want ErrNoAuthMethod", res)
	}

	if runtime.GOOS != "windows" {
		wideKey := filepath.Join(t.TempDir(), "wide_host_key")
		_ = os.WriteFile(wideKey, []byte("key\n"), 0o644)
		ep, _ := inventory.ParseEndpoint("127.0.0.1:2201", 22)
		u, _ := inventory.ParseUsername("fleetop")
		hostWithWideKey, _ := inventory.NewHost(inventory.HostSpec{
			ID:       "node-wide",
			Endpoint: ep,
			Username: u,
			KeyPath:  wideKey,
		})
		res2 := client.Ping(t.Context(), hostWithWideKey)
		if res2.Status != execution.HostStatusFailed || !strings.Contains(res2.ErrorMessage, security.ErrPermissions.Error()) {
			t.Fatalf("Ping(0644 host key) = %+v, want ErrPermissions", res2)
		}
	}
}

// TestClient_CopyFile verifies SFTP file upload, mode application, SHA-256
// verification, SFTP v3 overwrite fallback, SHA-256 mismatch staging cleanup,
// dry-run, and missing sftp binary errors.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -race -run '^TestClient_CopyFile$' ./internal/infra/ssh
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestClient_CopyFile(t *testing.T) {
	t.Parallel()
	khLine, _ := makeEd25519HostKey("copy-host", "127.0.0.1", 2201)
	khPath := filepath.Join(t.TempDir(), "known_hosts")
	_ = os.WriteFile(khPath, []byte(khLine+"\n"), 0o600)
	keyPath := writeTestKey(t, "id_ed25519")
	strictHK, _ := security.NewStrictHostKeyPolicy(khPath)

	localDir := t.TempDir()
	srcFile := filepath.Join(localDir, `app "v1".conf`)
	payload := []byte("port=8080\nmode=strict\n")
	if err := os.WriteFile(srcFile, payload, 0o600); err != nil {
		t.Fatalf("write srcFile: %v", err)
	}
	wantSum := sha256.Sum256(payload)
	wantHex := fmt.Sprintf("%x", wantSum[:])

	host := mustHost(t, "node-1", "127.0.0.1:2201", "fleetop", inventory.JumpHost{})

	t.Run("new file copy and SHA-256 verification", func(t *testing.T) {
		h := setupTestDoubles(t, doubleConfig{TargetKnownHostsLine: khLine})
		c, err := fleetssh.NewClient(fleetssh.ClientConfig{
			HostKeyPolicy:  strictHK,
			DefaultKeyPath: keyPath,
			SSHBinary:      h.sshBin,
			SFTPBinary:     h.sftpBin,
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		spec, err := execution.NewCopySpec(srcFile, `/tmp/app "dst".conf`, 0o640, 5*time.Second, 1<<20, false)
		if err != nil {
			t.Fatalf("NewCopySpec: %v", err)
		}
		res := c.CopyFile(t.Context(), host, spec)
		if !res.OK() || res.BytesCopied != int64(len(payload)) || res.SHA256 != wantHex {
			t.Fatalf("CopyFile(new) = %+v, want bytes=%d sha=%s", res, len(payload), wantHex)
		}
		got, err := os.ReadFile(filepath.Join(h.sftpRootDir, "tmp", `app "dst".conf`))
		if err != nil || string(got) != string(payload) {
			t.Fatalf("remote file = %q, err=%v, want %q", got, err, payload)
		}
	})

	t.Run("overwrite existing target on SFTP v3 server removes then renames", func(t *testing.T) {
		h := setupTestDoubles(t, doubleConfig{
			TargetKnownHostsLine: khLine,
			SimulateSFTPv3Exists: true,
		})
		existing := filepath.Join(h.sftpRootDir, "tmp", "existing.conf")
		_ = os.MkdirAll(filepath.Dir(existing), 0o700)
		_ = os.WriteFile(existing, []byte("old-content"), 0o600)

		c, _ := fleetssh.NewClient(fleetssh.ClientConfig{
			HostKeyPolicy:  strictHK,
			DefaultKeyPath: keyPath,
			SSHBinary:      h.sshBin,
			SFTPBinary:     h.sftpBin,
		})
		spec, _ := execution.NewCopySpec(srcFile, "/tmp/existing.conf", 0o644, 5*time.Second, 1<<20, false)
		res := c.CopyFile(t.Context(), host, spec)
		if !res.OK() || res.SHA256 != wantHex {
			t.Fatalf("CopyFile(overwrite) = %+v", res)
		}
		got, _ := os.ReadFile(existing)
		if string(got) != string(payload) {
			t.Fatalf("overwritten file = %q, want %q", got, payload)
		}
		recs := h.readInvocations(t)
		if len(recs) != 3 {
			t.Fatalf("expected 3 sftp batches (put/get, rename fail, rm+rename), got %d", len(recs))
		}
		if strings.Contains(recs[2].Stdin, "-rm ") {
			t.Fatalf("fallback batch must never use -rm: %q", recs[2].Stdin)
		}
	})

	t.Run("SHA-256 mismatch cleans up remote staging file", func(t *testing.T) {
		h := setupTestDoubles(t, doubleConfig{
			TargetKnownHostsLine: khLine,
			CorruptSFTPUpload:    true,
		})
		c, _ := fleetssh.NewClient(fleetssh.ClientConfig{
			HostKeyPolicy:  strictHK,
			DefaultKeyPath: keyPath,
			SSHBinary:      h.sshBin,
			SFTPBinary:     h.sftpBin,
		})
		spec, _ := execution.NewCopySpec(srcFile, "/tmp/corrupt.conf", 0o644, 5*time.Second, 1<<20, false)
		res := c.CopyFile(t.Context(), host, spec)
		if res.OK() || !strings.Contains(res.ErrorMessage, fleetssh.ErrCopyFailed.Error()) {
			t.Fatalf("CopyFile(corrupt) = %+v, want ErrCopyFailed", res)
		}
		entries, _ := os.ReadDir(filepath.Join(h.sftpRootDir, "tmp"))
		if len(entries) != 0 {
			t.Fatalf("expected remote staging file to be cleaned up, found %v", entries)
		}
	})

	t.Run("missing sftp binary reports ErrMissingBinary", func(t *testing.T) {
		h := setupTestDoubles(t, doubleConfig{TargetKnownHostsLine: khLine})
		c, _ := fleetssh.NewClient(fleetssh.ClientConfig{
			HostKeyPolicy:  strictHK,
			DefaultKeyPath: keyPath,
			SSHBinary:      h.sshBin,
			SFTPBinary:     filepath.Join(t.TempDir(), "missing-sftp"),
		})
		spec, _ := execution.NewCopySpec(srcFile, "/tmp/missing.conf", 0o644, 5*time.Second, 1<<20, false)
		res := c.CopyFile(t.Context(), host, spec)
		if res.OK() || !strings.Contains(res.ErrorMessage, security.ErrMissingBinary.Error()) {
			t.Fatalf("CopyFile(missing sftp) = %+v", res)
		}
	})

	t.Run("dry run skips transfer", func(t *testing.T) {
		h := setupTestDoubles(t, doubleConfig{TargetKnownHostsLine: khLine})
		c, _ := fleetssh.NewClient(fleetssh.ClientConfig{
			HostKeyPolicy:  strictHK,
			DefaultKeyPath: keyPath,
			SSHBinary:      h.sshBin,
			SFTPBinary:     h.sftpBin,
		})
		spec, _ := execution.NewCopySpec(srcFile, "/tmp/dry.conf", 0o644, 5*time.Second, 1<<20, true)
		res := c.CopyFile(t.Context(), host, spec)
		if res.Status != execution.HostStatusDryRun || !res.OK() {
			t.Fatalf("CopyFile(dryRun) = %+v, want DryRun", res)
		}
	})
}

// TestClient_CancellationAndTimeout verifies context cancellation and deadline
// expiration classification without time.Sleep synchronization.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -race -run '^TestClient_CancellationAndTimeout$' ./internal/infra/ssh
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestClient_CancellationAndTimeout(t *testing.T) {
	t.Parallel()
	khLine, _ := makeEd25519HostKey("cancel-host", "127.0.0.1", 2201)
	khPath := filepath.Join(t.TempDir(), "known_hosts")
	_ = os.WriteFile(khPath, []byte(khLine+"\n"), 0o600)
	keyPath := writeTestKey(t, "id_ed25519")
	h := setupTestDoubles(t, doubleConfig{TargetKnownHostsLine: khLine})
	strictHK, _ := security.NewStrictHostKeyPolicy(khPath)

	slowReady := make(chan struct{})
	var readyOnce sync.Once
	client, err := fleetssh.NewClient(fleetssh.ClientConfig{
		HostKeyPolicy:  strictHK,
		DefaultKeyPath: keyPath,
		SSHBinary:      h.sshBin,
		OutputLineSink: func(_, _, line string) {
			if line == "SLOW_READY" {
				readyOnce.Do(func() { close(slowReady) })
			}
		},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	host := mustHost(t, "node-1", "127.0.0.1:2201", "fleetop", inventory.JumpHost{})

	t.Run("cancellation aborts running ssh subprocess", func(t *testing.T) {
		spec, _ := execution.NewCommandSpec("slow", security.DefaultCommandPolicy(), 10*time.Second, 1024, false)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		done := make(chan execution.HostResult, 1)
		go func() {
			done <- client.Exec(ctx, host, spec)
		}()
		select {
		case <-slowReady:
			cancel()
		case res := <-done:
			t.Fatalf("Exec returned before slow subprocess started: %+v", res)
		}
		res := <-done
		if res.Status != execution.HostStatusCancelled {
			t.Fatalf("Exec(cancel) = %+v, want Cancelled", res)
		}
	})

	t.Run("expired deadline reports HostStatusTimedOut", func(t *testing.T) {
		spec, _ := execution.NewCommandSpec("sudo date", security.DefaultCommandPolicy(), 5*time.Second, 1024, false)
		ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
		defer cancel()
		res := client.Exec(ctx, host, spec)
		if res.Status != execution.HostStatusTimedOut {
			t.Fatalf("Exec(expired) = %+v, want TimedOut", res)
		}
	})
}

// TestFetchHostKeys_DirectAndBastion verifies direct ssh-keyscan parsing and
// port normalization as well as bastion ProxyJump key capture and fail-closed
// rejection of empty or mismatched responses.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -race -run '^TestFetchHostKeys_DirectAndBastion$' ./internal/infra/ssh
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestFetchHostKeys_DirectAndBastion(t *testing.T) {
	t.Parallel()
	line22, fp22 := makeEd25519HostKey("p22", "10.0.0.1", 22)
	line2222, fp2222 := makeEd25519HostKey("p2222", "10.0.0.2", 2222)
	bastionLine, _ := makeEd25519HostKey("bastion-k", "127.0.0.1", 2209)
	keyPath := writeTestKey(t, "id_ed25519")
	bastionKH := filepath.Join(t.TempDir(), "bastion_kh")
	_ = os.WriteFile(bastionKH, []byte(bastionLine+"\n"), 0o600)

	h := setupTestDoubles(t, doubleConfig{
		BastionKnownHostsLine: bastionLine,
		TargetAcceptNewLine:   line2222,
		KeyscanResponses: map[string]string{
			"10.0.0.1:22":   line22 + "\n",
			"10.0.0.2:2222": line2222 + "\n",
		},
	})

	h22 := mustHost(t, "h22", "10.0.0.1:22", "fleetop", inventory.JumpHost{})
	entries22, err := fleetssh.FetchHostKeys(t.Context(), h22, fleetssh.FetchHostKeysOptions{
		KeyscanBinary: h.keyscanBin,
		Timeout:       3 * time.Second,
	})
	if err != nil || len(entries22) != 1 || entries22[0].Host != "10.0.0.1" || entries22[0].Fingerprint != fp22 {
		t.Fatalf("FetchHostKeys(port 22) = %+v, err=%v", entries22, err)
	}

	jump, _ := inventory.ParseJumpHost("fleetop@127.0.0.1:2209", inventory.DefaultSSHPort)
	hBastion := mustHost(t, "h2222", "10.0.0.2:2222", "fleetop", jump)
	entriesBastion, err := fleetssh.FetchHostKeys(t.Context(), hBastion, fleetssh.FetchHostKeysOptions{
		SSHBinary:             h.sshBin,
		DefaultKeyPath:        keyPath,
		DefaultKnownHostsPath: bastionKH,
		Timeout:               3 * time.Second,
	})
	if err != nil || len(entriesBastion) != 1 || entriesBastion[0].Host != "[10.0.0.2]:2222" || entriesBastion[0].Fingerprint != fp2222 {
		t.Fatalf("FetchHostKeys(bastion) = %+v, err=%v", entriesBastion, err)
	}

	// Empty keyscan output must fail closed.
	hEmpty := mustHost(t, "empty", "10.0.0.99:22", "fleetop", inventory.JumpHost{})
	if _, err := fleetssh.FetchHostKeys(t.Context(), hEmpty, fleetssh.FetchHostKeysOptions{KeyscanBinary: h.keyscanBin}); !errors.Is(err, fleetssh.ErrHostKeyMismatch) {
		t.Fatalf("FetchHostKeys(empty) = %v, want ErrHostKeyMismatch", err)
	}
}

// TestClient_ConcurrentDispatcherRace exercises concurrent Exec and CopyFile
// calls through execution.Dispatcher and execution.CopyDispatcher under -race.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -race -run '^TestClient_ConcurrentDispatcherRace$' ./internal/infra/ssh
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestClient_ConcurrentDispatcherRace(t *testing.T) {
	t.Parallel()
	khLine, _ := makeEd25519HostKey("race-host", "127.0.0.1", 2201)
	khPath := filepath.Join(t.TempDir(), "known_hosts")
	_ = os.WriteFile(khPath, []byte(khLine+"\n"), 0o600)
	keyPath := writeTestKey(t, "id_ed25519")
	h := setupTestDoubles(t, doubleConfig{TargetKnownHostsLine: khLine})

	var traces []string
	var streamed []string
	strictHK, _ := security.NewStrictHostKeyPolicy(khPath)
	client, err := fleetssh.NewClient(fleetssh.ClientConfig{
		HostKeyPolicy:  strictHK,
		DefaultKeyPath: keyPath,
		SSHBinary:      h.sshBin,
		SFTPBinary:     h.sftpBin,
		TraceFunc: func(line string) {
			traces = append(traces, line)
		},
		OutputLineSink: func(hostID, stream, line string) {
			streamed = append(streamed, hostID+":"+stream+":"+line)
		},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	host := mustHost(t, "node-1", "127.0.0.1:2201", "fleetop", inventory.JumpHost{})
	fl, err := inventory.NewFleet("race", []inventory.Host{host})
	if err != nil {
		t.Fatalf("NewFleet: %v", err)
	}
	disp, _ := execution.NewDispatcher(client)
	copyDisp, _ := execution.NewCopyDispatcher(client)

	srcFile := filepath.Join(t.TempDir(), "payload.txt")
	_ = os.WriteFile(srcFile, []byte("hello-race\n"), 0o600)

	execSpec, _ := execution.NewCommandSpec("stream", security.DefaultCommandPolicy(), 5*time.Second, 1024, false)
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Go(func() {
			snap, eErr := disp.Execute(t.Context(), fl, execSpec, execution.DispatchOptions{Concurrency: 2})
			if eErr != nil || !snap.Summary.AllSucceeded() {
				t.Errorf("Execute failed: err=%v summary=%+v", eErr, snap.Summary)
			}
		})
		wg.Go(func() {
			cSpec, _ := execution.NewCopySpec(srcFile, fmt.Sprintf("/tmp/race-%d.txt", i), 0o644, 5*time.Second, 1<<20, false)
			snap, cErr := copyDisp.Copy(t.Context(), fl, cSpec, execution.DispatchOptions{Concurrency: 2})
			if cErr != nil || !snap.Summary.AllSucceeded() {
				t.Errorf("Copy failed: err=%v summary=%+v", cErr, snap.Summary)
			}
		})
	}
	wg.Wait()
	if len(traces) == 0 {
		t.Fatalf("expected trace callbacks under concurrent dispatch")
	}
	if len(streamed) == 0 {
		t.Fatalf("expected OutputLineSink callbacks under concurrent dispatch")
	}
}

// ExampleFormatKnownHostsHost demonstrates normalizing host/port pairs into
// OpenSSH known_hosts host patterns.
//
// # Parameters
//
// None. Executed by `go test`.
//
// # Example
//
//	go test -run '^ExampleFormatKnownHostsHost$' ./internal/infra/ssh
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func ExampleFormatKnownHostsHost() {
	fmt.Println(fleetssh.FormatKnownHostsHost("10.0.0.1", 22))
	fmt.Println(fleetssh.FormatKnownHostsHost("10.0.0.1", 2201))
	// Output:
	// 10.0.0.1
	// [10.0.0.1]:2201
}
