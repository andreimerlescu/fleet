package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/andreimerlescu/fleet/internal/execution"
	"github.com/andreimerlescu/fleet/internal/inventory"
	"github.com/andreimerlescu/fleet/internal/reporting"
	"github.com/andreimerlescu/fleet/internal/security"
)

type cliDoubleConfig struct {
	TargetKnownHostsLine string            `json:"target_known_hosts_line,omitempty"`
	BastionKnownHosts    string            `json:"bastion_known_hosts,omitempty"`
	TargetAcceptNewLine  string            `json:"target_accept_new_line,omitempty"`
	KeyscanResponses     map[string]string `json:"keyscan_responses,omitempty"`
	KeyscanExitCode      int               `json:"keyscan_exit_code,omitempty"`
	SFTPRootDir          string            `json:"sftp_root_dir,omitempty"`
	TerraformOutputJSON  string            `json:"terraform_output_json,omitempty"`
	KnifeStatusJSON      string            `json:"knife_status_json,omitempty"`
	AWSStacksJSON        string            `json:"aws_stacks_json,omitempty"`
	ExpectedPassphrase   string            `json:"expected_passphrase,omitempty"`
}

type cliInvocation struct {
	Tool          string   `json:"tool"`
	Args          []string `json:"args"`
	SSHConfigText string   `json:"ssh_config_text,omitempty"`
}

// TestMain dispatches cross-platform Go fake binaries when invoked as ssh, sftp,
// ssh-keyscan, terraform, knife, or aws, and otherwise runs the CLI test suite.
//
// # Parameters
//
//   - m: Go testing harness runner.
//
// # Returns
//
// Does not return; exits the process with the fake binary or test suite exit code.
//
// # Example
//
//	go test -race ./cmd/fleet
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
	case "ssh", "sftp", "ssh-keyscan", "terraform", "knife", "aws":
		os.Exit(runCLITestDouble(role, os.Args[1:]))
	default:
		os.Exit(m.Run())
	}
}

// runCLITestDouble simulates system ssh, sftp, ssh-keyscan, terraform, knife,
// and aws binaries using double.json located alongside the test executable.
//
// # Parameters
//
//   - role: Binary role invoked via argv[0].
//   - args: CLI arguments passed by fleet or its infrastructure adapters.
//
// # Returns
//
// Simulated process exit code.
//
// # Example
//
//	go test -race ./cmd/fleet
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/main_test.go:70 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func runCLITestDouble(role string, args []string) int {
	dir := filepath.Dir(os.Args[0])
	cfgBytes, err := os.ReadFile(filepath.Join(dir, "double.json"))
	if err != nil {
		return 255
	}
	var cfg cliDoubleConfig
	if err := json.Unmarshal(cfgBytes, &cfg); err != nil {
		return 255
	}

	rec := cliInvocation{Tool: role, Args: args}
	for i := 0; i < len(args); i++ {
		if args[i] == "-F" && i+1 < len(args) {
			cfgFile := args[i+1]
			if cfgFile != "" && cfgFile != "/dev/null" {
				if rawCfg, rErr := os.ReadFile(cfgFile); rErr == nil {
					rec.SSHConfigText = string(rawCfg)
				}
			}
			i++
		}
	}
	if f, err := os.OpenFile(filepath.Join(dir, "invocations.jsonl"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
		if b, mErr := json.Marshal(rec); mErr == nil {
			_, _ = f.Write(append(b, '\n'))
		}
		_ = f.Close()
	}

	switch role {
	case "ssh":
		return runDoubleSSH(args, cfg)
	case "sftp":
		return runDoubleSFTP(args, cfg)
	case "ssh-keyscan":
		return runDoubleKeyscan(args, cfg)
	case "terraform":
		if cfg.TerraformOutputJSON != "" {
			_, _ = os.Stdout.WriteString(cfg.TerraformOutputJSON)
			return 0
		}
		_, _ = os.Stderr.WriteString("terraform state unavailable")
		return 1
	case "knife":
		if cfg.KnifeStatusJSON != "" {
			_, _ = os.Stdout.WriteString(cfg.KnifeStatusJSON)
			return 0
		}
		return 1
	case "aws":
		if cfg.AWSStacksJSON != "" {
			_, _ = os.Stdout.WriteString(cfg.AWSStacksJSON)
			return 0
		}
		return 1
	default:
		return 255
	}
}

// runDoubleSSH simulates OpenSSH client execution, strict known_hosts checks,
// ProxyJump target key capture, and askpass verification.
//
// # Parameters
//
//   - args: Arguments passed to ssh.
//   - cfg: Fake binary behavior configuration.
//
// # Returns
//
// Simulated ssh exit code.
//
// # Example
//
//	go test -race ./cmd/fleet
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/main_test.go:131 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func runDoubleSSH(args []string, cfg cliDoubleConfig) int {
	var sshConfigPath, userKH string
	for i := 0; i < len(args); i++ {
		if args[i] == "-F" && i+1 < len(args) {
			sshConfigPath = args[i+1]
			i++
		} else if args[i] == "-o" && i+1 < len(args) {
			opt := args[i+1]
			i++
			if val, ok := strings.CutPrefix(opt, "UserKnownHostsFile="); ok {
				userKH = val
			}
		}
	}

	if sshConfigPath != "" && sshConfigPath != "/dev/null" {
		cfgRaw, err := os.ReadFile(sshConfigPath)
		if err != nil {
			return 255
		}
		cfgText := string(cfgRaw)
		if strings.Contains(cfgText, "StrictHostKeyChecking accept-new") {
			for _, line := range strings.Split(cfgText, "\n") {
				if val, ok := strings.CutPrefix(strings.TrimSpace(line), "UserKnownHostsFile "); ok {
					if strings.Contains(val, "target_known_hosts") && cfg.TargetAcceptNewLine != "" {
						_ = os.WriteFile(val, []byte(cfg.TargetAcceptNewLine+"\n"), 0o600)
						return 0
					}
				}
			}
		}
	}

	if userKH != "" && cfg.TargetKnownHostsLine != "" {
		khRaw, err := os.ReadFile(userKH)
		if err != nil || !strings.Contains(string(khRaw), cfg.TargetKnownHostsLine) {
			_, _ = os.Stderr.WriteString("REMOTE HOST IDENTIFICATION HAS CHANGED!")
			return 255
		}
	}

	if askBin := os.Getenv("SSH_ASKPASS"); askBin != "" {
		out, err := os.ReadFile(os.Getenv("FLEET_ASKPASS_FILE"))
		if err != nil || strings.TrimSpace(string(out)) != cfg.ExpectedPassphrase {
			_, _ = os.Stderr.WriteString("bad passphrase")
			return 255
		}
	}

	sep := slices.Index(args, "--")
	if sep < 0 || sep+2 >= len(args) {
		return 255
	}
	remoteCmd := args[sep+2]
	switch {
	case remoteCmd == ":":
		return 0
	case strings.Contains(remoteCmd, "sudo date"):
		_, _ = os.Stdout.WriteString("Sun Dec 20 00:00:00 UTC 2026\n")
		return 0
	case strings.Contains(remoteCmd, "stream-test"):
		_, _ = os.Stdout.WriteString("out-1\nout-2\n")
		_, _ = os.Stderr.WriteString("err-1\n")
		return 0
	case strings.Contains(remoteCmd, "fail-cmd"):
		_, _ = os.Stderr.WriteString("denied\n")
		return 1
	default:
		_, _ = os.Stdout.WriteString("ran:" + remoteCmd + "\n")
		return 0
	}
}

// runDoubleSFTP simulates SFTP batch transfers against cfg.SFTPRootDir.
//
// # Parameters
//
//   - args: Arguments passed to sftp.
//   - cfg: Fake binary behavior configuration.
//
// # Returns
//
// Simulated sftp exit code.
//
// # Example
//
//	go test -race ./cmd/fleet
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/main_test.go:133 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func runDoubleSFTP(args []string, cfg cliDoubleConfig) int {
	stdinBytes, err := io.ReadAll(os.Stdin)
	if err != nil {
		return 255
	}
	for _, line := range strings.Split(string(stdinBytes), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		toks := splitDoubleArgs(line)
		if len(toks) == 0 {
			continue
		}
		switch toks[0] {
		case "put":
			data, err := os.ReadFile(toks[1])
			if err != nil {
				return 1
			}
			dst := filepath.Join(cfg.SFTPRootDir, strings.TrimPrefix(toks[2], "/"))
			_ = os.MkdirAll(filepath.Dir(dst), 0o700)
			if err := os.WriteFile(dst, data, 0o600); err != nil {
				return 1
			}
		case "chmod":
		case "get":
			src := filepath.Join(cfg.SFTPRootDir, strings.TrimPrefix(toks[1], "/"))
			data, err := os.ReadFile(src)
			if err != nil {
				return 1
			}
			if err := os.WriteFile(toks[2], data, 0o600); err != nil {
				return 1
			}
		case "rename":
			src := filepath.Join(cfg.SFTPRootDir, strings.TrimPrefix(toks[1], "/"))
			dst := filepath.Join(cfg.SFTPRootDir, strings.TrimPrefix(toks[2], "/"))
			_ = os.MkdirAll(filepath.Dir(dst), 0o700)
			if err := os.Rename(src, dst); err != nil {
				return 1
			}
		case "rm":
			_ = os.Remove(filepath.Join(cfg.SFTPRootDir, strings.TrimPrefix(toks[1], "/")))
		}
	}
	_ = args
	return 0
}

// runDoubleKeyscan simulates ssh-keyscan host-key responses.
//
// # Parameters
//
//   - args: Arguments passed to ssh-keyscan.
//   - cfg: Fake binary behavior configuration.
//
// # Returns
//
// Simulated ssh-keyscan exit code.
//
// # Example
//
//	go test -race ./cmd/fleet
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/main_test.go:135 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func runDoubleKeyscan(args []string, cfg cliDoubleConfig) int {
	if cfg.KeyscanExitCode != 0 {
		return cfg.KeyscanExitCode
	}
	port := "22"
	for i := 0; i < len(args); i++ {
		if args[i] == "-p" && i+1 < len(args) {
			port = args[i+1]
			i++
		}
	}
	host := args[len(args)-1]
	if line, ok := cfg.KeyscanResponses[host+":"+port]; ok {
		_, _ = os.Stdout.WriteString(line + "\n")
		return 0
	}
	if line, ok := cfg.KeyscanResponses[host]; ok {
		_, _ = os.Stdout.WriteString(line + "\n")
		return 0
	}
	return 1
}

// splitDoubleArgs parses double-quoted SFTP batch tokens inside the fake sftp
// test double.
//
// # Parameters
//
//   - line: Single SFTP batch command line.
//
// # Returns
//
// Tokenized argument slice.
//
// # Example
//
//	toks := splitDoubleArgs(`put "/tmp/a" "/tmp/b"`)
//	_ = toks
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/main_test.go:288 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func splitDoubleArgs(line string) []string {
	var out []string
	var cur strings.Builder
	inQuote := false
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if inQuote {
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inQuote = false
				continue
			}
			cur.WriteByte(c)
			continue
		}
		if c == '"' {
			inQuote = true
			continue
		}
		if c == ' ' || c == '\t' {
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

// setupCLIDoubles installs fake ssh/sftp/ssh-keyscan/terraform/knife/aws
// binaries into a temporary directory and overrides PATH sequentially via
// t.Setenv.
//
// # Parameters
//
//   - t: Testing handle (must not be run with t.Parallel).
//   - cfg: Behavior configuration serialized into double.json.
//
// # Returns
//
// Path to the binary directory containing invocations.jsonl.
//
// # Example
//
//	binDir := setupCLIDoubles(t, cliDoubleConfig{})
//	_ = binDir
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/main_test.go:946 (direct call)
//   - cmd/fleet/main_test.go:1008 (direct call)
//   - cmd/fleet/main_test.go:1055 (direct call)
//   - cmd/fleet/main_test.go:1124 (direct call)
//   - cmd/fleet/main_test.go:1289 (direct call)
//   - cmd/fleet/main_test.go:1383 (direct call)
//   - cmd/fleet/main_test.go:1463 (direct call)
//   - cmd/fleet/main_test.go:1546 (direct call)
//   - cmd/fleet/regression_test.go:38 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func setupCLIDoubles(t *testing.T, cfg cliDoubleConfig) string {
	t.Helper()
	binDir := t.TempDir()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal double config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "double.json"), raw, 0o600); err != nil {
		t.Fatalf("write double.json: %v", err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	exeBytes, err := os.ReadFile(exe)
	if err != nil {
		t.Fatalf("read test executable: %v", err)
	}
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	for _, name := range []string{"ssh", "sftp", "ssh-keyscan", "terraform", "knife", "aws"} {
		dst := filepath.Join(binDir, name+suffix)
		if err := os.Symlink(exe, dst); err != nil {
			if wErr := os.WriteFile(dst, exeBytes, 0o700); wErr != nil {
				t.Fatalf("install fake %s: %v", name, wErr)
			}
		}
	}
	t.Setenv("PATH", binDir)
	return binDir
}

// setTestHome configures HOME (and USERPROFILE on Windows) to an isolated
// directory via t.Setenv.
//
// # Parameters
//
//   - t: Testing handle.
//   - home: Temporary home directory path.
//
// # Returns
//
// None.
//
// # Example
//
//	setTestHome(t, t.TempDir())
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/main_test.go:818 (direct call)
//   - cmd/fleet/main_test.go:933 (direct call)
//   - cmd/fleet/main_test.go:1046 (direct call)
//   - cmd/fleet/main_test.go:1112 (direct call)
//   - cmd/fleet/main_test.go:1278 (direct call)
//   - cmd/fleet/main_test.go:1455 (direct call)
//   - cmd/fleet/main_test.go:1537 (direct call)
//   - cmd/fleet/regression_test.go:30 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func setTestHome(t *testing.T, home string) {
	t.Helper()
	t.Setenv("HOME", home)
	if runtime.GOOS == "windows" {
		t.Setenv("USERPROFILE", home)
	}
}

// makeEd25519KnownHostsEntry generates a valid OpenSSH ed25519 known_hosts line
// and its matching "SHA256:..." fingerprint using Go stdlib crypto only.
//
// # Parameters
//
//   - t: Testing handle.
//   - host: Target hostname or IP literal.
//   - port: TCP port (22 omits bracket/port notation).
//
// # Returns
//
// Normalized known_hosts line and "SHA256:..." fingerprint string.
//
// # Example
//
//	line, fp := makeEd25519KnownHostsEntry(t, "127.0.0.1", 2201)
//	_, _ = line, fp
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/main_test.go:943 (direct call)
//   - cmd/fleet/main_test.go:944 (direct call)
//   - cmd/fleet/main_test.go:1052 (direct call)
//   - cmd/fleet/main_test.go:1117 (direct call)
//   - cmd/fleet/main_test.go:1283 (direct call)
//   - cmd/fleet/main_test.go:1460 (direct call)
//   - cmd/fleet/main_test.go:1544 (direct call)
//   - cmd/fleet/regression_test.go:35 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func makeEd25519KnownHostsEntry(t *testing.T, host string, port uint16) (string, string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	const keyType = "ssh-ed25519"
	var wire []byte
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(keyType)))
	wire = append(wire, lenBuf[:]...)
	wire = append(wire, keyType...)
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(pub)))
	wire = append(wire, lenBuf[:]...)
	wire = append(wire, pub...)

	b64 := base64.StdEncoding.EncodeToString(wire)
	sum := sha256.Sum256(wire)
	fp := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])

	normHost := host
	if port != 0 && port != inventory.DefaultSSHPort {
		normHost = "[" + host + "]:" + strconvPort(port)
	}
	return normHost + " " + keyType + " " + b64, fp
}

// strconvPort formats a uint16 TCP port without importing strconv in callers.
//
// # Parameters
//
//   - port: TCP port number.
//
// # Returns
//
// Decimal string representation of port.
//
// # Example
//
//	_ = strconvPort(2201) // "2201"
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/main_test.go:598 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func strconvPort(port uint16) string {
	digits := make([]byte, 0, 5)
	v := int(port)
	if v == 0 {
		return "0"
	}
	for v > 0 {
		digits = append([]byte{byte('0' + v%10)}, digits...)
		v /= 10
	}
	return string(digits)
}

// writeTestRestrictedFile creates a 0600 regular file inside t.TempDir() or
// a caller-specified path.
//
// # Parameters
//
//   - t: Testing handle.
//   - path: Target file path.
//   - content: Raw file contents.
//
// # Returns
//
// None. Fails t on error.
//
// # Example
//
//	writeTestRestrictedFile(t, filepath.Join(t.TempDir(), "id_ed25519"), "dummy-key\n")
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/main_test.go:941 (direct call)
//   - cmd/fleet/main_test.go:1050 (direct call)
//   - cmd/fleet/main_test.go:1053 (direct call)
//   - cmd/fleet/main_test.go:1115 (direct call)
//   - cmd/fleet/main_test.go:1118 (direct call)
//   - cmd/fleet/main_test.go:1122 (direct call)
//   - cmd/fleet/main_test.go:1130 (direct call)
//   - cmd/fleet/main_test.go:1133 (direct call)
//   - cmd/fleet/main_test.go:1136 (direct call)
//   - cmd/fleet/main_test.go:1139 (direct call)
//   - cmd/fleet/main_test.go:1164 (direct call)
//   - cmd/fleet/main_test.go:1281 (direct call)
//   - cmd/fleet/main_test.go:1284 (direct call)
//   - cmd/fleet/main_test.go:1286 (direct call)
//   - cmd/fleet/main_test.go:1458 (direct call)
//   - cmd/fleet/main_test.go:1461 (direct call)
//   - cmd/fleet/main_test.go:1468 (direct call)
//   - cmd/fleet/main_test.go:1540 (direct call)
//   - cmd/fleet/main_test.go:1542 (direct call)
//   - cmd/fleet/regression_test.go:33 (direct call)
//   - cmd/fleet/regression_test.go:36 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func writeTestRestrictedFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("MkdirAll %s: %v", path, err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("WriteFile %s: %v", path, err)
	}
}

// TestFleetCLI_DisclosureAndDryRun exercises --help, version, inventory/list,
// run/exec --dry-run, and error paths with a sentinel env secret configured to
// prove zero credential leakage and clean root copy.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestFleetCLI_DisclosureAndDryRun$' ./cmd/fleet
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestFleetCLI_DisclosureAndDryRun(t *testing.T) {
	const sentinel = "SENTINEL-fleet-cli-no-leak-9876"
	t.Setenv("FLEET_GITLAB_TOKEN", sentinel)
	t.Setenv("FLEET_SSH_PASSPHRASE", sentinel)

	var out, errBuf bytes.Buffer

	if code := run(t.Context(), nil, nil, &out, &errBuf); code != 2 {
		t.Fatalf("run(empty) = %d, want 2", code)
	}
	if code := run(t.Context(), []string{"unknown-sub"}, nil, &out, &errBuf); code != 2 {
		t.Fatalf("run(unknown-sub) = %d, want 2", code)
	}

	out.Reset()
	errBuf.Reset()
	if code := run(t.Context(), []string{"--help"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("run(--help) = %d, want 0", code)
	}
	helpText := out.String() + errBuf.String()
	assertNoSentinel(t, "root --help", helpText, sentinel)
	for _, banned := range []string{"allowlisted", "1 2 3 5 8 hosts"} {
		if strings.Contains(strings.ToLower(helpText), banned) {
			t.Fatalf("root --help leaked internal jargon %q", banned)
		}
	}

	for _, helpCmd := range [][]string{
		{"init", "--help"},
		{"trust", "--help"},
		{"run", "--help"},
		{"exec", "--help"},
		{"ping", "--help"},
		{"copy", "--help"},
		{"list", "--help"},
		{"profiles", "--help"},
		{"terraform", "--help"},
	} {
		out.Reset()
		errBuf.Reset()
		if code := run(t.Context(), helpCmd, nil, &out, &errBuf); code != 0 {
			t.Fatalf("run(%v) = %d, want 0", helpCmd, code)
		}
		assertNoSentinel(t, strings.Join(helpCmd, " "), out.String()+errBuf.String(), sentinel)
	}

	out.Reset()
	errBuf.Reset()
	if code := run(t.Context(), []string{"version"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("run(version) = %d, want 0", code)
	}
	if !strings.Contains(out.String(), "fleet ") {
		t.Errorf("version output = %q", out.String())
	}
	assertNoSentinel(t, "version", out.String()+errBuf.String(), sentinel)

	out.Reset()
	errBuf.Reset()
	if code := run(t.Context(), []string{"inventory", "--hosts", "127.0.0.1:2201,127.0.0.1:2202", "--user", "fleetop", "--format", "json"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("run(inventory) = %d, stderr=%s", code, errBuf.String())
	}
	assertNoSentinel(t, "inventory", out.String()+errBuf.String(), sentinel)
	var flDTO reporting.FleetDTO
	if err := json.Unmarshal(out.Bytes(), &flDTO); err != nil || flDTO.Count != 2 {
		t.Fatalf("inventory JSON invalid: err=%v dto=%+v", err, flDTO)
	}

	out.Reset()
	errBuf.Reset()
	if code := run(t.Context(), []string{"exec", "--hosts", "127.0.0.1:2201,127.0.0.1:2202", "--user", "fleetop", "--dry-run", "--format", "json", "--cmd", "sudo date"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("run(exec --dry-run) = %d, stderr=%s", code, errBuf.String())
	}
	assertNoSentinel(t, "exec --dry-run", out.String()+errBuf.String(), sentinel)
	var runDTO reporting.RunDTO
	if err := json.Unmarshal(out.Bytes(), &runDTO); err != nil || runDTO.Summary.DryRun != 2 {
		t.Fatalf("exec dry-run JSON invalid: err=%v dto=%+v", err, runDTO)
	}

	// Missing known_hosts must fail closed without leaking any env sentinel.
	out.Reset()
	errBuf.Reset()
	if code := run(t.Context(), []string{"ping", "--hosts", "127.0.0.1:2201", "--known-hosts", ""}, nil, &out, &errBuf); code != 2 {
		t.Fatalf("run(ping missing known-hosts) = %d, want 2", code)
	}
	assertNoSentinel(t, "ping fail-closed error", out.String()+errBuf.String(), sentinel)
}

// TestFleetCLI_InitAndProfiles tests `fleet init` and `fleet profiles`,
// including 0600 permissions, zero-comment output, --force handling, and invalid
// profile slug or flag rejection.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestFleetCLI_InitAndProfiles$' ./cmd/fleet
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestFleetCLI_InitAndProfiles(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)

	var out, errBuf bytes.Buffer

	// Empty profiles directory yields JSON [] and friendly text.
	if code := run(t.Context(), []string{"profiles", "--format", "json"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("profiles empty = %d, stderr=%s", code, errBuf.String())
	}
	if strings.TrimSpace(out.String()) != "[]" {
		t.Fatalf("empty profiles json = %q, want []", out.String())
	}

	// Reject path traversal profile names with exit 2.
	for _, bad := range [][]string{
		{"init", "../evil", "--hosts", "127.0.0.1"},
		{"init", "bad", "--tags", "broken"},
		{"init", "bad", "--port", "70000"},
		{"init", "bad", "--key", "~other/.ssh/id_ed25519"},
	} {
		out.Reset()
		errBuf.Reset()
		if code := run(t.Context(), bad, nil, &out, &errBuf); code != 2 {
			t.Fatalf("run(%v) = %d, want 2", bad, code)
		}
	}

	out.Reset()
	errBuf.Reset()
	code := run(t.Context(), []string{
		"init", "staging",
		"--user", "fleetop",
		"--port", "2201",
		"--key", "~/.ssh/id_ed25519",
		"--known-hosts", "~/.ssh/known_hosts",
		"--jump", "fleetop@127.0.0.1:2209",
		"--hosts", "127.0.0.1:2201,127.0.0.1:2202",
		"--groups", "web,blue",
		"--tags", "env=staging,tier=app",
	}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("init staging = %d, stderr=%s", code, errBuf.String())
	}

	profPath := filepath.Join(home, ".ssh", ".fleet.staging")
	raw, err := os.ReadFile(profPath)
	if err != nil {
		t.Fatalf("read profile: %v", err)
	}
	if strings.Contains(string(raw), "#") {
		t.Fatalf("profile YAML must contain zero comments, got:\n%s", string(raw))
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(profPath)
		if err != nil {
			t.Fatalf("stat profile: %v", err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("profile mode = %#o, want 0600", fi.Mode().Perm())
		}
	}

	// Re-init without --force fails with exit 1; with --force succeeds.
	out.Reset()
	errBuf.Reset()
	if code := run(t.Context(), []string{"init", "staging", "--hosts", "127.0.0.1:2203"}, nil, &out, &errBuf); code != 1 {
		t.Fatalf("init duplicate without --force = %d, want 1", code)
	}
	out.Reset()
	errBuf.Reset()
	if code := run(t.Context(), []string{"init", "staging", "--force", "--user", "fleetop", "--hosts", "127.0.0.1:2203"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("init --force = %d, stderr=%s", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run(t.Context(), []string{"profiles", "--format", "json"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("profiles json = %d, stderr=%s", code, errBuf.String())
	}
	var summaries []profileSummaryDTO
	if err := json.Unmarshal(out.Bytes(), &summaries); err != nil || len(summaries) != 1 || summaries[0].Name != "staging" || summaries[0].HostCount != 1 {
		t.Fatalf("profiles JSON = %s (err=%v)", out.String(), err)
	}

	out.Reset()
	errBuf.Reset()
	if code := run(t.Context(), []string{"list", "@staging", "--format", "json"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("list @staging = %d, stderr=%s", code, errBuf.String())
	}
	var flDTO reporting.FleetDTO
	if err := json.Unmarshal(out.Bytes(), &flDTO); err != nil || flDTO.Count != 1 || flDTO.Hosts[0].Address != "127.0.0.1:2203" {
		t.Fatalf("list @staging DTO = %+v (err=%v)", flDTO, err)
	}
}

// TestFleetCLI_TrustPinConflictAndPreservation tests `fleet trust` across
// --pin verification, interactive confirmation vs --yes, hashed |1|... and
// @revoked/comment preservation, deduplication, and conflicting-key rejection.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestFleetCLI_TrustPinConflictAndPreservation$' ./cmd/fleet
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestFleetCLI_TrustPinConflictAndPreservation(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)

	khPath := filepath.Join(home, ".ssh", "known_hosts")
	seedContent := strings.Join([]string{
		"# preserved operator comment",
		"|1|c2FsdDE=|aGFzaDE= ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockHashedEntry1234567890",
		"@revoked [127.0.0.1]:2299 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockRevokedEntry123456789",
	}, "\n") + "\n"
	writeTestRestrictedFile(t, khPath, seedContent)

	hostLine1, fp1 := makeEd25519KnownHostsEntry(t, "127.0.0.1", 2201)
	hostLine2, _ := makeEd25519KnownHostsEntry(t, "127.0.0.1", 2201)

	setupCLIDoubles(t, cliDoubleConfig{
		KeyscanResponses: map[string]string{
			"127.0.0.1:2201": hostLine1,
		},
	})

	var out, errBuf bytes.Buffer

	// Wrong --pin fails closed (exit 1) without modifying known_hosts.
	code := run(t.Context(), []string{"trust", "--hosts", "127.0.0.1:2201", "--pin", "sha256:WRONGPIN", "--yes"}, nil, &out, &errBuf)
	if code != 1 {
		t.Fatalf("trust wrong pin = %d, want 1 (stderr=%s)", code, errBuf.String())
	}

	// Interactive "n" aborts without modifying known_hosts.
	lowerPin := "sha256:" + strings.TrimPrefix(fp1, "SHA256:")
	out.Reset()
	errBuf.Reset()
	code = run(t.Context(), []string{"trust", "--hosts", "127.0.0.1:2201", "--pin", lowerPin}, strings.NewReader("n\n"), &out, &errBuf)
	if code != 1 {
		t.Fatalf("trust declined = %d, want 1", code)
	}
	if !strings.Contains(out.String(), fp1) {
		t.Fatalf("expected fingerprint %s in stdout, got %q", fp1, out.String())
	}

	// Interactive "y" writes entry while preserving hashed/comment/@revoked lines.
	out.Reset()
	errBuf.Reset()
	code = run(t.Context(), []string{"trust", "--hosts", "127.0.0.1:2201", "--pin", lowerPin}, strings.NewReader("y\n"), &out, &errBuf)
	if code != 0 {
		t.Fatalf("trust confirmed = %d, stderr=%s", code, errBuf.String())
	}

	afterRaw, err := os.ReadFile(khPath)
	if err != nil {
		t.Fatalf("read known_hosts: %v", err)
	}
	afterText := string(afterRaw)
	for _, want := range []string{
		"# preserved operator comment",
		"|1|c2FsdDE=|aGFzaDE=",
		"@revoked [127.0.0.1]:2299",
		hostLine1,
	} {
		if !strings.Contains(afterText, want) {
			t.Fatalf("known_hosts missing %q:\n%s", want, afterText)
		}
	}

	// Second trust with same key deduplicates cleanly.
	out.Reset()
	errBuf.Reset()
	if code := run(t.Context(), []string{"trust", "--hosts", "127.0.0.1:2201", "--yes"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("trust idempotent = %d, stderr=%s", code, errBuf.String())
	}
	afterDedupe, _ := os.ReadFile(khPath)
	if strings.Count(string(afterDedupe), hostLine1) != 1 {
		t.Fatalf("duplicate known_hosts entry written:\n%s", string(afterDedupe))
	}

	// Conflicting key for same normalized host & key type fails closed (exit 1).
	setupCLIDoubles(t, cliDoubleConfig{
		KeyscanResponses: map[string]string{
			"127.0.0.1:2201": hostLine2,
		},
	})
	out.Reset()
	errBuf.Reset()
	if code := run(t.Context(), []string{"trust", "--hosts", "127.0.0.1:2201", "--yes"}, nil, &out, &errBuf); code != 1 {
		t.Fatalf("trust conflicting key = %d, want 1", code)
	}
	afterConflict, _ := os.ReadFile(khPath)
	if string(afterConflict) != string(afterDedupe) {
		t.Fatalf("known_hosts modified on conflict")
	}
}

// TestFleetCLI_InventoryFirstKnownHostsPrecedence verifies that omitted
// --known-hosts skips ~/.ssh/known_hosts when every resolved host already
// carries KnownHostsPath, while failing closed with exit 2 when a host lacks
// KnownHostsPath and ~/.ssh/known_hosts is missing.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestFleetCLI_InventoryFirstKnownHostsPrecedence$' ./cmd/fleet
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestFleetCLI_InventoryFirstKnownHostsPrecedence(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	// Deliberately do NOT create home/.ssh/known_hosts.

	keyPath := filepath.Join(home, ".ssh", "id_ed25519")
	writeTestRestrictedFile(t, keyPath, "test-private-key\n")
	customKH := filepath.Join(t.TempDir(), "custom_known_hosts")
	khLine, _ := makeEd25519KnownHostsEntry(t, "127.0.0.1", 2201)
	writeTestRestrictedFile(t, customKH, khLine+"\n")

	setupCLIDoubles(t, cliDoubleConfig{
		TargetKnownHostsLine: khLine,
	})

	if err := inventory.WriteProfileToPath(inventory.Profile{
		Name:       "customkh",
		User:       "fleetop",
		KeyFile:    "~/.ssh/id_ed25519",
		KnownHosts: customKH,
		Hosts:      []string{"127.0.0.1:2201"},
	}, filepath.Join(home, ".ssh", ".fleet.customkh")); err != nil {
		t.Fatalf("WriteProfileToPath: %v", err)
	}

	var out, errBuf bytes.Buffer

	// Profile carries KnownHostsPath on every host -> succeeds without ~/.ssh/known_hosts.
	if code := run(t.Context(), []string{"ping", "@customkh", "--format", "json"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("ping @customkh without ~/.ssh/known_hosts = %d, stderr=%s", code, errBuf.String())
	}

	// Inline --hosts lacks KnownHostsPath and ~/.ssh/known_hosts does not exist -> exit 2.
	out.Reset()
	errBuf.Reset()
	if code := run(t.Context(), []string{"ping", "--hosts", "127.0.0.1:2201", "--user", "fleetop", "--key-file", "~/.ssh/id_ed25519"}, nil, &out, &errBuf); code != 2 {
		t.Fatalf("ping --hosts missing ~/.ssh/known_hosts = %d, want 2 (stderr=%s)", code, errBuf.String())
	}

	// Explicit --known-hosts "" always fails closed with exit 2 even on @customkh.
	out.Reset()
	errBuf.Reset()
	if code := run(t.Context(), []string{"ping", "@customkh", "--known-hosts", ""}, nil, &out, &errBuf); code != 2 {
		t.Fatalf("ping @customkh --known-hosts '' = %d, want 2", code)
	}
}

// TestFleetCLI_RunScriptStreamAuditVerbose tests `fleet run` and `exec`,
// --script vs --cmd mutual exclusivity, 16 KiB script limit, --policy
// enforcement, --stream, --verbose redacted traces, and --audit-log 0600 JSONL.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestFleetCLI_RunScriptStreamAuditVerbose$' ./cmd/fleet
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestFleetCLI_RunScriptStreamAuditVerbose(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)

	keyPath := filepath.Join(home, ".ssh", "id_ed25519")
	writeTestRestrictedFile(t, keyPath, "test-private-key\n")
	khPath := filepath.Join(home, ".ssh", "known_hosts")
	khLine, _ := makeEd25519KnownHostsEntry(t, "127.0.0.1", 2201)
	writeTestRestrictedFile(t, khPath, khLine+"\n")

	const fixturePhrase = "fixture-" + "phrase-xyz"
	passFile := filepath.Join(home, ".ssh", "pass.txt")
	writeTestRestrictedFile(t, passFile, fixturePhrase+"\n")

	setupCLIDoubles(t, cliDoubleConfig{
		TargetKnownHostsLine: khLine,
		ExpectedPassphrase:   fixturePhrase,
	})

	scriptPath := filepath.Join(home, "check.sh")
	writeTestRestrictedFile(t, scriptPath, "sudo date\n")

	oversizedPath := filepath.Join(home, "huge.sh")
	writeTestRestrictedFile(t, oversizedPath, strings.Repeat("a", (16<<10)+5))

	emptyPath := filepath.Join(home, "empty.sh")
	writeTestRestrictedFile(t, emptyPath, "   \n")

	policyPath := filepath.Join(home, "policy.yaml")
	writeTestRestrictedFile(t, policyPath, "allow_patterns:\n  - \"^sudo date$\"\n")

	var out, errBuf bytes.Buffer

	// Mutually exclusive --script and --cmd / trailing args -> exit 2.
	if code := run(t.Context(), []string{"run", "--hosts", "127.0.0.1:2201", "--cmd", "date", "--script", scriptPath}, nil, &out, &errBuf); code != 2 {
		t.Fatalf("run --cmd + --script = %d, want 2", code)
	}
	out.Reset()
	errBuf.Reset()
	if code := run(t.Context(), []string{"run", "--hosts", "127.0.0.1:2201", "--script", scriptPath, "date"}, nil, &out, &errBuf); code != 2 {
		t.Fatalf("run --script + args = %d, want 2", code)
	}

	// Oversized, empty, and non-regular (dir) scripts -> exit 2.
	for _, bad := range []string{oversizedPath, emptyPath, home} {
		out.Reset()
		errBuf.Reset()
		if code := run(t.Context(), []string{"run", "--hosts", "127.0.0.1:2201", "--script", bad}, nil, &out, &errBuf); code != 2 {
			t.Fatalf("run --script %q = %d, want 2", bad, code)
		}
	}

	// Denied script rejected by policy -> exit 1.
	deniedScript := filepath.Join(home, "denied.sh")
	writeTestRestrictedFile(t, deniedScript, "id\n")
	out.Reset()
	errBuf.Reset()
	if code := run(t.Context(), []string{"run", "--hosts", "127.0.0.1:2201", "--policy", "~/policy.yaml", "--script", "~/denied.sh"}, nil, &out, &errBuf); code != 1 {
		t.Fatalf("run denied script = %d, want 1", code)
	}

	// Symlink audit log must be rejected with exit 2.
	if runtime.GOOS != "windows" {
		symAudit := filepath.Join(home, "audit-link.jsonl")
		if err := os.Symlink(filepath.Join(home, "target.jsonl"), symAudit); err == nil {
			out.Reset()
			errBuf.Reset()
			if code := run(t.Context(), []string{"run", "--hosts", "127.0.0.1:2201", "--audit-log", symAudit, "sudo date"}, nil, &out, &errBuf); code != 2 {
				t.Fatalf("run symlink audit-log = %d, want 2", code)
			}
		}
	}

	// Live run using ~/ expansion, --script, --policy, --verbose, --audit-log, --key-passphrase-file.
	auditPath := filepath.Join(home, "audit.jsonl")
	out.Reset()
	errBuf.Reset()
	code := run(t.Context(), []string{
		"run",
		"--hosts", "127.0.0.1:2201",
		"--user", "fleetop",
		"--key-file", "~/.ssh/id_ed25519",
		"--known-hosts", "~/.ssh/known_hosts",
		"--key-passphrase-file", "~/.ssh/pass.txt",
		"--policy", "~/policy.yaml",
		"--script", "~/check.sh",
		"--audit-log", "~/audit.jsonl",
		"--verbose",
		"--no-color",
	}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("run --script live = %d, stderr=%s", code, errBuf.String())
	}
	assertNoSentinel(t, "verbose run stdout+stderr", out.String()+errBuf.String(), fixturePhrase)
	if !strings.Contains(errBuf.String(), "+ [") {
		t.Fatalf("expected verbose trace lines in stderr, got %q", errBuf.String())
	}

	// Verify 0600 JSONL audit log contents and zero secret leakage.
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(auditPath)
		if err != nil {
			t.Fatalf("stat audit.jsonl: %v", err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("audit.jsonl mode = %#o, want 0600", fi.Mode().Perm())
		}
	}
	auditRaw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit.jsonl: %v", err)
	}
	assertNoSentinel(t, "audit.jsonl", string(auditRaw), fixturePhrase)
	auditLines := strings.Split(strings.TrimSpace(string(auditRaw)), "\n")
	if len(auditLines) != 3 {
		t.Fatalf("audit.jsonl lines = %d, want 3:\n%s", len(auditLines), string(auditRaw))
	}
	var ev0 execution.DomainEvent
	if err := json.Unmarshal([]byte(auditLines[0]), &ev0); err != nil || ev0.Kind != execution.EventRunStarted {
		t.Fatalf("audit event[0] = %+v (err=%v)", ev0, err)
	}

	// Verify --stream emits incremental lines and non-zero exit returns 1.
	out.Reset()
	errBuf.Reset()
	if code := run(t.Context(), []string{
		"run", "--hosts", "127.0.0.1:2201", "--user", "fleetop",
		"--key-file", "~/.ssh/id_ed25519", "--key-passphrase-file", "~/.ssh/pass.txt",
		"--stream", "--no-color", "stream-test",
	}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("run --stream = %d, stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "[127.0.0.1:2201] out-1") || !strings.Contains(out.String(), "[127.0.0.1:2201 !] err-1") {
		t.Fatalf("stream output missing lines:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run(t.Context(), []string{
		"exec", "--hosts", "127.0.0.1:2201", "--user", "fleetop",
		"--key-file", "~/.ssh/id_ed25519", "--key-passphrase-file", "~/.ssh/pass.txt",
		"fail-cmd",
	}, nil, &out, &errBuf); code != 1 {
		t.Fatalf("exec fail-cmd = %d, want 1", code)
	}
}

// TestFleetCLI_CopySubcommand exercises `fleet copy` across --dry-run, live
// SHA-256 verified SFTP copy with ~/ local path expansion, --mode validation,
// --audit-log, and error handling.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestFleetCLI_CopySubcommand$' ./cmd/fleet
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestFleetCLI_CopySubcommand(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)

	keyPath := filepath.Join(home, ".ssh", "id_ed25519")
	writeTestRestrictedFile(t, keyPath, "test-private-key\n")
	khPath := filepath.Join(home, ".ssh", "known_hosts")
	khLine, _ := makeEd25519KnownHostsEntry(t, "127.0.0.1", 2201)
	writeTestRestrictedFile(t, khPath, khLine+"\n")
	localFile := filepath.Join(home, "payload.conf")
	writeTestRestrictedFile(t, localFile, "port=8080\n")

	sftpRoot := t.TempDir()
	setupCLIDoubles(t, cliDoubleConfig{
		TargetKnownHostsLine: khLine,
		SFTPRootDir:          sftpRoot,
	})

	var out, errBuf bytes.Buffer

	// Invalid --mode or wrong arg count -> exit 2.
	if code := run(t.Context(), []string{"copy", "--hosts", "127.0.0.1:2201", "--mode", "0999", localFile, "/etc/app.conf"}, nil, &out, &errBuf); code != 2 {
		t.Fatalf("copy invalid mode = %d, want 2", code)
	}
	out.Reset()
	errBuf.Reset()
	if code := run(t.Context(), []string{"copy", "--hosts", "127.0.0.1:2201", localFile}, nil, &out, &errBuf); code != 2 {
		t.Fatalf("copy missing remote path = %d, want 2", code)
	}

	// Dry-run copy returns exit 0 with DryRun summary.
	out.Reset()
	errBuf.Reset()
	if code := run(t.Context(), []string{"copy", "--hosts", "127.0.0.1:2201", "--dry-run", "--format", "json", "~/payload.conf", "/etc/app.conf"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("copy --dry-run = %d, stderr=%s", code, errBuf.String())
	}
	var dryDTO reporting.CopyRunDTO
	if err := json.Unmarshal(out.Bytes(), &dryDTO); err != nil || dryDTO.Summary.DryRun != 1 {
		t.Fatalf("copy dry-run DTO = %+v (err=%v)", dryDTO, err)
	}

	// Live copy with ~/ local path, --mode 0600, --audit-log, --jump, --verbose.
	out.Reset()
	errBuf.Reset()
	code := run(t.Context(), []string{
		"copy",
		"--hosts", "127.0.0.1:2201",
		"--user", "fleetop",
		"--key-file", "~/.ssh/id_ed25519",
		"--mode", "0600",
		"--audit-log", "~/copy-audit.jsonl",
		"--verbose",
		"--format", "json",
		"~/payload.conf", "/tmp/app.conf",
	}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("copy live = %d, stderr=%s", code, errBuf.String())
	}
	var copyDTO reporting.CopyRunDTO
	if err := json.Unmarshal(out.Bytes(), &copyDTO); err != nil || copyDTO.Summary.Succeeded != 1 || copyDTO.Mode != "0600" {
		t.Fatalf("copy live DTO = %s (err=%v)", out.String(), err)
	}
	copiedBytes, err := os.ReadFile(filepath.Join(sftpRoot, "tmp", "app.conf"))
	if err != nil || string(copiedBytes) != "port=8080\n" {
		t.Fatalf("copied file mismatch: err=%v content=%q", err, string(copiedBytes))
	}
}

// TestFleetCLI_DiscoveryListSubcommands exercises `fleet list`,
// `fleet terraform list`, `fleet chef list`, `fleet ansible list`, and
// `fleet cloudformation list` including --live provider hooks and missing
// binary errors.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestFleetCLI_DiscoveryListSubcommands$' ./cmd/fleet
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestFleetCLI_DiscoveryListSubcommands(t *testing.T) {
	ws := t.TempDir()

	if err := os.WriteFile(filepath.Join(ws, "main.tf"), []byte(`resource "aws_instance" "web" {
  ami = "ami-123"
}
`), 0o600); err != nil {
		t.Fatalf("write main.tf: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "hosts.ini"), []byte("[web]\napp1 ansible_host=10.0.1.10 ansible_user=fleetop\n"), 0o600); err != nil {
		t.Fatalf("write hosts.ini: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "metadata.rb"), []byte("name 'base'\n"), 0o600); err != nil {
		t.Fatalf("write metadata.rb: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "template.yaml"), []byte("AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  Web:\n    Type: AWS::EC2::Instance\n"), 0o600); err != nil {
		t.Fatalf("write template.yaml: %v", err)
	}

	setupCLIDoubles(t, cliDoubleConfig{
		TerraformOutputJSON: `{"public_ips":{"value":["10.0.2.20"]}}`,
	})

	var out, errBuf bytes.Buffer

	// Unknown provider action -> exit 2.
	if code := run(t.Context(), []string{"terraform", "apply"}, nil, &out, &errBuf); code != 2 {
		t.Fatalf("terraform apply = %d, want 2", code)
	}

	// `fleet list <dir> --format json` scans all providers.
	out.Reset()
	errBuf.Reset()
	if code := run(t.Context(), []string{"list", ws, "--format", "json"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("fleet list ws = %d, stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"ansible"`) || !strings.Contains(out.String(), `"terraform"`) {
		t.Fatalf("unexpected discovery JSON:\n%s", out.String())
	}

	// `fleet terraform list --live` invokes fake terraform binary.
	out.Reset()
	errBuf.Reset()
	if code := run(t.Context(), []string{"terraform", "list", "--live", "--format", "json", ws}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("terraform list --live = %d, stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "10.0.2.20") {
		t.Fatalf("terraform --live output missing 10.0.2.20:\n%s", out.String())
	}

	for _, sub := range [][]string{
		{"ansible", "list", "--format", "json", ws},
		{"chef", "list", "--format", "json", ws},
		{"cloudformation", "list", "--format", "json", ws},
	} {
		out.Reset()
		errBuf.Reset()
		if code := run(t.Context(), sub, nil, &out, &errBuf); code != 0 {
			t.Fatalf("run(%v) = %d, stderr=%s", sub, code, errBuf.String())
		}
	}

	// Missing binary on --live returns exit 1 cleanly.
	t.Setenv("PATH", t.TempDir())
	out.Reset()
	errBuf.Reset()
	if code := run(t.Context(), []string{"terraform", "list", "--live", ws}, nil, &out, &errBuf); code != 1 {
		t.Fatalf("terraform list --live missing binary = %d, want 1", code)
	}
}

// TestFleetCLI_ProxyJumpAndYAMLInventory verifies --jump override and --fleet
// YAML inventory execution with inventory-first known_hosts resolution.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestFleetCLI_ProxyJumpAndYAMLInventory$' ./cmd/fleet
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestFleetCLI_ProxyJumpAndYAMLInventory(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)

	keyPath := filepath.Join(home, ".ssh", "id_ed25519")
	writeTestRestrictedFile(t, keyPath, "test-private-key\n")
	khPath := filepath.Join(t.TempDir(), "fleet_kh")
	khLine, _ := makeEd25519KnownHostsEntry(t, "10.0.0.10", 22)
	writeTestRestrictedFile(t, khPath, khLine+"\n")

	binDir := setupCLIDoubles(t, cliDoubleConfig{
		TargetKnownHostsLine: khLine,
	})

	fleetYAML := filepath.Join(home, "fleet.yaml")
	writeTestRestrictedFile(t, fleetYAML, "name: demo\ndefaults:\n  user: fleetop\n  key_file: ~/.ssh/id_ed25519\n  known_hosts_file: "+khPath+"\nhosts:\n  - id: app-1\n    address: 10.0.0.10\n")

	var out, errBuf bytes.Buffer
	code := run(t.Context(), []string{
		"run", "--fleet", "~/fleet.yaml", "--jump", "fleetop@127.0.0.1:2209", "--format", "json", "sudo date",
	}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("run --fleet --jump = %d, stderr=%s", code, errBuf.String())
	}

	invRaw, err := os.ReadFile(filepath.Join(binDir, "invocations.jsonl"))
	if err != nil {
		t.Fatalf("read invocations: %v", err)
	}
	var sshRec *cliInvocation
	for _, line := range strings.Split(strings.TrimSpace(string(invRaw)), "\n") {
		if line == "" {
			continue
		}
		var rec cliInvocation
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("unmarshal invocation %q: %v", line, err)
		}
		if rec.Tool == "ssh" {
			sshRec = &rec
			break
		}
	}
	if sshRec == nil {
		t.Fatalf("expected ssh invocation in %q", string(invRaw))
	}
	if !slices.Contains(sshRec.Args, "-J") || !slices.Contains(sshRec.Args, "fleet-bastion") {
		t.Fatalf("expected -J fleet-bastion in ssh args, got %v", sshRec.Args)
	}
	for _, want := range []string{
		"Host fleet-bastion",
		"HostName 127.0.0.1",
		"Port 2209",
		"User fleetop",
		"UserKnownHostsFile",
		"StrictHostKeyChecking yes",
	} {
		if !strings.Contains(sshRec.SSHConfigText, want) {
			t.Fatalf("expected %q in ephemeral ssh_config:\n%s", want, sshRec.SSHConfigText)
		}
	}
}

// TestFleetCLI_ProfileEndToEndAndHomePathValidation tests full @profile
// lifecycle across init, trust, ping, run, and copy, as well as fail-closed
// "~other" tilde-prefix rejection on every path-accepting flag.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestFleetCLI_ProfileEndToEndAndHomePathValidation$' ./cmd/fleet
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestFleetCLI_ProfileEndToEndAndHomePathValidation(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)

	keyPath := filepath.Join(home, ".ssh", "id_ed25519")
	writeTestRestrictedFile(t, keyPath, "test-private-key\n")
	payloadPath := filepath.Join(home, "cfg.txt")
	writeTestRestrictedFile(t, payloadPath, "hello=world\n")

	khLine, _ := makeEd25519KnownHostsEntry(t, "127.0.0.1", 2201)
	sftpRoot := t.TempDir()
	setupCLIDoubles(t, cliDoubleConfig{
		TargetKnownHostsLine: khLine,
		SFTPRootDir:          sftpRoot,
		KeyscanResponses: map[string]string{
			"127.0.0.1:2201": khLine,
		},
	})

	var out, errBuf bytes.Buffer
	if code := run(t.Context(), []string{
		"init", "prod", "--user", "fleetop", "--key", "~/.ssh/id_ed25519", "--hosts", "127.0.0.1:2201",
	}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("init prod = %d, stderr=%s", code, errBuf.String())
	}

	for _, step := range [][]string{
		{"trust", "@prod", "--yes"},
		{"ping", "@prod", "--format", "json"},
		{"run", "@prod", "--verbose", "sudo date"},
		{"copy", "@prod", "~/cfg.txt", "/tmp/cfg.txt", "--format", "json"},
	} {
		out.Reset()
		errBuf.Reset()
		if code := run(t.Context(), step, nil, &out, &errBuf); code != 0 {
			t.Fatalf("step %v = %d, stderr=%s", step, code, errBuf.String())
		}
	}

	// Unsupported ~otheruser paths must fail closed with exit 2 on every path flag.
	badCases := [][]string{
		{"run", "--hosts", "127.0.0.1:2201", "--key-file", "~other/k", "date"},
		{"run", "--hosts", "127.0.0.1:2201", "--known-hosts", "~other/kh", "date"},
		{"run", "--hosts", "127.0.0.1:2201", "--key-passphrase-file", "~other/p", "date"},
		{"run", "--hosts", "127.0.0.1:2201", "--script", "~other/s.sh"},
		{"run", "--hosts", "127.0.0.1:2201", "--audit-log", "~other/a.jsonl", "date"},
		{"run", "--hosts", "127.0.0.1:2201", "--policy", "~other/pol.yaml", "date"},
		{"run", "--fleet", "~other/fleet.yaml", "date"},
		{"run", "--tf-dir", "~other/tf", "--gitlab-token-file", "~other/tok", "date"},
		{"copy", "--hosts", "127.0.0.1:2201", "~other/local.txt", "/tmp/dst"},
	}
	for _, args := range badCases {
		out.Reset()
		errBuf.Reset()
		if code := run(t.Context(), args, nil, &out, &errBuf); code != 2 {
			t.Fatalf("run(%v) = %d, want 2", args, code)
		}
	}
}

// assertNoSentinel fails t if output contains the fake secret sentinel.
//
// # Parameters
//
//   - t: Testing handle.
//   - label: Surface name for diagnostics.
//   - output: Combined stdout/stderr text captured from CLI execution.
//   - sentinel: Fake secret marker that must never appear.
//
// # Returns
//
// None. Calls t.Fatalf on leak detection.
//
// # Example
//
//	assertNoSentinel(t, "--help", text, "SENTINEL")
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/main_test.go:730 (direct call)
//   - cmd/fleet/main_test.go:753 (direct call)
//   - cmd/fleet/main_test.go:764 (direct call)
//   - cmd/fleet/main_test.go:771 (direct call)
//   - cmd/fleet/main_test.go:782 (direct call)
//   - cmd/fleet/main_test.go:794 (direct call)
//   - cmd/fleet/main_test.go:1203 (direct call)
//   - cmd/fleet/main_test.go:1222 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func assertNoSentinel(t *testing.T, label, output, sentinel string) {
	t.Helper()
	if strings.Contains(output, sentinel) {
		t.Fatalf("secret leak detected on %s surface", label)
	}
}

// TestFleetCLI_RedactSecretValuesLongestFirst verifies that trace and stream
// secret redaction applies longest-first ordering so a shorter secret that is a
// prefix of a longer secret never leaves unredacted suffix fragments behind.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -race -run '^TestFleetCLI_RedactSecretValuesLongestFirst$' ./cmd/fleet
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestFleetCLI_RedactSecretValuesLongestFirst(t *testing.T) {
	shortVal := security.NewSecret("tok-prefix")
	longVal := security.NewSecret("tok-prefix-extended-tail")

	got := redactSecretValues("hdr=tok-prefix-extended-tail", &shortVal, &longVal)
	if got != "hdr="+security.Placeholder {
		t.Fatalf("redactSecretValues() = %q, want %q", got, "hdr="+security.Placeholder)
	}

	var traceBuf, streamBuf bytes.Buffer
	traceFn := newTraceWriter(targetFlags{verbose: true}, &traceBuf, &shortVal, &longVal)
	traceFn("val=tok-prefix-extended-tail")
	if strings.TrimSpace(traceBuf.String()) != "val="+security.Placeholder {
		t.Fatalf("traceBuf = %q", traceBuf.String())
	}

	sink := newStreamLineSink(&streamBuf, &shortVal, &longVal)
	sink("node-1", "stdout", "line=tok-prefix-extended-tail")
	if strings.TrimSpace(streamBuf.String()) != "[node-1] line="+security.Placeholder {
		t.Fatalf("streamBuf = %q", streamBuf.String())
	}
}
