// Package e2e executes live end-to-end verification of the compiled `fleet`
// binary against hardened dual-profile loopback Docker SSH containers across
// fleet scales 1, 2, 3, 5, and 8, plus ProxyJump bastion tunneling, tampered
// known_hosts rejection, and true zero-capability kernel lockout. It is opt-in
// via FLEET_E2E=1 and skips visibly during offline `go test ./...` runs.
package e2e

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/andreimerlescu/fleet/internal/execution"
	"github.com/andreimerlescu/fleet/internal/reporting"
)

// TestFleetE2E_LiveContainers executes the compiled `fleet` binary against the
// active Profile A (minimal-cap) Docker Compose loopback fleet configured by
// environment variables, verifying strict known_hosts ping (wall and p95),
// scoped `sudo date` and `sudo ls /`, denial of `sudo id`, shell pipes,
// `--script`, isolated `@profile` config, `--audit-log` JSONL events, and
// SHA-256 verified `fleet copy`, then writes measured scale metrics JSON.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	make test-e2e
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestFleetE2E_LiveContainers(t *testing.T) {
	if os.Getenv("FLEET_E2E") != "1" {
		t.Skip("FLEET_E2E=1 not set: skipping live Docker container E2E test (run via make test-e2e)")
	}

	binPath := requireEnv(t, "FLEET_E2E_BIN")
	hostsCSV := requireEnv(t, "FLEET_E2E_HOSTS")
	keyFile := requireEnv(t, "FLEET_E2E_KEY")
	knownHosts := requireEnv(t, "FLEET_E2E_KNOWN_HOSTS")
	user := requireEnv(t, "FLEET_E2E_USER")
	scaleStr := requireEnv(t, "FLEET_E2E_SCALE")
	metricsOut := os.Getenv("FLEET_E2E_SCALE_OUT")
	featuresOut := os.Getenv("FLEET_E2E_FEATURES_OUT")

	expectedHosts, err := strconv.Atoi(scaleStr)
	if err != nil || expectedHosts <= 0 {
		t.Fatalf("invalid FLEET_E2E_SCALE %q: %v", scaleStr, err)
	}

	// 1. Verify fleet ping across all N containers with strict known_hosts.
	pingDTO, pingExit := runFleetJSON(t, binPath, nil,
		"ping",
		"--hosts", hostsCSV,
		"--user", user,
		"--key-file", keyFile,
		"--known-hosts", knownHosts,
		"--concurrency", scaleStr,
		"--host-timeout", "10s",
		"--format", "json",
	)
	if pingExit != 0 || pingDTO.Summary.Succeeded != expectedHosts {
		t.Fatalf("fleet ping (N=%d) exit=%d summary=%+v", expectedHosts, pingExit, pingDTO.Summary)
	}

	// 2. Verify non-root scoped `sudo date` succeeds on every host.
	dateDTO, dateExit := runFleetJSON(t, binPath, nil,
		"exec",
		"--hosts", hostsCSV,
		"--user", user,
		"--key-file", keyFile,
		"--known-hosts", knownHosts,
		"--concurrency", scaleStr,
		"--host-timeout", "10s",
		"--format", "json",
		"--cmd", "sudo date",
	)
	if dateExit != 0 || dateDTO.Summary.Succeeded != expectedHosts {
		t.Fatalf("fleet exec 'sudo date' (N=%d) exit=%d summary=%+v results=%+v", expectedHosts, dateExit, dateDTO.Summary, dateDTO.Results)
	}
	for _, r := range dateDTO.Results {
		if r.ExitCode != 0 || strings.TrimSpace(r.Stdout) == "" {
			t.Errorf("host %s sudo date returned empty/bad output: %+v", r.HostID, r)
		}
	}

	// 3. Verify non-root scoped `sudo ls /` succeeds on every host.
	lsDTO, lsExit := runFleetJSON(t, binPath, nil,
		"exec",
		"--hosts", hostsCSV,
		"--user", user,
		"--key-file", keyFile,
		"--known-hosts", knownHosts,
		"--concurrency", scaleStr,
		"--host-timeout", "10s",
		"--format", "json",
		"--cmd", "sudo ls /",
	)
	if lsExit != 0 || lsDTO.Summary.Succeeded != expectedHosts {
		t.Fatalf("fleet exec 'sudo ls /' (N=%d) exit=%d summary=%+v results=%+v", expectedHosts, lsExit, lsDTO.Summary, lsDTO.Results)
	}
	for _, r := range lsDTO.Results {
		if r.ExitCode != 0 || !strings.Contains(r.Stdout, "etc") {
			t.Errorf("host %s sudo ls / missing expected root entries: %+v", r.HostID, r)
		}
	}

	// 4. Verify unapproved `sudo id` is DENIED on every host (least-privilege sudoers proof).
	idDTO, idExit := runFleetJSON(t, binPath, nil,
		"exec",
		"--hosts", hostsCSV,
		"--user", user,
		"--key-file", keyFile,
		"--known-hosts", knownHosts,
		"--concurrency", scaleStr,
		"--host-timeout", "10s",
		"--format", "json",
		"--cmd", "sudo id",
	)
	if idExit == 0 || idDTO.Summary.Succeeded != 0 || idDTO.Summary.Failed != expectedHosts {
		t.Fatalf("fleet exec 'sudo id' (N=%d) MUST fail on all hosts: exit=%d summary=%+v", expectedHosts, idExit, idDTO.Summary)
	}
	deniedCount := 0
	for _, r := range idDTO.Results {
		if r.ExitCode != 0 && !strings.Contains(r.Stdout, "uid=0") {
			deniedCount++
		} else {
			t.Errorf("host %s unexpectedly allowed sudo id: %+v", r.HostID, r)
		}
	}

	// 5. Verify shell pipe execution (`date -u | wc -l`) across all hosts.
	pipeDTO, pipeExit := runFleetJSON(t, binPath, nil,
		"run",
		"--hosts", hostsCSV,
		"--user", user,
		"--key-file", keyFile,
		"--known-hosts", knownHosts,
		"--concurrency", scaleStr,
		"--host-timeout", "10s",
		"--format", "json",
		"--", "date -u | wc -l",
	)
	if pipeExit != 0 || pipeDTO.Summary.Succeeded != expectedHosts {
		t.Fatalf("fleet run pipe (N=%d) exit=%d summary=%+v results=%+v", expectedHosts, pipeExit, pipeDTO.Summary, pipeDTO.Results)
	}
	for _, r := range pipeDTO.Results {
		if strings.TrimSpace(r.Stdout) != "1" {
			t.Fatalf("host %s pipe stdout=%q, want \"1\"", r.HostID, r.Stdout)
		}
	}

	// 6. Verify --script execution and --audit-log JSONL event serialization.
	workDir := t.TempDir()
	scriptPath := filepath.Join(workDir, "check.sh")
	if writeErr := os.WriteFile(scriptPath, []byte("uname -s\ndate -u | wc -l\n"), 0o600); writeErr != nil {
		t.Fatalf("write script: %v", writeErr)
	}
	auditPath := filepath.Join(workDir, "audit.jsonl")
	scriptDTO, scriptExit := runFleetJSON(t, binPath, nil,
		"run",
		"--hosts", hostsCSV,
		"--user", user,
		"--key-file", keyFile,
		"--known-hosts", knownHosts,
		"--concurrency", scaleStr,
		"--host-timeout", "10s",
		"--script", scriptPath,
		"--audit-log", auditPath,
		"--format", "json",
	)
	if scriptExit != 0 || scriptDTO.Summary.Succeeded != expectedHosts {
		t.Fatalf("fleet run --script (N=%d) exit=%d summary=%+v results=%+v", expectedHosts, scriptExit, scriptDTO.Summary, scriptDTO.Results)
	}
	for _, r := range scriptDTO.Results {
		if !strings.Contains(r.Stdout, "Linux") || !strings.Contains(r.Stdout, "1") {
			t.Fatalf("host %s --script unexpected stdout=%q", r.HostID, r.Stdout)
		}
	}
	verifyAuditLogJSONL(t, auditPath, scriptDTO.RunID, expectedHosts)

	// 7. Verify stateless ~/.ssh/.fleet.<name> profile with isolated temp HOME.
	isolatedHome := filepath.Join(workDir, "home")
	if mkErr := os.MkdirAll(isolatedHome, 0o700); mkErr != nil {
		t.Fatalf("mkdir isolated home: %v", mkErr)
	}
	homeEnv := []string{"HOME=" + isolatedHome}
	initOut, initErrOut, initExit := runFleetRaw(t, binPath, homeEnv,
		"init", "e2eprof",
		"--user", user,
		"--key", keyFile,
		"--known-hosts", knownHosts,
		"--hosts", hostsCSV,
	)
	if initExit != 0 {
		t.Fatalf("fleet init e2eprof exit=%d stdout=%s stderr=%s", initExit, initOut, initErrOut)
	}
	profPath := filepath.Join(isolatedHome, ".ssh", ".fleet.e2eprof")
	profInfo, statErr := os.Stat(profPath)
	if statErr != nil {
		t.Fatalf("stat created profile %q: %v", profPath, statErr)
	}
	if profInfo.Mode().Perm() != 0o600 {
		t.Fatalf("profile %q mode=%04o, want 0600", profPath, profInfo.Mode().Perm())
	}
	profDTO, profExit := runFleetJSON(t, binPath, homeEnv,
		"run", "@e2eprof",
		"--concurrency", scaleStr,
		"--host-timeout", "10s",
		"--format", "json",
		"--", "date -u | wc -l",
	)
	if profExit != 0 || profDTO.Summary.Succeeded != expectedHosts {
		t.Fatalf("fleet run @e2eprof (N=%d) exit=%d summary=%+v results=%+v", expectedHosts, profExit, profDTO.Summary, profDTO.Results)
	}

	// 8. Verify concurrent `fleet copy` over SFTP with local and remote SHA-256 checks.
	payload := fmt.Appendf(nil, "fleet-e2e-payload scale=%d\n", expectedHosts)
	payloadSum := sha256.Sum256(payload)
	expectedSHA := hex.EncodeToString(payloadSum[:])
	localCopyFile := filepath.Join(workDir, "payload.txt")
	if writeErr := os.WriteFile(localCopyFile, payload, 0o600); writeErr != nil {
		t.Fatalf("write copy payload: %v", writeErr)
	}
	remoteCopyPath := fmt.Sprintf("/tmp/fleet-e2e-copy-%d.txt", expectedHosts)
	copyDTO, copyExit := runFleetCopyJSON(t, binPath, nil,
		"copy",
		"--hosts", hostsCSV,
		"--user", user,
		"--key-file", keyFile,
		"--known-hosts", knownHosts,
		"--concurrency", scaleStr,
		"--host-timeout", "10s",
		"--mode", "0640",
		"--format", "json",
		localCopyFile,
		remoteCopyPath,
	)
	if copyExit != 0 || copyDTO.Summary.Succeeded != expectedHosts {
		t.Fatalf("fleet copy (N=%d) exit=%d summary=%+v results=%+v", expectedHosts, copyExit, copyDTO.Summary, copyDTO.Results)
	}
	for _, r := range copyDTO.Results {
		if r.SHA256 != expectedSHA || r.BytesCopied != int64(len(payload)) {
			t.Fatalf("host %s copy result sha=%q bytes=%d, want sha=%q bytes=%d",
				r.HostID, r.SHA256, r.BytesCopied, expectedSHA, len(payload))
		}
	}
	shaDTO, shaExit := runFleetJSON(t, binPath, nil,
		"run",
		"--hosts", hostsCSV,
		"--user", user,
		"--key-file", keyFile,
		"--known-hosts", knownHosts,
		"--concurrency", scaleStr,
		"--host-timeout", "10s",
		"--format", "json",
		"--", "sha256sum "+remoteCopyPath,
	)
	if shaExit != 0 || shaDTO.Summary.Succeeded != expectedHosts {
		t.Fatalf("remote sha256sum check exit=%d summary=%+v", shaExit, shaDTO.Summary)
	}
	for _, r := range shaDTO.Results {
		if !strings.HasPrefix(strings.TrimSpace(r.Stdout), expectedSHA) {
			t.Fatalf("host %s remote sha256sum=%q, expected prefix %q", r.HostID, r.Stdout, expectedSHA)
		}
	}

	if metricsOut != "" {
		scaleMetrics := reporting.FleetScaleResult{
			Hosts:          expectedHosts,
			PingPassed:     pingDTO.Summary.Succeeded,
			PingWallMS:     pingDTO.Summary.WallMS,
			PingP95MS:      pingDTO.Summary.P95MS,
			SudoDatePassed: dateDTO.Summary.Succeeded,
			SudoDateWallMS: dateDTO.Summary.WallMS,
			SudoDateP95MS:  dateDTO.Summary.P95MS,
			SudoLsPassed:   lsDTO.Summary.Succeeded,
			SudoLsWallMS:   lsDTO.Summary.WallMS,
			SudoLsP95MS:    lsDTO.Summary.P95MS,
			SudoIDDenied:   deniedCount,
		}
		raw, err := json.MarshalIndent(scaleMetrics, "", "  ")
		if err != nil {
			t.Fatalf("marshal scale metrics: %v", err)
		}
		if err := os.WriteFile(metricsOut, raw, 0o600); err != nil {
			t.Fatalf("write scale metrics %q: %v", metricsOut, err)
		}
	}

	if featuresOut != "" {
		updateFeaturesFile(t, featuresOut, func(f *reporting.E2EFeaturesResult) {
			f.CopyVerified = true
			f.ProfilePipeScript = true
			f.AuditLogVerified = true
		})
	}
}

// TestFleetE2E_SecurityAndProfiles verifies tampered known_hosts rejection,
// ProxyJump bastion execution and SFTP copy through fleet-bastion to
// fleet-node-1:2222, and true zero-capability kernel lockout on fleet-zerocap
// (SSH exec + copy pass while sudo date and sudo ls / fail at the kernel).
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	make test-e2e
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestFleetE2E_SecurityAndProfiles(t *testing.T) {
	if os.Getenv("FLEET_E2E") != "1" {
		t.Skip("FLEET_E2E=1 not set: skipping live Docker security & profile E2E test (run via make test-e2e)")
	}

	binPath := requireEnv(t, "FLEET_E2E_BIN")
	keyFile := requireEnv(t, "FLEET_E2E_KEY")
	knownHosts := requireEnv(t, "FLEET_E2E_KNOWN_HOSTS")
	user := requireEnv(t, "FLEET_E2E_USER")
	node1 := requireEnv(t, "FLEET_E2E_NODE1")
	bastion := requireEnv(t, "FLEET_E2E_BASTION")
	jumpTarget := requireEnv(t, "FLEET_E2E_JUMP_TARGET")
	zerocap := requireEnv(t, "FLEET_E2E_ZEROCAP")
	featuresOut := requireEnv(t, "FLEET_E2E_FEATURES_OUT")

	workDir := t.TempDir()

	// 1. Negative test: tampered known_hosts entry MUST fail with exit 1 and host-key mismatch diagnostic.
	fakeKey := filepath.Join(workDir, "tamper_ed25519")
	kgCmd := exec.CommandContext(t.Context(), "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", fakeKey)
	if out, err := kgCmd.CombinedOutput(); err != nil {
		t.Fatalf("generate tamper key: %v (%s)", err, string(out))
	}
	fakePubRaw, err := os.ReadFile(fakeKey + ".pub")
	if err != nil {
		t.Fatalf("read tamper pubkey: %v", err)
	}
	fields := strings.Fields(string(fakePubRaw))
	if len(fields) < 2 {
		t.Fatalf("unexpected tamper pubkey format: %q", string(fakePubRaw))
	}
	tamperKH := filepath.Join(workDir, "tampered_known_hosts")
	tamperLine := fmt.Sprintf("[127.0.0.1]:2201 %s %s\n", fields[0], fields[1])
	if writeErr := os.WriteFile(tamperKH, []byte(tamperLine), 0o600); writeErr != nil {
		t.Fatalf("write tampered known_hosts: %v", writeErr)
	}
	tamperDTO, tamperExit := runFleetJSON(t, binPath, nil,
		"run",
		"--hosts", node1,
		"--user", user,
		"--key-file", keyFile,
		"--known-hosts", tamperKH,
		"--host-timeout", "10s",
		"--format", "json",
		"--", "date -u",
	)
	if tamperExit != 1 || tamperDTO.Summary.Succeeded != 0 || tamperDTO.Summary.Failed != 1 {
		t.Fatalf("tampered known_hosts MUST fail with exit 1: exit=%d summary=%+v results=%+v",
			tamperExit, tamperDTO.Summary, tamperDTO.Results)
	}
	diag := strings.ToLower(tamperDTO.Results[0].Error + "\n" + tamperDTO.Results[0].Stderr)
	if !strings.Contains(diag, "host key") && !strings.Contains(diag, "host identification has changed") {
		t.Fatalf("tampered known_hosts missing host-key mismatch diagnostic: %+v", tamperDTO.Results[0])
	}

	// 2. ProxyJump through fleet-bastion (127.0.0.1:2209) to fleet-node-1:2222 (run + copy).
	jumpSpec := user + "@" + bastion
	jumpRunDTO, jumpRunExit := runFleetJSON(t, binPath, nil,
		"run",
		"--hosts", jumpTarget,
		"--jump", jumpSpec,
		"--user", user,
		"--key-file", keyFile,
		"--known-hosts", knownHosts,
		"--host-timeout", "15s",
		"--format", "json",
		"--", "hostname && date -u",
	)
	if jumpRunExit != 0 || jumpRunDTO.Summary.Succeeded != 1 {
		t.Fatalf("ProxyJump fleet run failed: exit=%d summary=%+v results=%+v",
			jumpRunExit, jumpRunDTO.Summary, jumpRunDTO.Results)
	}

	jumpPayload := []byte("fleet-proxyjump-sha256-payload\n")
	jumpSum := sha256.Sum256(jumpPayload)
	jumpSHA := hex.EncodeToString(jumpSum[:])
	jumpLocalFile := filepath.Join(workDir, "jump.txt")
	if writeErr := os.WriteFile(jumpLocalFile, jumpPayload, 0o600); writeErr != nil {
		t.Fatalf("write jump payload: %v", writeErr)
	}
	jumpRemotePath := "/tmp/fleet-e2e-jump.txt"
	jumpCopyDTO, jumpCopyExit := runFleetCopyJSON(t, binPath, nil,
		"copy",
		"--hosts", jumpTarget,
		"--jump", jumpSpec,
		"--user", user,
		"--key-file", keyFile,
		"--known-hosts", knownHosts,
		"--host-timeout", "15s",
		"--mode", "0600",
		"--format", "json",
		jumpLocalFile,
		jumpRemotePath,
	)
	if jumpCopyExit != 0 || jumpCopyDTO.Summary.Succeeded != 1 || jumpCopyDTO.Results[0].SHA256 != jumpSHA {
		t.Fatalf("ProxyJump fleet copy failed: exit=%d summary=%+v results=%+v",
			jumpCopyExit, jumpCopyDTO.Summary, jumpCopyDTO.Results)
	}
	jumpVerifyDTO, jumpVerifyExit := runFleetJSON(t, binPath, nil,
		"run",
		"--hosts", jumpTarget,
		"--jump", jumpSpec,
		"--user", user,
		"--key-file", keyFile,
		"--known-hosts", knownHosts,
		"--host-timeout", "15s",
		"--format", "json",
		"--", "sha256sum "+jumpRemotePath,
	)
	if jumpVerifyExit != 0 || !strings.HasPrefix(strings.TrimSpace(jumpVerifyDTO.Results[0].Stdout), jumpSHA) {
		t.Fatalf("ProxyJump remote sha256sum mismatch: exit=%d results=%+v", jumpVerifyExit, jumpVerifyDTO.Results)
	}

	// 3. Profile B fleet-zerocap (cap_drop: ALL, 0 cap_add, no-new-privileges, read_only).
	zcRunDTO, zcRunExit := runFleetJSON(t, binPath, nil,
		"run",
		"--hosts", zerocap,
		"--user", user,
		"--key-file", keyFile,
		"--known-hosts", knownHosts,
		"--host-timeout", "10s",
		"--format", "json",
		"--", "id && date -u",
	)
	if zcRunExit != 0 || zcRunDTO.Summary.Succeeded != 1 || !strings.Contains(zcRunDTO.Results[0].Stdout, "fleetop") {
		t.Fatalf("fleet-zerocap id && date -u failed: exit=%d summary=%+v results=%+v",
			zcRunExit, zcRunDTO.Summary, zcRunDTO.Results)
	}

	zcPayload := []byte("fleet-zerocap-copy-payload\n")
	zcSum := sha256.Sum256(zcPayload)
	zcSHA := hex.EncodeToString(zcSum[:])
	zcLocalFile := filepath.Join(workDir, "zerocap.txt")
	if writeErr := os.WriteFile(zcLocalFile, zcPayload, 0o600); writeErr != nil {
		t.Fatalf("write zerocap payload: %v", writeErr)
	}
	zcCopyDTO, zcCopyExit := runFleetCopyJSON(t, binPath, nil,
		"copy",
		"--hosts", zerocap,
		"--user", user,
		"--key-file", keyFile,
		"--known-hosts", knownHosts,
		"--host-timeout", "10s",
		"--mode", "0600",
		"--format", "json",
		zcLocalFile,
		"/tmp/fleet-zerocap-copy.txt",
	)
	if zcCopyExit != 0 || zcCopyDTO.Summary.Succeeded != 1 || zcCopyDTO.Results[0].SHA256 != zcSHA {
		t.Fatalf("fleet-zerocap copy failed: exit=%d summary=%+v results=%+v",
			zcCopyExit, zcCopyDTO.Summary, zcCopyDTO.Results)
	}

	for _, blockedCmd := range []string{"sudo date", "sudo ls /"} {
		blockedDTO, blockedExit := runFleetJSON(t, binPath, nil,
			"run",
			"--hosts", zerocap,
			"--user", user,
			"--key-file", keyFile,
			"--known-hosts", knownHosts,
			"--host-timeout", "10s",
			"--format", "json",
			"--", blockedCmd,
		)
		if blockedExit == 0 || blockedDTO.Summary.Succeeded != 0 || blockedDTO.Summary.Failed != 1 {
			t.Fatalf("fleet-zerocap %q MUST fail at kernel level: exit=%d summary=%+v results=%+v",
				blockedCmd, blockedExit, blockedDTO.Summary, blockedDTO.Results)
		}
	}

	updateFeaturesFile(t, featuresOut, func(f *reporting.E2EFeaturesResult) {
		f.TamperRejected = true
		f.ProxyJumpVerified = true
		f.ZeroCapVerified = true
	})
}

// verifyAuditLogJSONL checks that auditPath is a 0600 regular file containing
// valid DomainEvent JSONL lines for runID with expectedHosts host completions.
//
// # Parameters
//
//   - t: Testing handle.
//   - auditPath: Filesystem path passed to --audit-log.
//   - runID: Expected RunID recorded in every DomainEvent.
//   - expectedHosts: Number of hosts expected to emit EventHostCompleted.
//
// # Returns
//
// None. Fails the test if permissions, JSON decoding, or event counts fail.
//
// # Example
//
//	make test-e2e
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - tests/e2e/e2e_test.go:196 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func verifyAuditLogJSONL(t *testing.T, auditPath, runID string, expectedHosts int) {
	t.Helper()
	info, err := os.Stat(auditPath)
	if err != nil {
		t.Fatalf("stat audit log %q: %v", auditPath, err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("audit log %q mode=%04o, want 0600", auditPath, info.Mode().Perm())
	}
	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit log %q: %v", auditPath, err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != expectedHosts+2 {
		t.Fatalf("audit log line count=%d, want %d (start + %d hosts + finish)", len(lines), expectedHosts+2, expectedHosts)
	}
	started := 0
	completed := 0
	finished := 0
	for i, line := range lines {
		var ev execution.DomainEvent
		if decErr := json.Unmarshal([]byte(line), &ev); decErr != nil {
			t.Fatalf("decode audit log line %d (%q): %v", i+1, line, decErr)
		}
		if ev.RunID != runID {
			t.Fatalf("audit log line %d run_id=%q, want %q", i+1, ev.RunID, runID)
		}
		switch ev.Kind {
		case execution.EventRunStarted:
			started++
		case execution.EventHostCompleted:
			completed++
		case execution.EventRunFinished:
			finished++
		default:
			t.Fatalf("unexpected audit event kind %q", ev.Kind)
		}
	}
	if started != 1 || completed != expectedHosts || finished != 1 {
		t.Fatalf("unexpected audit event counts: started=%d completed=%d finished=%d", started, completed, finished)
	}
}

// updateFeaturesFile reads any existing E2EFeaturesResult at path, applies mut,
// and writes the updated JSON atomically with 0600 permissions.
//
// # Parameters
//
//   - t: Testing handle.
//   - path: Destination JSON file path for reporting.E2EFeaturesResult.
//   - mut: Mutation callback setting verified feature flags.
//
// # Returns
//
// None. Fails the test on read, JSON, or write errors.
//
// # Example
//
//	make test-e2e
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - tests/e2e/e2e_test.go:308 (direct call)
//   - tests/e2e/e2e_test.go:506 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func updateFeaturesFile(t *testing.T, path string, mut func(*reporting.E2EFeaturesResult)) {
	t.Helper()
	var features reporting.E2EFeaturesResult
	if raw, err := os.ReadFile(path); err == nil {
		if decErr := json.Unmarshal(raw, &features); decErr != nil {
			t.Fatalf("decode existing features %q: %v", path, decErr)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read features %q: %v", path, err)
	}
	mut(&features)
	out, err := json.MarshalIndent(features, "", "  ")
	if err != nil {
		t.Fatalf("marshal features: %v", err)
	}
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatalf("write features %q: %v", path, err)
	}
}

// runFleetRaw executes the compiled fleet binary with discrete argv flags and
// optional extraEnv overrides, returning captured stdout, stderr, and exit code.
//
// # Parameters
//
//   - t: Testing handle.
//   - binPath: Path to the compiled fleet binary.
//   - extraEnv: Optional KEY=VALUE overrides appended to os.Environ().
//   - args: CLI arguments passed directly without shell interpretation.
//
// # Returns
//
// Captured stdout, stderr, and integer process exit code.
//
// # Example
//
//	make test-e2e
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - tests/e2e/e2e_test.go:204 (direct call)
//   - tests/e2e/e2e_test.go:715 (direct call)
//   - tests/e2e/e2e_test.go:752 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func runFleetRaw(t *testing.T, binPath string, extraEnv []string, args ...string) (string, string, int) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), binPath, args...)
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	exitCode := 0
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			exitCode = ee.ExitCode()
		} else {
			t.Fatalf("exec %s %v failed: %v (stderr=%s)", binPath, args, err, stderr.String())
		}
	}
	return stdout.String(), stderr.String(), exitCode
}

// runFleetJSON executes the compiled fleet binary with discrete argv flags,
// decodes its JSON RunDTO output, and returns the DTO plus process exit code.
//
// # Parameters
//
//   - t: Testing handle.
//   - binPath: Path to the compiled fleet binary.
//   - extraEnv: Optional KEY=VALUE overrides appended to os.Environ().
//   - args: CLI arguments passed directly without shell interpretation.
//
// # Returns
//
// Decoded reporting.RunDTO and integer exit code (0 on success).
//
// # Example
//
//	make test-e2e
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - tests/e2e/e2e_test.go:68 (direct call)
//   - tests/e2e/e2e_test.go:83 (direct call)
//   - tests/e2e/e2e_test.go:104 (direct call)
//   - tests/e2e/e2e_test.go:125 (direct call)
//   - tests/e2e/e2e_test.go:149 (direct call)
//   - tests/e2e/e2e_test.go:176 (direct call)
//   - tests/e2e/e2e_test.go:222 (direct call)
//   - tests/e2e/e2e_test.go:264 (direct call)
//   - tests/e2e/e2e_test.go:372 (direct call)
//   - tests/e2e/e2e_test.go:393 (direct call)
//   - tests/e2e/e2e_test.go:434 (direct call)
//   - tests/e2e/e2e_test.go:450 (direct call)
//   - tests/e2e/e2e_test.go:490 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func runFleetJSON(t *testing.T, binPath string, extraEnv []string, args ...string) (reporting.RunDTO, int) {
	t.Helper()
	stdout, stderr, exitCode := runFleetRaw(t, binPath, extraEnv, args...)
	var dto reporting.RunDTO
	if decErr := json.Unmarshal([]byte(stdout), &dto); decErr != nil {
		t.Fatalf("decode fleet JSON output: %v\nstdout=%s\nstderr=%s", decErr, stdout, stderr)
	}
	return dto, exitCode
}

// runFleetCopyJSON executes the compiled fleet copy subcommand with discrete
// argv flags, decodes its JSON CopyRunDTO output, and returns the DTO plus exit code.
//
// # Parameters
//
//   - t: Testing handle.
//   - binPath: Path to the compiled fleet binary.
//   - extraEnv: Optional KEY=VALUE overrides appended to os.Environ().
//   - args: CLI arguments passed directly without shell interpretation.
//
// # Returns
//
// Decoded reporting.CopyRunDTO and integer exit code (0 on success).
//
// # Example
//
//	make test-e2e
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - tests/e2e/e2e_test.go:242 (direct call)
//   - tests/e2e/e2e_test.go:417 (direct call)
//   - tests/e2e/e2e_test.go:472 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func runFleetCopyJSON(t *testing.T, binPath string, extraEnv []string, args ...string) (reporting.CopyRunDTO, int) {
	t.Helper()
	stdout, stderr, exitCode := runFleetRaw(t, binPath, extraEnv, args...)
	var dto reporting.CopyRunDTO
	if decErr := json.Unmarshal([]byte(stdout), &dto); decErr != nil {
		t.Fatalf("decode fleet copy JSON output: %v\nstdout=%s\nstderr=%s", decErr, stdout, stderr)
	}
	return dto, exitCode
}

// requireEnv fetches a required environment variable or fails the E2E test.
//
// # Parameters
//
//   - t: Testing handle.
//   - name: Environment variable key.
//
// # Returns
//
// Non-empty environment value.
//
// # Example
//
//	make test-e2e
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - tests/e2e/e2e_test.go:53 (direct call)
//   - tests/e2e/e2e_test.go:54 (direct call)
//   - tests/e2e/e2e_test.go:55 (direct call)
//   - tests/e2e/e2e_test.go:56 (direct call)
//   - tests/e2e/e2e_test.go:57 (direct call)
//   - tests/e2e/e2e_test.go:58 (direct call)
//   - tests/e2e/e2e_test.go:341 (direct call)
//   - tests/e2e/e2e_test.go:342 (direct call)
//   - tests/e2e/e2e_test.go:343 (direct call)
//   - tests/e2e/e2e_test.go:344 (direct call)
//   - tests/e2e/e2e_test.go:345 (direct call)
//   - tests/e2e/e2e_test.go:346 (direct call)
//   - tests/e2e/e2e_test.go:347 (direct call)
//   - tests/e2e/e2e_test.go:348 (direct call)
//   - tests/e2e/e2e_test.go:349 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func requireEnv(t *testing.T, name string) string {
	t.Helper()
	val := strings.TrimSpace(os.Getenv(name))
	if val == "" {
		t.Fatalf("required E2E env var %s is empty", name)
	}
	return val
}
