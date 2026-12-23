package reporting_test

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andreimerlescu/fleet/internal/execution"
	"github.com/andreimerlescu/fleet/internal/infra/discovery"
	"github.com/andreimerlescu/fleet/internal/inventory"
	"github.com/andreimerlescu/fleet/internal/reporting"
	"github.com/andreimerlescu/fleet/internal/security"
)

// ExampleParseFormat demonstrates validating a CLI output format string.
//
// # Parameters
//
// None. Executed by `go test`.
//
// # Example
//
//	go test -run '^ExampleParseFormat$' ./internal/reporting
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func ExampleParseFormat() {
	f, err := reporting.ParseFormat("jsonl")
	if err != nil {
		fmt.Println("error:", err)
		return
	}
	fmt.Println(f)
	// Output:
	// jsonl
}

// ExampleFormatTraceLine demonstrates formatting a redacted bash-style trace
// line for stderr diagnostics.
//
// # Parameters
//
// None. Executed by `go test`.
//
// # Example
//
//	go test -run '^ExampleFormatTraceLine$' ./internal/reporting
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func ExampleFormatTraceLine() {
	sec := security.NewSecret("super-secret-passphrase")
	line := reporting.FormatTraceLine("ssh", "127.0.0.1:2201", "auth passphrase=super-secret-passphrase exit=0", sec)
	fmt.Println(line)
	// Output:
	// + [ssh 127.0.0.1:2201] auth passphrase=[REDACTED] exit=0
}

// TestRenderRun_AllFormats verifies pretty, table, JSON, and JSONL output
// rendering for a completed execution.RunSnapshot and inventory.Fleet.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestRenderRun_AllFormats$' ./internal/reporting
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestRenderRun_AllFormats(t *testing.T) {
	t.Parallel()
	snap := execution.RunSnapshot{
		ID:         "run-abc",
		FleetName:  "demo",
		Mode:       execution.RunModeExec,
		Command:    "sudo date",
		Status:     execution.RunStatusCompleted,
		StartedAt:  time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC),
		FinishedAt: time.Date(2026, 12, 18, 12, 0, 1, 0, time.UTC),
		Results: []execution.HostResult{
			{
				HostID:   "node-1",
				Address:  "127.0.0.1:2201",
				Username: "fleetop",
				Status:   execution.HostStatusSucceeded,
				ExitCode: 0,
				Stdout:   "Fri Dec 18 12:00:00 UTC 2026\n",
				Duration: 42 * time.Millisecond,
			},
			{
				HostID:       "node-2",
				Address:      "127.0.0.1:2202",
				Username:     "fleetop",
				Status:       execution.HostStatusFailed,
				ExitCode:     1,
				Stderr:       "sudo: a password is required\n",
				ErrorMessage: "exit status 1",
				Duration:     18 * time.Millisecond,
			},
		},
		Summary: execution.RunSummary{
			Total:        2,
			Succeeded:    1,
			Failed:       1,
			WallDuration: 45 * time.Millisecond,
			P95Duration:  42 * time.Millisecond,
		},
	}

	for _, f := range []reporting.Format{reporting.FormatPretty, reporting.FormatTable, reporting.FormatJSON, reporting.FormatJSONL} {
		var buf bytes.Buffer
		if err := reporting.RenderRun(&buf, snap, f); err != nil {
			t.Fatalf("RenderRun(%s): %v", f, err)
		}
		if strings.Contains(buf.String(), "\x1b[") {
			t.Errorf("RenderRun(%s) emitted unexpected ANSI escapes", f)
		}
		if !strings.Contains(buf.String(), "node-1") || !strings.Contains(buf.String(), "node-2") {
			t.Errorf("RenderRun(%s) missing host entries: %q", f, buf.String())
		}
		if f == reporting.FormatJSON {
			var parsed reporting.RunDTO
			if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
				t.Fatalf("JSON output invalid: %v", err)
			}
			if parsed.RunID != "run-abc" || len(parsed.Results) != 2 {
				t.Errorf("unexpected RunDTO: %+v", parsed)
			}
		}
	}

	// Color enabled only in pretty/table formats.
	var colorPretty, colorTable, colorJSON bytes.Buffer
	if err := reporting.RenderRunWithOptions(&colorPretty, snap, reporting.FormatPretty, reporting.RenderOptions{Color: true}); err != nil {
		t.Fatalf("RenderRunWithOptions(pretty): %v", err)
	}
	if !strings.Contains(colorPretty.String(), "\x1b[32m") || !strings.Contains(colorPretty.String(), "\x1b[31m") {
		t.Errorf("pretty colored output missing emerald/red ANSI accents: %q", colorPretty.String())
	}
	if err := reporting.RenderRunWithOptions(&colorTable, snap, reporting.FormatTable, reporting.RenderOptions{Color: true}); err != nil {
		t.Fatalf("RenderRunWithOptions(table): %v", err)
	}
	if !strings.Contains(colorTable.String(), "\x1b[32m") || !strings.Contains(colorTable.String(), "\x1b[2m") {
		t.Errorf("table colored output missing ANSI accents: %q", colorTable.String())
	}
	if err := reporting.RenderRunWithOptions(&colorJSON, snap, reporting.FormatJSON, reporting.RenderOptions{Color: true}); err != nil {
		t.Fatalf("RenderRunWithOptions(json): %v", err)
	}
	if strings.Contains(colorJSON.String(), "\x1b[") {
		t.Errorf("JSON format must never emit ANSI escapes: %q", colorJSON.String())
	}

	if err := reporting.RenderRun(&bytes.Buffer{}, snap, reporting.Format("xml")); !errors.Is(err, reporting.ErrUnsupportedFormat) {
		t.Errorf("expected ErrUnsupportedFormat, got %v", err)
	}
	if err := reporting.RenderRun(nil, snap, reporting.FormatPretty); err == nil {
		t.Errorf("expected error on nil writer")
	}

	ep, _ := inventory.ParseEndpoint("127.0.0.1:2201", 22)
	u, _ := inventory.ParseUsername("fleetop")
	h, _ := inventory.NewHost(inventory.HostSpec{ID: "node-1", Endpoint: ep, Username: u, Groups: []string{"e2e"}})
	fl, _ := inventory.NewFleet("demo", []inventory.Host{h})
	var flBuf bytes.Buffer
	if err := reporting.RenderFleet(&flBuf, fl, reporting.FormatTable); err != nil {
		t.Fatalf("RenderFleet(table): %v", err)
	}
	if !strings.Contains(flBuf.String(), "127.0.0.1:2201") {
		t.Errorf("RenderFleet output missing address: %q", flBuf.String())
	}
}

// TestShouldUseColor verifies NO_COLOR, explicit --no-color opt-out, and
// non-TTY writer suppression.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestShouldUseColor$' ./internal/reporting
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestShouldUseColor(t *testing.T) {
	var buf bytes.Buffer
	if reporting.ShouldUseColor(&buf, false) {
		t.Errorf("ShouldUseColor on bytes.Buffer = true, want false")
	}
	if reporting.ShouldUseColor(nil, false) {
		t.Errorf("ShouldUseColor on nil = true, want false")
	}

	f, err := os.Create(filepath.Join(t.TempDir(), "out.txt"))
	if err != nil {
		t.Fatalf("create temp file: %v", err)
	}
	defer f.Close()
	if reporting.ShouldUseColor(f, false) {
		t.Errorf("ShouldUseColor on regular file = true, want false")
	}
	if reporting.ShouldUseColor(f, true) {
		t.Errorf("ShouldUseColor with noColor=true = true, want false")
	}

	t.Setenv("NO_COLOR", "1")
	if reporting.ShouldUseColor(os.Stdout, false) {
		t.Errorf("ShouldUseColor with NO_COLOR=1 = true, want false")
	}
}

// TestRenderCopyRun_AllFormats verifies pretty, table, JSON, JSONL, and color
// rendering for CopyRunSnapshot including bytes, SHA-256 prefix, latency, and status.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestRenderCopyRun_AllFormats$' ./internal/reporting
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestRenderCopyRun_AllFormats(t *testing.T) {
	t.Parallel()
	const fullDigest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	snap := execution.CopyRunSnapshot{
		ID:         "copy-1",
		FleetName:  "prod",
		LocalPath:  "./app.conf",
		RemotePath: "/etc/app.conf",
		Mode:       0o644,
		Status:     execution.RunStatusPartialFailure,
		StartedAt:  time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC),
		FinishedAt: time.Date(2026, 12, 19, 10, 0, 1, 0, time.UTC),
		Results: []execution.CopyResult{
			{
				HostID:      "web-1",
				Address:     "10.0.0.1:22",
				Username:    "deploy",
				Status:      execution.HostStatusSucceeded,
				BytesCopied: 4096,
				SHA256:      fullDigest,
				RemotePath:  "/etc/app.conf",
				Duration:    31 * time.Millisecond,
			},
			{
				HostID:       "web-2",
				Address:      "10.0.0.2:22",
				Username:     "deploy",
				Status:       execution.HostStatusFailed,
				Duration:     19 * time.Millisecond,
				ErrorMessage: "sftp permission denied",
			},
		},
		Summary: execution.CopySummary{
			Total:        2,
			Succeeded:    1,
			Failed:       1,
			WallDuration: 35 * time.Millisecond,
			P95Duration:  31 * time.Millisecond,
		},
	}

	for _, f := range []reporting.Format{reporting.FormatPretty, reporting.FormatTable, reporting.FormatJSON, reporting.FormatJSONL} {
		var buf bytes.Buffer
		if err := reporting.RenderCopyRun(&buf, snap, f); err != nil {
			t.Fatalf("RenderCopyRun(%s): %v", f, err)
		}
		out := buf.String()
		if strings.Contains(out, "\x1b[") {
			t.Errorf("RenderCopyRun(%s) emitted unexpected ANSI escapes", f)
		}
		if !strings.Contains(out, "web-1") || !strings.Contains(out, "4096") || !strings.Contains(out, fullDigest[:12]) {
			t.Errorf("RenderCopyRun(%s) missing expected copy metrics: %q", f, out)
		}
		if f == reporting.FormatJSON {
			var dto reporting.CopyRunDTO
			if err := json.Unmarshal(buf.Bytes(), &dto); err != nil {
				t.Fatalf("CopyRun JSON invalid: %v", err)
			}
			if dto.Mode != "0644" || dto.Results[0].SHA256 != fullDigest {
				t.Errorf("unexpected CopyRunDTO: %+v", dto)
			}
		}
	}

	var colored bytes.Buffer
	if err := reporting.RenderCopyRunWithOptions(&colored, snap, reporting.FormatTable, reporting.RenderOptions{Color: true}); err != nil {
		t.Fatalf("RenderCopyRunWithOptions(table): %v", err)
	}
	if !strings.Contains(colored.String(), "\x1b[32m") || !strings.Contains(colored.String(), "\x1b[31m") {
		t.Errorf("colored copy table missing semantic ANSI accents: %q", colored.String())
	}
}

// TestRenderWorkspaceReport_AllFormats verifies IaC discovery output across
// all readiness levels and output formats.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestRenderWorkspaceReport_AllFormats$' ./internal/reporting
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestRenderWorkspaceReport_AllFormats(t *testing.T) {
	t.Parallel()
	rep := discovery.WorkspaceReport{
		RootDir:   "/tmp/iac-ws",
		Providers: []string{"terraform", "ansible", "chef", "cloudformation"},
		Live:      false,
		Hosts: []discovery.DiscoveredHost{
			{
				Name:       "tf-node",
				Address:    "10.1.0.10",
				Port:       22,
				User:       "ubuntu",
				Provider:   "terraform",
				SourceFile: "main.tf",
				Readiness:  discovery.ReadinessProvisioned,
				NextAction: "run fleet trust --hosts 10.1.0.10:22",
			},
			{
				Name:       "ans-node",
				Address:    "10.1.0.11",
				Port:       2222,
				User:       "fleetop",
				Provider:   "ansible",
				SourceFile: "hosts.yml",
				Readiness:  discovery.ReadinessSSHReady,
				NextAction: "fleet ping ./iac-ws",
			},
			{
				Name:       "chef-node",
				Provider:   "chef",
				SourceFile: "Policyfile.rb",
				Readiness:  discovery.ReadinessBootstrapRequired,
				NextAction: "converge Chef to install/configure sshd, then run fleet trust",
			},
			{
				Name:       "cfn-node",
				Provider:   "cloudformation",
				SourceFile: "template.yaml",
				Readiness:  discovery.ReadinessDeclared,
				NextAction: "deploy CloudFormation stack or run with --live",
			},
		},
		Warnings: []string{"skipped oversized file"},
	}

	for _, f := range []reporting.Format{reporting.FormatPretty, reporting.FormatTable, reporting.FormatJSON, reporting.FormatJSONL} {
		var buf bytes.Buffer
		if err := reporting.RenderWorkspaceReport(&buf, rep, f); err != nil {
			t.Fatalf("RenderWorkspaceReport(%s): %v", f, err)
		}
		out := buf.String()
		for _, want := range []string{
			"tf-node", "ans-node", "chef-node", "cfn-node",
			"provisioned", "ssh-ready", "bootstrap-required", "declared",
			"10.1.0.11", "2222", "converge Chef",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("RenderWorkspaceReport(%s) missing %q in:\n%s", f, want, out)
			}
		}
		if (f == reporting.FormatPretty || f == reporting.FormatTable) && !strings.Contains(out, "fleetop@10.1.0.11:2222") {
			t.Errorf("RenderWorkspaceReport(%s) missing formatted endpoint in:\n%s", f, out)
		}
	}

	var colored bytes.Buffer
	if err := reporting.RenderWorkspaceReportWithOptions(&colored, rep, reporting.FormatPretty, reporting.RenderOptions{Color: true}); err != nil {
		t.Fatalf("RenderWorkspaceReportWithOptions: %v", err)
	}
	if !strings.Contains(colored.String(), "\x1b[32m") || !strings.Contains(colored.String(), "\x1b[33m") {
		t.Errorf("colored workspace output missing emerald/amber accents: %q", colored.String())
	}
}

// TestFormatTraceLine_SecretRedaction verifies bash-style formatting,
// multi-secret substring redaction, and newline stripping.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestFormatTraceLine_SecretRedaction$' ./internal/reporting
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestFormatTraceLine_SecretRedaction(t *testing.T) {
	t.Parallel()
	shortSec := security.NewSecret("tok")
	longSec := security.NewSecret("tok-full-secret-999")
	zeroSec := security.Secret{}

	line := reporting.FormatTraceLine(
		"ssh\ninjected",
		"10.0.0.1",
		"using tok-full-secret-999 and tok\r\n+ [fake] forged",
		shortSec, longSec, zeroSec,
	)

	if strings.Contains(line, "\n") || strings.Contains(line, "\r") {
		t.Fatalf("trace line contains newline: %q", line)
	}
	if strings.Contains(line, "tok-full-secret-999") || strings.Contains(line, "tok") {
		t.Fatalf("secret leaked in trace line: %q", line)
	}
	if !strings.HasPrefix(line, "+ [ssh injected 10.0.0.1] ") {
		t.Fatalf("unexpected trace prefix: %q", line)
	}
	if strings.Count(line, security.Placeholder) != 2 {
		t.Fatalf("expected 2 redacted placeholders, got %q", line)
	}
}

// TestRenderVerificationSVG_ValidXML verifies that the generated SVG parses
// cleanly as strict XML, plots all collected scaling metrics, renders all
// KPI cards and security checklist items, and omits internal test-matrix jargon.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestRenderVerificationSVG_ValidXML$' ./internal/reporting
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestRenderVerificationSVG_ValidXML(t *testing.T) {
	t.Parallel()
	rep := reporting.VerificationReport{
		Version:          "v0.0.1",
		GoVersion:        "go1.26.12",
		Platform:         "darwin/arm64",
		GeneratedAt:      "2026-12-18T14:00:00Z",
		UnitPassed:       24,
		RaceClean:        true,
		BenchmarksCount:  4,
		FuzzTargetsCount: 7,
		FleetScales: []reporting.FleetScaleResult{
			{
				Hosts: 1, PingPassed: 1, PingWallMS: 19.4, PingP95MS: 18.2,
				SudoDatePassed: 1, SudoDateWallMS: 42.1, SudoDateP95MS: 39.8,
				SudoLsPassed: 1, SudoLsWallMS: 45.3, SudoLsP95MS: 43.1,
				SudoIDDenied: 1,
			},
			{
				Hosts: 8, PingPassed: 8, PingWallMS: 51.7, PingP95MS: 48.6,
				SudoDatePassed: 8, SudoDateWallMS: 118.4, SudoDateP95MS: 112.9,
				SudoLsPassed: 8, SudoLsWallMS: 121.2, SudoLsP95MS: 115.0,
				SudoIDDenied: 8,
			},
		},
		Features: reporting.E2EFeaturesResult{
			TamperRejected:    true,
			CopyVerified:      true,
			ProxyJumpVerified: true,
			ZeroCapVerified:   true,
			ProfilePipeScript: true,
			AuditLogVerified:  true,
		},
		SecurityChecks: []reporting.SecurityCheckResult{
			{Name: "Host-Key Tamper Rejection", Detail: "9/9 SSH verified; tamper rejected=true", Passed: true},
			{Name: "True Zero-Cap Kernel Lockout", Detail: "cap_drop ALL, no-new-privileges, sudo blocked=true", Passed: true},
		},
	}

	svgBytes, err := reporting.RenderVerificationSVG(rep)
	if err != nil {
		t.Fatalf("RenderVerificationSVG: %v", err)
	}

	var parsed any
	if err := xml.Unmarshal(svgBytes, &parsed); err != nil {
		t.Fatalf("generated SVG is not valid XML: %v\n%s", err, string(svgBytes))
	}
	svgStr := string(svgBytes)
	lowerSVG := strings.ToLower(svgStr)
	for _, forbidden := range []string{"allowlisted", "1 2 3 5 8 hosts"} {
		if strings.Contains(lowerSVG, forbidden) {
			t.Errorf("SVG leaked internal jargon %q", forbidden)
		}
	}
	for _, want := range []string{
		"ALL CHECKS VERIFIED",
		"UNIT &amp; RACE SUITE",
		"8-HOST CONCURRENT WALL",
		"SECURITY ISOLATION",
		"FUZZ &amp; BENCHMARKS",
		"8 Hosts",
		"wall 51.7ms · p95 48.6ms",
		"wall 118.4ms · p95 112.9ms",
		"wall 121.2ms · p95 115.0ms",
		"Host-Key Tamper Rejection",
		"True Zero-Cap Kernel Lockout",
	} {
		if !strings.Contains(svgStr, want) {
			t.Errorf("SVG missing expected content %q", want)
		}
	}
}

// BenchmarkRenderVerificationSVG measures SVG generation throughput and allocations.
//
// # Parameters
//
//   - b: Benchmark handle provided by `go test -bench`.
//
// # Example
//
//	go test -run '^$' -bench '^BenchmarkRenderVerificationSVG$' -benchmem ./internal/reporting
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func BenchmarkRenderVerificationSVG(b *testing.B) {
	rep := reporting.VerificationReport{
		Version:          "v0.0.1",
		GoVersion:        "go1.26.12",
		Platform:         "darwin/arm64",
		UnitPassed:       30,
		RaceClean:        true,
		BenchmarksCount:  5,
		FuzzTargetsCount: 7,
		FleetScales: []reporting.FleetScaleResult{
			{Hosts: 1, PingPassed: 1, PingWallMS: 18, PingP95MS: 16, SudoDatePassed: 1, SudoDateWallMS: 35, SudoDateP95MS: 33, SudoLsPassed: 1, SudoLsWallMS: 38, SudoLsP95MS: 36, SudoIDDenied: 1},
			{Hosts: 2, PingPassed: 2, PingWallMS: 22, PingP95MS: 20, SudoDatePassed: 2, SudoDateWallMS: 44, SudoDateP95MS: 41, SudoLsPassed: 2, SudoLsWallMS: 46, SudoLsP95MS: 43, SudoIDDenied: 2},
			{Hosts: 3, PingPassed: 3, PingWallMS: 26, PingP95MS: 24, SudoDatePassed: 3, SudoDateWallMS: 52, SudoDateP95MS: 49, SudoLsPassed: 3, SudoLsWallMS: 55, SudoLsP95MS: 51, SudoIDDenied: 3},
			{Hosts: 5, PingPassed: 5, PingWallMS: 34, PingP95MS: 31, SudoDatePassed: 5, SudoDateWallMS: 74, SudoDateP95MS: 70, SudoLsPassed: 5, SudoLsWallMS: 79, SudoLsP95MS: 75, SudoIDDenied: 5},
			{Hosts: 8, PingPassed: 8, PingWallMS: 49, PingP95MS: 46, SudoDatePassed: 8, SudoDateWallMS: 112, SudoDateP95MS: 106, SudoLsPassed: 8, SudoLsWallMS: 119, SudoLsP95MS: 111, SudoIDDenied: 8},
		},
	}
	b.ReportAllocs()
	for b.Loop() {
		out, err := reporting.RenderVerificationSVG(rep)
		if err != nil || len(out) == 0 {
			b.Fatalf("RenderVerificationSVG failed: %v", err)
		}
	}
}

// FuzzRenderVerificationSVG asserts that arbitrary untrusted strings in report
// fields always yield well-formed XML (or an explicit ErrInvalidReport) with
// zero unescaped markup injection.
//
// # Parameters
//
//   - f: Fuzz handle provided by `go test -fuzz`.
//
// # Example
//
//	go test -run '^$' -fuzz '^FuzzRenderVerificationSVG$' -fuzztime=5s ./internal/reporting
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func FuzzRenderVerificationSVG(f *testing.F) {
	f.Add("v0.0.1", "<script>alert(1)</script>", "detail & \"quotes\" \x00\x07", 8, 120.5)
	f.Add("v1.0.0", "Strict known_hosts", "verified", 1, -5.0)
	f.Fuzz(func(t *testing.T, ver, name, detail string, hosts int, wallMS float64) {
		if len(ver) > 128 || len(name) > 256 || len(detail) > 256 {
			return
		}
		if hosts < 0 || hosts > 64 {
			hosts = 1
		}
		rep := reporting.VerificationReport{
			Version:   ver,
			GoVersion: "go1.26.12",
			RaceClean: true,
			FleetScales: []reporting.FleetScaleResult{
				{
					Hosts:          hosts,
					PingPassed:     hosts,
					PingWallMS:     wallMS,
					PingP95MS:      wallMS,
					SudoDatePassed: hosts,
					SudoDateWallMS: wallMS,
					SudoDateP95MS:  wallMS,
					SudoLsPassed:   hosts,
					SudoLsWallMS:   wallMS,
					SudoLsP95MS:    wallMS,
					SudoIDDenied:   hosts,
				},
			},
			SecurityChecks: []reporting.SecurityCheckResult{
				{Name: name, Detail: detail, Passed: true},
			},
		}
		out, err := reporting.RenderVerificationSVG(rep)
		if err != nil {
			return
		}
		var parsed any
		if xmlErr := xml.Unmarshal(out, &parsed); xmlErr != nil {
			t.Fatalf("invalid XML for ver=%q name=%q: %v", ver, name, xmlErr)
		}
	})
}
