package main

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andreimerlescu/fleet/internal/reporting"
)

// TestFleetReport_EndToEndRender verifies direct --input JSON rendering,
// --compile-* compilation with --compile-features-json, --write-json output,
// and CLI usage/help exit codes.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestFleetReport_EndToEndRender$' ./cmd/fleet-report
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestFleetReport_EndToEndRender(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	inPath := filepath.Join(dir, "metrics.json")
	outPath := filepath.Join(dir, "out", "fleet-verification.svg")

	rep := reporting.VerificationReport{
		Version:          "v0.0.1",
		GoVersion:        "go1.26.12",
		Platform:         "darwin/arm64",
		GeneratedAt:      "2026-12-18T14:00:00Z",
		UnitPassed:       20,
		RaceClean:        true,
		BenchmarksCount:  4,
		FuzzTargetsCount: 7,
		FleetScales: []reporting.FleetScaleResult{
			{Hosts: 1, PingPassed: 1, PingWallMS: 12, PingP95MS: 11, SudoDatePassed: 1, SudoDateWallMS: 30, SudoDateP95MS: 28, SudoLsPassed: 1, SudoLsWallMS: 32, SudoLsP95MS: 30, SudoIDDenied: 1},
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
			{Name: "Host-Key Tamper Rejection", Detail: "verified", Passed: true},
		},
	}
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	if err := os.WriteFile(inPath, raw, 0o600); err != nil {
		t.Fatalf("write input JSON: %v", err)
	}

	var stdout, stderr bytes.Buffer
	if code := run([]string{"--input", inPath, "--output", outPath}, &stdout, &stderr); code != 0 {
		t.Fatalf("run(--input) = %d, stderr=%s", code, stderr.String())
	}
	svgData, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read rendered SVG: %v", err)
	}
	var parsed any
	if err := xml.Unmarshal(svgData, &parsed); err != nil {
		t.Fatalf("rendered SVG is invalid XML: %v", err)
	}

	// Test --compile-* pipeline mode with --compile-features-json and --write-json.
	unitJSON := filepath.Join(dir, "unit.json")
	if err := os.WriteFile(unitJSON, []byte(`{"Action":"pass","Test":"TestA"}`+"\n"+`{"Action":"pass","Test":"TestB"}`+"\n"), 0o600); err != nil {
		t.Fatalf("write unit.json: %v", err)
	}
	benchLog := filepath.Join(dir, "bench.txt")
	if err := os.WriteFile(benchLog, []byte("BenchmarkFoo-8  1000  120 ns/op\nBenchmarkBar-8  500  200 ns/op\n"), 0o600); err != nil {
		t.Fatalf("write bench.txt: %v", err)
	}
	scalesDir := filepath.Join(dir, "scales")
	if err := os.MkdirAll(scalesDir, 0o700); err != nil {
		t.Fatalf("mkdir scales: %v", err)
	}
	scaleRaw, _ := json.Marshal(reporting.FleetScaleResult{
		Hosts:          8,
		PingPassed:     8,
		PingWallMS:     48.5,
		PingP95MS:      45.2,
		SudoDatePassed: 8,
		SudoDateWallMS: 105.0,
		SudoDateP95MS:  99.4,
		SudoLsPassed:   8,
		SudoLsWallMS:   112.0,
		SudoLsP95MS:    106.1,
		SudoIDDenied:   8,
	})
	if err := os.WriteFile(filepath.Join(scalesDir, "scale_8.json"), scaleRaw, 0o600); err != nil {
		t.Fatalf("write scale_8.json: %v", err)
	}

	featuresPath := filepath.Join(dir, "features.json")
	featuresRaw, _ := json.Marshal(reporting.E2EFeaturesResult{
		TamperRejected:    true,
		CopyVerified:      true,
		ProxyJumpVerified: true,
		ZeroCapVerified:   true,
		ProfilePipeScript: true,
		AuditLogVerified:  true,
	})
	if err := os.WriteFile(featuresPath, featuresRaw, 0o600); err != nil {
		t.Fatalf("write features.json: %v", err)
	}

	compiledSVG := filepath.Join(dir, "compiled.svg")
	compiledJSON := filepath.Join(dir, "compiled.json")
	stdout.Reset()
	stderr.Reset()
	code := run([]string{
		"--compile-unit-json", unitJSON,
		"--compile-bench-log", benchLog,
		"--compile-scales-dir", scalesDir,
		"--compile-features-json", featuresPath,
		"--version", "v0.0.1",
		"--go-version", "go1.26.12",
		"--platform", "darwin/arm64",
		"--generated-at", "2026-12-18T14:00:00Z",
		"--race-clean=true",
		"--fuzz-targets", "7",
		"--teardown-clean=true",
		"--write-json", compiledJSON,
		"--output", compiledSVG,
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run(--compile-*) = %d, stderr=%s", code, stderr.String())
	}
	compiledBytes, err := os.ReadFile(compiledSVG)
	if err != nil {
		t.Fatalf("read compiled SVG: %v", err)
	}
	if err := xml.Unmarshal(compiledBytes, &parsed); err != nil {
		t.Fatalf("compiled SVG invalid XML: %v", err)
	}
	compiledStr := string(compiledBytes)
	lowerCompiled := strings.ToLower(compiledStr)
	for _, forbidden := range []string{"allowlisted", "1 2 3 5 8 hosts"} {
		if strings.Contains(lowerCompiled, forbidden) {
			t.Errorf("compiled SVG leaked internal jargon %q", forbidden)
		}
	}
	for _, want := range []string{
		"ALL CHECKS VERIFIED",
		"8 Hosts",
		"wall 48.5ms · p95 45.2ms",
		"Host-Key Tamper Rejection",
		"Profile &amp; File Copy SHA-256",
		"ProxyJump Bastion Tunneling",
		"Minimal-Cap Privilege Scopes",
		"True Zero-Cap Kernel Lockout",
	} {
		if !strings.Contains(compiledStr, want) {
			t.Errorf("compiled SVG missing expected content %q", want)
		}
	}

	writtenRaw, err := os.ReadFile(compiledJSON)
	if err != nil {
		t.Fatalf("read --write-json file: %v", err)
	}
	var roundTrip reporting.VerificationReport
	if err := json.Unmarshal(writtenRaw, &roundTrip); err != nil {
		t.Fatalf("decode --write-json output: %v", err)
	}
	if !roundTrip.Features.ZeroCapVerified || roundTrip.FleetScales[0].PingP95MS != 45.2 {
		t.Errorf("unexpected compiled JSON round-trip: %+v", roundTrip)
	}

	if code := run([]string{"--help"}, &stdout, &stderr); code != 0 {
		t.Fatalf("run(--help) = %d, want 0", code)
	}
	if code := run(nil, &stdout, &stderr); code != 2 {
		t.Fatalf("run(nil) = %d, want 2", code)
	}
}

// TestFleetReport_FeaturesFactualFailure verifies that missing or false flags
// in E2EFeaturesResult produce factual FAIL checks and REVIEW REQUIRED status
// rather than hardcoded passes.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestFleetReport_FeaturesFactualFailure$' ./cmd/fleet-report
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestFleetReport_FeaturesFactualFailure(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	scalesDir := filepath.Join(dir, "scales")
	if err := os.MkdirAll(scalesDir, 0o700); err != nil {
		t.Fatalf("mkdir scales: %v", err)
	}
	scaleRaw, _ := json.Marshal(reporting.FleetScaleResult{
		Hosts: 1, PingPassed: 1, PingWallMS: 10, PingP95MS: 9,
		SudoDatePassed: 1, SudoDateWallMS: 20, SudoDateP95MS: 18,
		SudoLsPassed: 1, SudoLsWallMS: 22, SudoLsP95MS: 19, SudoIDDenied: 1,
	})
	if err := os.WriteFile(filepath.Join(scalesDir, "scale_1.json"), scaleRaw, 0o600); err != nil {
		t.Fatalf("write scale_1.json: %v", err)
	}

	featuresPath := filepath.Join(dir, "features.json")
	featuresRaw, _ := json.Marshal(reporting.E2EFeaturesResult{
		TamperRejected:    true,
		CopyVerified:      true,
		ProxyJumpVerified: false,
		ZeroCapVerified:   false,
		ProfilePipeScript: true,
		AuditLogVerified:  true,
	})
	if err := os.WriteFile(featuresPath, featuresRaw, 0o600); err != nil {
		t.Fatalf("write features.json: %v", err)
	}

	outSVG := filepath.Join(dir, "out.svg")
	outJSON := filepath.Join(dir, "out.json")
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"--compile-scales-dir", scalesDir,
		"--compile-features-json", featuresPath,
		"--race-clean=true",
		"--teardown-clean=true",
		"--write-json", outJSON,
		"--output", outSVG,
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run = %d, stderr=%s", code, stderr.String())
	}

	svgBytes, err := os.ReadFile(outSVG)
	if err != nil {
		t.Fatalf("read SVG: %v", err)
	}
	if !strings.Contains(string(svgBytes), "REVIEW REQUIRED") {
		t.Errorf("expected REVIEW REQUIRED when features are false")
	}

	rawJSON, err := os.ReadFile(outJSON)
	if err != nil {
		t.Fatalf("read JSON: %v", err)
	}
	var rep reporting.VerificationReport
	if err := json.Unmarshal(rawJSON, &rep); err != nil {
		t.Fatalf("unmarshal JSON: %v", err)
	}
	failedByName := make(map[string]bool)
	for _, chk := range rep.SecurityChecks {
		if !chk.Passed {
			failedByName[chk.Name] = true
		}
	}
	if !failedByName["ProxyJump Bastion Tunneling"] || !failedByName["True Zero-Cap Kernel Lockout"] {
		t.Errorf("expected factual failures for ProxyJump and Zero-Cap, got %+v", rep.SecurityChecks)
	}
}

// TestFleetReport_RejectsUnknownFeatureFields verifies strict JSON decoding for
// --compile-features-json and non-zero error exit on malformed input.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestFleetReport_RejectsUnknownFeatureFields$' ./cmd/fleet-report
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestFleetReport_RejectsUnknownFeatureFields(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	featuresPath := filepath.Join(dir, "bad_features.json")
	if err := os.WriteFile(featuresPath, []byte(`{"tamper_rejected":true,"unexpected_field":true}`), 0o600); err != nil {
		t.Fatalf("write bad features: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"--compile-features-json", featuresPath,
		"--output", filepath.Join(dir, "out.svg"),
	}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("run with unknown feature field = %d, want 1; stderr=%s", code, stderr.String())
	}
}
