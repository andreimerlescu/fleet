// Command fleet-report compiles verified unit, race, benchmark, fuzz,
// feature-verification, and multi-scale container E2E JSON results into a
// deterministic vector SVG infographic (docs/fleet-verification.svg).
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/andreimerlescu/fleet/internal/reporting"
)

// maxReportInputBytes bounds JSON/log files read by fleet-report.
const maxReportInputBytes int64 = 16 << 20 // 16 MiB

// main runs the fleet-report CLI and exits with its status code.
//
// # Parameters
//
// None. Invoked by the Go runtime at program startup.
//
// # Returns
//
// None. Terminates via os.Exit.
//
// # Example
//
//	go run ./cmd/fleet-report --input metrics.json --output docs/fleet-verification.svg
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go runtime at program startup.
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run parses CLI flags, loads or compiles a VerificationReport from real Go
// test/benchmark/E2E outputs, renders the SVG infographic, and atomically
// writes the output file.
//
// # Parameters
//
//   - args: CLI flags excluding argv[0].
//   - stdout: Destination for summary confirmation.
//   - stderr: Destination for flag help and error messages.
//
// # Returns
//
// Exit code 0 on success, 2 on flag/usage error, or 1 on I/O or decode error.
//
// # Example
//
//	code := run([]string{"--input", "metrics.json", "--output", "docs/fleet-verification.svg"}, os.Stdout, os.Stderr)
//	_ = code
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet-report/main.go:47 (direct call)
//   - cmd/fleet-report/main_test.go:73 (direct call)
//   - cmd/fleet-report/main_test.go:132 (direct call)
//   - cmd/fleet-report/main_test.go:191 (direct call)
//   - cmd/fleet-report/main_test.go:194 (direct call)
//   - cmd/fleet-report/main_test.go:250 (direct call)
//   - cmd/fleet-report/main_test.go:316 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("fleet-report", flag.ContinueOnError)
	fs.SetOutput(stderr)

	inputPath := fs.String("input", "", "Path to pre-assembled JSON VerificationReport file")
	unitJSONPath := fs.String("compile-unit-json", "", "Path to `go test -json` output to compile unit counts from")
	benchLogPath := fs.String("compile-bench-log", "", "Path to `go test -bench` output to compile benchmark count from")
	scalesDir := fs.String("compile-scales-dir", "", "Directory containing per-scale E2E JSON files (scale_*.json)")
	featuresJSONPath := fs.String("compile-features-json", "", "Path to E2EFeaturesResult JSON file")
	version := fs.String("version", "v0.0.1", "Application version label when compiling")
	goVersion := fs.String("go-version", "", "Go toolchain version label when compiling")
	platform := fs.String("platform", "", "OS/Arch label when compiling")
	generatedAt := fs.String("generated-at", "", "UTC timestamp label when compiling")
	raceClean := fs.Bool("race-clean", false, "Whether `go test -race` passed cleanly")
	fuzzTargets := fs.Int("fuzz-targets", 0, "Number of verified fuzz targets")
	teardownClean := fs.Bool("teardown-clean", false, "Whether post-E2E container teardown verified zero leftover containers")
	writeJSONPath := fs.String("write-json", "", "Optional path to also write the compiled VerificationReport JSON")
	outputPath := fs.String("output", filepath.Join("docs", "fleet-verification.svg"), "Path to output SVG file")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	var (
		report reporting.VerificationReport
		err    error
	)

	switch {
	case strings.TrimSpace(*inputPath) != "":
		report, err = readReportJSON(*inputPath)
	case strings.TrimSpace(*scalesDir) != "" ||
		strings.TrimSpace(*unitJSONPath) != "" ||
		strings.TrimSpace(*featuresJSONPath) != "":
		report, err = compileReport(compileParams{
			unitJSONPath:     *unitJSONPath,
			benchLogPath:     *benchLogPath,
			scalesDir:        *scalesDir,
			featuresJSONPath: *featuresJSONPath,
			version:          *version,
			goVersion:        *goVersion,
			platform:         *platform,
			generatedAt:      *generatedAt,
			raceClean:        *raceClean,
			fuzzTargets:      *fuzzTargets,
			teardownClean:    *teardownClean,
		})
	default:
		fmt.Fprintln(stderr, "error: either --input or --compile-scales-dir/--compile-unit-json/--compile-features-json is required")
		fs.Usage()
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	if strings.TrimSpace(*writeJSONPath) != "" {
		rawJSON, mErr := json.MarshalIndent(report, "", "  ")
		if mErr != nil {
			fmt.Fprintf(stderr, "error: marshal compiled report JSON: %v\n", mErr)
			return 1
		}
		if wErr := writeFileAtomic(*writeJSONPath, rawJSON, 0o600); wErr != nil {
			fmt.Fprintf(stderr, "error: %v\n", wErr)
			return 1
		}
	}

	svgBytes, err := reporting.RenderVerificationSVG(report)
	if err != nil {
		fmt.Fprintf(stderr, "error: render SVG: %v\n", err)
		return 1
	}

	if err := writeFileAtomic(*outputPath, svgBytes, 0o644); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	fmt.Fprintf(stdout, "rendered verification infographic to %s (%d bytes)\n", *outputPath, len(svgBytes))
	return 0
}

type compileParams struct {
	unitJSONPath     string
	benchLogPath     string
	scalesDir        string
	featuresJSONPath string
	version          string
	goVersion        string
	platform         string
	generatedAt      string
	raceClean        bool
	fuzzTargets      int
	teardownClean    bool
}

// compileReport aggregates real `go test -json`, `go test -bench`,
// E2EFeaturesResult, and per-scale E2E JSON outputs into a VerificationReport.
//
// # Parameters
//
//   - p: compileParams locating raw test outputs and metadata labels.
//
// # Returns
//
// Populated reporting.VerificationReport or an I/O / parse error.
//
// # Example
//
//	rep, err := compileReport(compileParams{version: "v0.0.1", raceClean: true})
//	_, _ = rep, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet-report/main.go:119 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func compileReport(p compileParams) (reporting.VerificationReport, error) {
	rep := reporting.VerificationReport{
		Version:          p.version,
		GoVersion:        p.goVersion,
		Platform:         p.platform,
		GeneratedAt:      p.generatedAt,
		RaceClean:        p.raceClean,
		FuzzTargetsCount: p.fuzzTargets,
	}

	if strings.TrimSpace(p.unitJSONPath) != "" {
		passed, failed, err := countGoTestJSON(p.unitJSONPath)
		if err != nil {
			return reporting.VerificationReport{}, err
		}
		rep.UnitPassed = passed
		rep.UnitFailed = failed
	}

	if strings.TrimSpace(p.benchLogPath) != "" {
		bCount, err := countBenchmarks(p.benchLogPath)
		if err != nil {
			return reporting.VerificationReport{}, err
		}
		rep.BenchmarksCount = bCount
	}

	if strings.TrimSpace(p.scalesDir) != "" {
		scales, err := loadScaleResults(p.scalesDir)
		if err != nil {
			return reporting.VerificationReport{}, err
		}
		rep.FleetScales = scales
	}

	if strings.TrimSpace(p.featuresJSONPath) != "" {
		features, err := readFeaturesJSON(p.featuresJSONPath)
		if err != nil {
			return reporting.VerificationReport{}, err
		}
		rep.Features = features
	}

	rep.SecurityChecks = deriveSecurityChecks(rep.FleetScales, rep.Features, p.raceClean, p.teardownClean)
	return rep, nil
}

type goTestEvent struct {
	Action string `json:"Action"`
	Test   string `json:"Test"`
}

// countGoTestJSON parses NDJSON emitted by `go test -json` and counts distinct
// leaf test pass and fail events.
//
// # Parameters
//
//   - path: Path to `go test -json` output file.
//
// # Returns
//
// Passed count, failed count, and any file I/O error.
//
// # Example
//
//	passed, failed, err := countGoTestJSON("unit.json")
//	_, _, _ = passed, failed, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet-report/main.go:217 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func countGoTestJSON(path string) (int, int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, fmt.Errorf("open unit json %q: %w", path, err)
	}
	defer f.Close() // Read-only handle; close error does not alter read contents.

	passed := 0
	failed := 0
	scanner := bufio.NewScanner(io.LimitReader(f, maxReportInputBytes))
	scanner.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var ev goTestEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			continue
		}
		if ev.Test == "" {
			continue
		}
		switch ev.Action {
		case "pass":
			passed++
		case "fail":
			failed++
		}
	}
	if err := scanner.Err(); err != nil {
		return 0, 0, fmt.Errorf("scan unit json %q: %w", path, err)
	}
	return passed, failed, nil
}

// countBenchmarks counts completed `Benchmark*` result lines in `go test -bench`
// output.
//
// # Parameters
//
//   - path: Path to benchmark stdout log.
//
// # Returns
//
// Count of benchmark lines executed and any I/O error.
//
// # Example
//
//	n, err := countBenchmarks("bench.txt")
//	_, _ = n, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet-report/main.go:226 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func countBenchmarks(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, fmt.Errorf("open bench log %q: %w", path, err)
	}
	defer f.Close() // Read-only handle; close error does not alter read contents.

	seen := make(map[string]struct{})
	scanner := bufio.NewScanner(io.LimitReader(f, maxReportInputBytes))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "Benchmark") {
			fields := strings.Fields(line)
			if len(fields) > 0 {
				name := fields[0]
				if idx := strings.LastIndex(name, "-"); idx > 0 {
					name = name[:idx]
				}
				seen[name] = struct{}{}
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return 0, fmt.Errorf("scan bench log %q: %w", path, err)
	}
	return len(seen), nil
}

// loadScaleResults reads all JSON files inside dir into FleetScaleResult values
// sorted ascending by host count.
//
// # Parameters
//
//   - dir: Directory holding per-scale JSON files written by tests/e2e.
//
// # Returns
//
// Sorted slice of reporting.FleetScaleResult or an I/O / JSON error.
//
// # Example
//
//	scales, err := loadScaleResults("/tmp/scales")
//	_, _ = scales, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet-report/main.go:234 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func loadScaleResults(dir string) ([]reporting.FleetScaleResult, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read scales dir %q: %w", dir, err)
	}
	scales := make([]reporting.FleetScaleResult, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		p := filepath.Join(dir, entry.Name())
		var sc reporting.FleetScaleResult
		if err := readBoundedJSON(p, &sc); err != nil {
			return nil, fmt.Errorf("decode scale file %q: %w", p, err)
		}
		scales = append(scales, sc)
	}
	slices.SortFunc(scales, func(a, b reporting.FleetScaleResult) int {
		return a.Hosts - b.Hosts
	})
	return scales, nil
}

// readFeaturesJSON reads and strictly decodes a bounded E2EFeaturesResult JSON file.
//
// # Parameters
//
//   - path: Filesystem path to the JSON features file.
//
// # Returns
//
// Decoded reporting.E2EFeaturesResult or an I/O / JSON error.
//
// # Example
//
//	features, err := readFeaturesJSON("features.json")
//	_, _ = features, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet-report/main.go:242 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func readFeaturesJSON(path string) (reporting.E2EFeaturesResult, error) {
	var features reporting.E2EFeaturesResult
	if err := readBoundedJSON(path, &features); err != nil {
		return reporting.E2EFeaturesResult{}, fmt.Errorf("decode features %q: %w", path, err)
	}
	return features, nil
}

// deriveSecurityChecks builds factual SecurityCheckResult rows directly from
// measured E2E scale outcomes, verified E2E feature flags, race detector
// status, and container teardown verification without assuming any control passed.
//
// # Parameters
//
//   - scales: Measured per-scale E2E outcomes.
//   - features: Measured E2E feature flags loaded from --compile-features-json.
//   - raceClean: True if `go test -race` succeeded.
//   - teardownClean: True if zero E2E containers remained after teardown.
//
// # Returns
//
// Ordered slice of SecurityCheckResult values for SVG rendering.
//
// # Example
//
//	checks := deriveSecurityChecks(scales, features, true, true)
//	_ = checks
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet-report/main.go:249 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func deriveSecurityChecks(
	scales []reporting.FleetScaleResult,
	features reporting.E2EFeaturesResult,
	raceClean bool,
	teardownClean bool,
) []reporting.SecurityCheckResult {
	totalHosts := 0
	pingOK := 0
	dateOK := 0
	lsOK := 0
	idDenied := 0
	for _, sc := range scales {
		totalHosts += sc.Hosts
		pingOK += sc.PingPassed
		dateOK += sc.SudoDatePassed
		lsOK += sc.SudoLsPassed
		idDenied += sc.SudoIDDenied
	}
	hasScales := totalHosts > 0

	return []reporting.SecurityCheckResult{
		{
			Name:   "Host-Key Tamper Rejection",
			Detail: fmt.Sprintf("%d/%d SSH verified; tamper rejected=%t", pingOK, totalHosts, features.TamperRejected),
			Passed: hasScales && pingOK == totalHosts && features.TamperRejected,
		},
		{
			Name:   "Profile & File Copy SHA-256",
			Detail: fmt.Sprintf("sftp sha256=%t · profiles/pipes=%t", features.CopyVerified, features.ProfilePipeScript),
			Passed: features.CopyVerified && features.ProfilePipeScript,
		},
		{
			Name:   "ProxyJump Bastion Tunneling",
			Detail: fmt.Sprintf("bastion tunnel verified=%t", features.ProxyJumpVerified),
			Passed: features.ProxyJumpVerified,
		},
		{
			Name:   "Minimal-Cap Privilege Scopes",
			Detail: fmt.Sprintf("date %d/%d, ls %d/%d pass; id %d/%d denied", dateOK, totalHosts, lsOK, totalHosts, idDenied, totalHosts),
			Passed: hasScales && dateOK == totalHosts && lsOK == totalHosts && idDenied == totalHosts,
		},
		{
			Name:   "True Zero-Cap Kernel Lockout",
			Detail: fmt.Sprintf("cap_drop ALL, no-new-privileges, sudo blocked=%t", features.ZeroCapVerified),
			Passed: features.ZeroCapVerified,
		},
		{
			Name:   "JSONL Audit Log & Race Clean",
			Detail: fmt.Sprintf("race_clean=%t · audit_log=%t", raceClean, features.AuditLogVerified),
			Passed: raceClean && features.AuditLogVerified,
		},
		{
			Name:   "Post-Test Container Teardown",
			Detail: fmt.Sprintf("zero leftover containers=%t", teardownClean),
			Passed: teardownClean,
		},
	}
}

// readReportJSON reads and strictly decodes a bounded VerificationReport JSON file.
//
// # Parameters
//
//   - path: Filesystem path to the JSON report.
//
// # Returns
//
// Decoded reporting.VerificationReport or an error.
//
// # Example
//
//	rep, err := readReportJSON("metrics.json")
//	_, _ = rep, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet-report/main.go:115 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func readReportJSON(path string) (reporting.VerificationReport, error) {
	var rep reporting.VerificationReport
	if err := readBoundedJSON(path, &rep); err != nil {
		return reporting.VerificationReport{}, fmt.Errorf("decode input %q: %w", path, err)
	}
	return rep, nil
}

// readBoundedJSON opens path, enforces maxReportInputBytes using io.LimitReader,
// and decodes a single JSON object into dst with DisallowUnknownFields enabled.
//
// # Parameters
//
//   - path: Filesystem path to JSON file.
//   - dst: Pointer to destination struct.
//
// # Returns
//
// Any open, read, size-limit, or JSON decoding error.
//
// # Example
//
//	var rep reporting.VerificationReport
//	err := readBoundedJSON("metrics.json", &rep)
//	_ = err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet-report/main.go:403 (direct call)
//   - cmd/fleet-report/main.go:438 (direct call)
//   - cmd/fleet-report/main.go:554 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func readBoundedJSON(path string, dst any) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open %q: %w", path, err)
	}
	defer f.Close() // Read-only handle; close error does not alter read contents.

	raw, err := io.ReadAll(io.LimitReader(f, maxReportInputBytes+1))
	if err != nil {
		return fmt.Errorf("read %q: %w", path, err)
	}
	if int64(len(raw)) > maxReportInputBytes {
		return fmt.Errorf("file %q exceeds %d bytes", path, maxReportInputBytes)
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("unexpected trailing JSON value")
		}
		return fmt.Errorf("trailing JSON data: %w", err)
	}
	return nil
}

// writeFileAtomic replaces path atomically via a same-directory temp file,
// explicit Chmod, Sync, Close, and Rename so readers never observe partial SVGs.
//
// # Parameters
//
//   - path: Target output path; parent directories are created with 0755 if absent.
//   - data: Complete file contents to write.
//   - perm: POSIX mode applied to the written file.
//
// # Returns
//
// Any filesystem error; temp file is removed on every error path.
//
// # Example
//
//	err := writeFileAtomic("docs/fleet-verification.svg", svgBytes, 0o644)
//	_ = err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet-report/main.go:148 (direct call)
//   - cmd/fleet-report/main.go:160 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func writeFileAtomic(path string, data []byte, perm os.FileMode) (err error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create output dir %q: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".fleet-report-*")
	if err != nil {
		return fmt.Errorf("create temp file in %q: %w", dir, err)
	}
	tmpName := tmp.Name()
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if _, err = tmp.Write(data); err != nil {
		return fmt.Errorf("write temp file: %w", err)
	}
	if err = tmp.Chmod(perm); err != nil {
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if err = tmp.Sync(); err != nil {
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err = tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err = os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename temp file to %q: %w", path, err)
	}
	return nil
}
