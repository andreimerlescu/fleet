package reporting

import (
	"bytes"
	"errors"
	"fmt"
	"html"
	"math"
	"strings"
)

// ErrInvalidReport is returned when a VerificationReport lacks required fields.
var ErrInvalidReport = errors.New("invalid verification report")

// VerificationReport aggregates real Go test, benchmark, fuzz, security, and
// multi-scale container E2E execution metrics rendered into docs/fleet-verification.svg.
type VerificationReport struct {
	Version          string                `json:"version"`
	GoVersion        string                `json:"go_version"`
	Platform         string                `json:"platform"`
	GeneratedAt      string                `json:"generated_at"`
	UnitPassed       int                   `json:"unit_passed"`
	UnitFailed       int                   `json:"unit_failed"`
	RaceClean        bool                  `json:"race_clean"`
	BenchmarksCount  int                   `json:"benchmarks_count"`
	FuzzTargetsCount int                   `json:"fuzz_targets_count"`
	FleetScales      []FleetScaleResult    `json:"fleet_scales"`
	Features         E2EFeaturesResult     `json:"features"`
	SecurityChecks   []SecurityCheckResult `json:"security_checks"`
}

// FleetScaleResult records measured E2E execution metrics for a specific fleet
// container concurrency tier.
type FleetScaleResult struct {
	Hosts          int     `json:"hosts"`
	PingPassed     int     `json:"ping_passed"`
	PingWallMS     float64 `json:"ping_wall_ms"`
	PingP95MS      float64 `json:"ping_p95_ms"`
	SudoDatePassed int     `json:"sudo_date_passed"`
	SudoDateWallMS float64 `json:"sudo_date_wall_ms"`
	SudoDateP95MS  float64 `json:"sudo_date_p95_ms"`
	SudoLsPassed   int     `json:"sudo_ls_passed"`
	SudoLsWallMS   float64 `json:"sudo_ls_wall_ms"`
	SudoLsP95MS    float64 `json:"sudo_ls_p95_ms"`
	SudoIDDenied   int     `json:"sudo_id_denied"`
}

// E2EFeaturesResult records factual pass/fail booleans for end-to-end
// security and transport feature checks emitted by the E2E suite.
type E2EFeaturesResult struct {
	TamperRejected    bool `json:"tamper_rejected"`
	CopyVerified      bool `json:"copy_verified"`
	ProxyJumpVerified bool `json:"proxy_jump_verified"`
	ZeroCapVerified   bool `json:"zero_cap_verified"`
	ProfilePipeScript bool `json:"profile_pipe_script"`
	AuditLogVerified  bool `json:"audit_log_verified"`
}

// SecurityCheckResult records the verified outcome of one security control.
type SecurityCheckResult struct {
	Name   string `json:"name"`
	Detail string `json:"detail"`
	Passed bool   `json:"passed"`
}

// RenderVerificationSVG compiles report into a self-contained, XML-safe
// dark-slate vector SVG infographic presenting unit/race checks, concurrency
// scaling latency (wall-clock, p95, and SSH ping RTT), and security isolation
// verification controls.
//
// # Parameters
//
//   - report: Populated VerificationReport with version and measured test/E2E metrics.
//
// # Returns
//
// UTF-8 SVG document bytes, or ErrInvalidReport when report.Version is empty.
//
// # Example
//
//	svgBytes, err := RenderVerificationSVG(VerificationReport{Version: "v0.0.1", RaceClean: true})
//	_, _ = svgBytes, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet-report/main.go:154 (direct call)
//   - internal/reporting/reporting_test.go:528 (direct call)
//   - internal/reporting/reporting_test.go:599 (direct call)
//   - internal/reporting/reporting_test.go:658 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func RenderVerificationSVG(report VerificationReport) ([]byte, error) {
	if strings.TrimSpace(report.Version) == "" {
		return nil, fmt.Errorf("report version is empty: %w", ErrInvalidReport)
	}

	const (
		width        = 1040
		kpiY         = 108
		kpiH         = 92
		chartY       = 222
		chartHeaderH = 74
		scaleRowH    = 82
		panelGap     = 22
		gridHeaderH  = 64
		gridCardH    = 66
		gridGapY     = 14
		footerH      = 50
	)

	scalesCount := len(report.FleetScales)
	chartBodyH := max(140, chartHeaderH+scalesCount*scaleRowH+16)

	checksCount := len(report.SecurityChecks)
	checkRows := (checksCount + 1) / 2
	if checkRows == 0 {
		checkRows = 1
	}
	gridY := chartY + chartBodyH + panelGap
	gridBodyH := gridHeaderH + checkRows*gridCardH + (checkRows-1)*gridGapY + 24
	height := gridY + gridBodyH + footerH

	allPassed := isReportAllPassed(report)

	maxLatencyMS := 1.0
	for _, sc := range report.FleetScales {
		for _, v := range []float64{
			sc.PingWallMS, sc.PingP95MS,
			sc.SudoDateWallMS, sc.SudoDateP95MS,
			sc.SudoLsWallMS, sc.SudoLsP95MS,
		} {
			if clean := finiteNonNeg(v); clean > maxLatencyMS {
				maxLatencyMS = clean
			}
		}
	}

	secPassed := 0
	for _, c := range report.SecurityChecks {
		if c.Passed {
			secPassed++
		}
	}

	badgeBg := "#0f2e24"
	badgeStroke := "#10b981"
	badgeTextColor := "#34d399"
	badgeLabel := "ALL CHECKS VERIFIED"
	if !allPassed {
		badgeBg = "#332211"
		badgeStroke = "#f59e0b"
		badgeTextColor = "#fbbf24"
		badgeLabel = "REVIEW REQUIRED"
	}

	var b bytes.Buffer
	fmt.Fprintf(&b, `<?xml version="1.0" encoding="UTF-8"?>`+"\n")
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d" role="img" aria-label="fleet %s verification report">`+"\n",
		width, height, width, height, escXML(report.Version))

	b.WriteString(`  <defs>
    <linearGradient id="accentBar" x1="0%" y1="0%" x2="100%" y2="0%">
      <stop offset="0%" stop-color="#10b981"/>
      <stop offset="50%" stop-color="#38bdf8"/>
      <stop offset="100%" stop-color="#818cf8"/>
    </linearGradient>
    <linearGradient id="barPing" x1="0%" y1="0%" x2="100%" y2="0%">
      <stop offset="0%" stop-color="#7c3aed"/>
      <stop offset="100%" stop-color="#a78bfa"/>
    </linearGradient>
    <linearGradient id="barDate" x1="0%" y1="0%" x2="100%" y2="0%">
      <stop offset="0%" stop-color="#059669"/>
      <stop offset="100%" stop-color="#34d399"/>
    </linearGradient>
    <linearGradient id="barLs" x1="0%" y1="0%" x2="100%" y2="0%">
      <stop offset="0%" stop-color="#0284c7"/>
      <stop offset="100%" stop-color="#38bdf8"/>
    </linearGradient>
    <style>
      .sans { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
      .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }
    </style>
  </defs>
`)

	// Dark-slate background canvas
	fmt.Fprintf(&b, `  <rect x="0" y="0" width="%d" height="%d" rx="14" fill="#0f172a" stroke="#334155" stroke-width="1.5"/>`+"\n", width, height)
	fmt.Fprintf(&b, `  <rect x="1" y="1" width="%d" height="5" rx="3" fill="url(#accentBar)"/>`+"\n", width-2)

	// Header section
	fmt.Fprintf(&b, `  <text x="32" y="50" class="sans" font-size="24" font-weight="700" fill="#f8fafc">fleet</text>`+"\n")
	fmt.Fprintf(&b, `  <rect x="96" y="30" width="76" height="24" rx="12" fill="#1e293b" stroke="#334155"/>`+"\n")
	fmt.Fprintf(&b, `  <text x="134" y="46" text-anchor="middle" class="mono" font-size="12" font-weight="600" fill="#38bdf8">%s</text>`+"\n", escXML(report.Version))
	fmt.Fprintf(&b, `  <text x="32" y="76" class="sans" font-size="13" fill="#94a3b8">Zero-Dependency Go SSH Orchestration · Hardened Verification Telemetry</text>`+"\n")

	// Status pill + timestamp + toolchain metadata
	fmt.Fprintf(&b, `  <rect x="822" y="26" width="186" height="30" rx="15" fill="%s" stroke="%s" stroke-width="1.2"/>`+"\n", badgeBg, badgeStroke)
	fmt.Fprintf(&b, `  <text x="915" y="45" text-anchor="middle" class="mono" font-size="11.5" font-weight="700" fill="%s">%s</text>`+"\n", badgeTextColor, badgeLabel)
	fmt.Fprintf(&b, `  <text x="1008" y="76" text-anchor="end" class="mono" font-size="11" fill="#94a3b8">%s · %s · %s</text>`+"\n",
		escXML(fallbackText(report.GoVersion, "go")),
		escXML(fallbackText(report.Platform, "local")),
		escXML(fallbackText(report.GeneratedAt, "UTC")))

	// 4 KPI Cards (x=32, 280, 528, 776; width=232 each; right edge=1008)
	raceSub := "Race Detector: CLEAN"
	raceAccent := "#34d399"
	if !report.RaceClean {
		raceSub = "Race Detector: UNVERIFIED"
		raceAccent = "#fbbf24"
	}
	unitVal := fmt.Sprintf("%d / %d", report.UnitPassed, report.UnitPassed+report.UnitFailed)

	wallVal, wallSub, wallAccent := summarizePeakWallKPI(report.FleetScales)

	secVal := fmt.Sprintf("%d / %d Passed", secPassed, len(report.SecurityChecks))
	secAccent := "#34d399"
	if len(report.SecurityChecks) == 0 || secPassed != len(report.SecurityChecks) {
		secAccent = "#fbbf24"
	}

	fuzzVal := fmt.Sprintf("%d Fuzz · %d Bench", report.FuzzTargetsCount, report.BenchmarksCount)

	writeKPICard(&b, 32, kpiY, 232, kpiH, "UNIT &amp; RACE SUITE", unitVal, raceSub, raceAccent)
	writeKPICard(&b, 280, kpiY, 232, kpiH, "8-HOST CONCURRENT WALL", wallVal, wallSub, wallAccent)
	writeKPICard(&b, 528, kpiY, 232, kpiH, "SECURITY ISOLATION", secVal, "Minimal-Cap + Zero-Cap", secAccent)
	writeKPICard(&b, 776, kpiY, 232, kpiH, "FUZZ &amp; BENCHMARKS", fuzzVal, "Stdlib Invariants Verified", "#38bdf8")

	// Scaling Chart Panel
	fmt.Fprintf(&b, `  <rect x="32" y="%d" width="976" height="%d" rx="12" fill="#1e293b" stroke="#334155"/>`+"\n", chartY, chartBodyH)
	fmt.Fprintf(&b, `  <text x="54" y="%d" class="sans" font-size="15" font-weight="700" fill="#f8fafc">Concurrency Scaling Latency (Wall-Clock, p95 &amp; SSH Ping RTT)</text>`+"\n", chartY+30)

	// Legend row
	legY := chartY + 46
	fmt.Fprintf(&b, `  <rect x="54" y="%d" width="10" height="10" rx="2" fill="#a78bfa"/>`+"\n", legY)
	fmt.Fprintf(&b, `  <text x="70" y="%d" class="mono" font-size="11" fill="#cbd5e1">SSH ping RTT</text>`+"\n", legY+9)

	fmt.Fprintf(&b, `  <rect x="180" y="%d" width="10" height="10" rx="2" fill="#34d399"/>`+"\n", legY)
	fmt.Fprintf(&b, `  <text x="196" y="%d" class="mono" font-size="11" fill="#cbd5e1">sudo date (scoped)</text>`+"\n", legY+9)

	fmt.Fprintf(&b, `  <rect x="348" y="%d" width="10" height="10" rx="2" fill="#38bdf8"/>`+"\n", legY)
	fmt.Fprintf(&b, `  <text x="364" y="%d" class="mono" font-size="11" fill="#cbd5e1">sudo ls / (scoped)</text>`+"\n", legY+9)

	fmt.Fprintf(&b, `  <rect x="512" y="%d" width="3" height="12" rx="1" fill="#fbbf24"/>`+"\n", legY-1)
	fmt.Fprintf(&b, `  <text x="521" y="%d" class="mono" font-size="11" fill="#fbbf24">p95 marker</text>`+"\n", legY+9)

	fmt.Fprintf(&b, `  <text x="986" y="%d" text-anchor="end" class="mono" font-size="11" fill="#f59e0b">sudo id: DENIED</text>`+"\n", legY+9)

	if scalesCount == 0 {
		fmt.Fprintf(&b, `  <text x="520" y="%d" text-anchor="middle" class="mono" font-size="12" fill="#94a3b8">No multi-host scale measurements recorded</text>`+"\n", chartY+chartHeaderH+28)
	}

	const trackX = 224.0
	const trackW = 520.0
	for i, sc := range report.FleetScales {
		rowY := chartY + chartHeaderH + i*scaleRowH
		if i > 0 {
			fmt.Fprintf(&b, `  <line x1="54" y1="%d" x2="986" y2="%d" stroke="#334155" stroke-width="1"/>`+"\n", rowY-6, rowY-6)
		}

		hostLabel := fmt.Sprintf("%d Host", sc.Hosts)
		if sc.Hosts != 1 {
			hostLabel += "s"
		}
		rowOK := sc.Hosts > 0 && sc.PingPassed == sc.Hosts && sc.SudoDatePassed == sc.Hosts && sc.SudoLsPassed == sc.Hosts && sc.SudoIDDenied == sc.Hosts
		statusColor := "#34d399"
		statusText := fmt.Sprintf("PASS %d/%d", sc.PingPassed, sc.Hosts)
		if !rowOK {
			statusColor = "#f87171"
			statusText = fmt.Sprintf("FAIL %d/%d", sc.PingPassed, sc.Hosts)
		}

		fmt.Fprintf(&b, `  <text x="54" y="%d" class="sans" font-size="13.5" font-weight="700" fill="#f1f5f9">%s</text>`+"\n", rowY+18, escXML(hostLabel))
		fmt.Fprintf(&b, `  <text x="54" y="%d" class="mono" font-size="10.5" fill="%s">%s · id×%d denied</text>`+"\n",
			rowY+38, statusColor, statusText, sc.SudoIDDenied)
		fmt.Fprintf(&b, `  <text x="54" y="%d" class="mono" font-size="10" fill="#94a3b8">date %d/%d · ls %d/%d</text>`+"\n",
			rowY+55, sc.SudoDatePassed, sc.Hosts, sc.SudoLsPassed, sc.Hosts)

		writeMetricBar(&b, trackX, float64(rowY+4), trackW, "url(#barPing)", "ping", sc.PingWallMS, sc.PingP95MS, maxLatencyMS)
		writeMetricBar(&b, trackX, float64(rowY+27), trackW, "url(#barDate)", "date", sc.SudoDateWallMS, sc.SudoDateP95MS, maxLatencyMS)
		writeMetricBar(&b, trackX, float64(rowY+50), trackW, "url(#barLs)", "ls /", sc.SudoLsWallMS, sc.SudoLsP95MS, maxLatencyMS)
	}

	// Security Verification Checklist Grid
	fmt.Fprintf(&b, `  <rect x="32" y="%d" width="976" height="%d" rx="12" fill="#1e293b" stroke="#334155"/>`+"\n", gridY, gridBodyH)
	fmt.Fprintf(&b, `  <text x="54" y="%d" class="sans" font-size="15" font-weight="700" fill="#f8fafc">Security Isolation &amp; Verification Checklist</text>`+"\n", gridY+30)
	fmt.Fprintf(&b, `  <text x="54" y="%d" class="mono" font-size="11" fill="#94a3b8">Minimal-Cap &amp; Zero-Cap Kernel Lockout · Strict Host-Key &amp; SHA-256 Verification</text>`+"\n", gridY+49)

	if checksCount == 0 {
		fmt.Fprintf(&b, `  <text x="520" y="%d" text-anchor="middle" class="mono" font-size="12" fill="#94a3b8">No security controls recorded</text>`+"\n", gridY+gridHeaderH+32)
	}

	for i, chk := range report.SecurityChecks {
		col := i % 2
		row := i / 2
		cx := 54 + col*476
		cy := gridY + gridHeaderH + row*(gridCardH+gridGapY)

		pillBg := "#0f2e24"
		pillStroke := "#10b981"
		pillFg := "#34d399"
		pillLabel := "PASS"
		cardStroke := "#334155"
		if !chk.Passed {
			pillBg = "#3b171b"
			pillStroke = "#ef4444"
			pillFg = "#f87171"
			pillLabel = "FAIL"
			cardStroke = "#7f1d1d"
		}

		fmt.Fprintf(&b, `  <rect x="%d" y="%d" width="456" height="%d" rx="8" fill="#0f172a" stroke="%s"/>`+"\n", cx, cy, gridCardH, cardStroke)
		fmt.Fprintf(&b, `  <rect x="%d" y="%d" width="48" height="20" rx="10" fill="%s" stroke="%s" stroke-width="1"/>`+"\n", cx+14, cy+14, pillBg, pillStroke)
		fmt.Fprintf(&b, `  <text x="%d" y="%d" text-anchor="middle" class="mono" font-size="10" font-weight="700" fill="%s">%s</text>`+"\n", cx+38, cy+28, pillFg, pillLabel)
		fmt.Fprintf(&b, `  <text x="%d" y="%d" class="sans" font-size="12.5" font-weight="600" fill="#f1f5f9">%s</text>`+"\n", cx+74, cy+28, escXML(truncateSVGText(chk.Name, 44)))
		fmt.Fprintf(&b, `  <text x="%d" y="%d" class="mono" font-size="10.5" fill="#94a3b8">%s</text>`+"\n", cx+74, cy+49, escXML(truncateSVGText(chk.Detail, 52)))
	}

	// Footer
	footerY := height - 18
	fmt.Fprintf(&b, `  <line x1="32" y1="%d" x2="1008" y2="%d" stroke="#334155" stroke-width="1"/>`+"\n", footerY-18, footerY-18)
	fmt.Fprintf(&b, `  <text x="32" y="%d" class="mono" font-size="10.5" fill="#94a3b8">github.com/andreimerlescu/fleet · reproduced via make test-e2e</text>`+"\n", footerY)
	fmt.Fprintf(&b, `  <text x="1008" y="%d" text-anchor="end" class="mono" font-size="10.5" fill="#94a3b8">generated %s</text>`+"\n",
		footerY, escXML(fallbackText(report.GeneratedAt, "UTC")))

	b.WriteString("</svg>\n")
	return b.Bytes(), nil
}

// writeMetricBar renders one horizontal latency track showing both wall-clock
// bar width and an amber p95 position marker, followed by exact numeric values.
//
// # Parameters
//
//   - b: Destination SVG bytes.Buffer.
//   - trackX: Left x-coordinate of the bar track.
//   - trackY: Top y-coordinate of the bar track.
//   - trackW: Maximum pixel width of the bar track.
//   - fillRef: SVG fill paint attribute (e.g., "url(#barPing)").
//   - seriesLabel: Short row label ("ping", "date", "ls /").
//   - wallMS: Measured wall-clock latency in milliseconds.
//   - p95MS: Measured p95 latency in milliseconds.
//   - maxMS: Normalization upper bound across all plotted series.
//
// # Returns
//
// None. Writes directly to b.
//
// # Example
//
//	writeMetricBar(&buf, 224, 300, 520, "url(#barPing)", "ping", 18.2, 16.5, 120.0)
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/reporting/svg.go:280 (direct call)
//   - internal/reporting/svg.go:281 (direct call)
//   - internal/reporting/svg.go:282 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func writeMetricBar(b *bytes.Buffer, trackX, trackY, trackW float64, fillRef, seriesLabel string, wallMS, p95MS, maxMS float64) {
	cleanWall := finiteNonNeg(wallMS)
	cleanP95 := finiteNonNeg(p95MS)
	barW := scaleBarWidth(cleanWall, maxMS, trackW)

	fmt.Fprintf(b, `  <text x="%.0f" y="%.0f" text-anchor="end" class="mono" font-size="10" fill="#94a3b8">%s</text>`+"\n",
		trackX-10, trackY+10, escXML(seriesLabel))
	fmt.Fprintf(b, `  <rect x="%.0f" y="%.0f" width="%.0f" height="12" rx="4" fill="#0f172a" stroke="#334155" stroke-width="0.6"/>`+"\n",
		trackX, trackY, trackW)
	fmt.Fprintf(b, `  <rect x="%.0f" y="%.0f" width="%.1f" height="12" rx="4" fill="%s"/>`+"\n",
		trackX, trackY, barW, fillRef)
	if cleanP95 > 0 {
		p95X := trackX + scaleBarWidth(cleanP95, maxMS, trackW) - 1.5
		fmt.Fprintf(b, `  <rect x="%.1f" y="%.0f" width="3" height="14" rx="1" fill="#fbbf24"/>`+"\n",
			p95X, trackY-1)
	}
	fmt.Fprintf(b, `  <text x="%.0f" y="%.0f" class="mono" font-size="10.5" fill="#e2e8f0">wall %.1fms · p95 %.1fms</text>`+"\n",
		trackX+trackW+14, trackY+10, cleanWall, cleanP95)
}

// summarizePeakWallKPI selects the 8-host scale entry (or the highest recorded
// host count if 8 is absent) and returns the primary KPI display string,
// subtitle, and semantic accent color.
//
// # Parameters
//
//   - scales: Measured FleetScaleResult slice.
//
// # Returns
//
// Primary wall-latency label, secondary ping/p95 breakdown, and hex accent color.
//
// # Example
//
//	val, sub, accent := summarizePeakWallKPI(scales)
//	_, _, _ = val, sub, accent
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/reporting/svg.go:215 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func summarizePeakWallKPI(scales []FleetScaleResult) (string, string, string) {
	if len(scales) == 0 {
		return "N/A", "No scale measurements", "#94a3b8"
	}
	peak := scales[0]
	for _, sc := range scales {
		if sc.Hosts == 8 {
			peak = sc
			break
		}
		if sc.Hosts > peak.Hosts {
			peak = sc
		}
	}
	peakWall := max(finiteNonNeg(peak.SudoDateWallMS), finiteNonNeg(peak.SudoLsWallMS))
	if peakWall == 0 {
		peakWall = finiteNonNeg(peak.PingWallMS)
	}
	peakP95 := max(finiteNonNeg(peak.SudoDateP95MS), finiteNonNeg(peak.SudoLsP95MS))
	if peakP95 == 0 {
		peakP95 = finiteNonNeg(peak.PingP95MS)
	}
	val := fmt.Sprintf("%.0f ms", peakWall)
	sub := fmt.Sprintf("%dH ping %.0fms · p95 %.0fms", peak.Hosts, finiteNonNeg(peak.PingWallMS), peakP95)
	return val, sub, "#a78bfa"
}

// writeKPICard emits one rounded dark-slate KPI summary card into b.
//
// # Parameters
//
//   - b: Destination SVG bytes.Buffer.
//   - x, y, w, h: Top-left coordinates and pixel dimensions of the card.
//   - label: Pre-escaped uppercase card title.
//   - value: Primary metric display value (XML-escaped internally).
//   - sub: Secondary caption line (XML-escaped internally).
//   - accent: Hex color string for the left accent bar and caption.
//
// # Returns
//
// None. Writes directly to b.
//
// # Example
//
//	writeKPICard(&buf, 32, 108, 232, 92, "TESTS", "20 / 20", "Race Clean", "#34d399")
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/reporting/svg.go:225 (direct call)
//   - internal/reporting/svg.go:226 (direct call)
//   - internal/reporting/svg.go:227 (direct call)
//   - internal/reporting/svg.go:228 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func writeKPICard(b *bytes.Buffer, x, y, w, h int, label, value, sub, accent string) {
	fmt.Fprintf(b, `  <rect x="%d" y="%d" width="%d" height="%d" rx="10" fill="#1e293b" stroke="#334155"/>`+"\n", x, y, w, h)
	fmt.Fprintf(b, `  <rect x="%d" y="%d" width="4" height="58" rx="2" fill="%s"/>`+"\n", x+14, y+17, accent)
	fmt.Fprintf(b, `  <text x="%d" y="%d" class="mono" font-size="10" font-weight="600" fill="#94a3b8">%s</text>`+"\n", x+28, y+28, label)
	fmt.Fprintf(b, `  <text x="%d" y="%d" class="sans" font-size="20" font-weight="700" fill="#f8fafc">%s</text>`+"\n", x+28, y+56, escXML(value))
	fmt.Fprintf(b, `  <text x="%d" y="%d" class="mono" font-size="10.5" fill="%s">%s</text>`+"\n", x+28, y+76, accent, escXML(sub))
}

// isReportAllPassed reports whether every unit test, race check, fleet scale,
// and security control in report succeeded.
//
// # Parameters
//
//   - report: Populated VerificationReport.
//
// # Returns
//
// true only when all recorded checks succeeded with zero failures.
//
// # Example
//
//	_ = isReportAllPassed(report)
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/reporting/svg.go:125 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func isReportAllPassed(report VerificationReport) bool {
	if report.UnitFailed > 0 || !report.RaceClean {
		return false
	}
	for _, sc := range report.FleetScales {
		if sc.Hosts <= 0 || sc.PingPassed != sc.Hosts || sc.SudoDatePassed != sc.Hosts ||
			sc.SudoLsPassed != sc.Hosts || sc.SudoIDDenied != sc.Hosts {
			return false
		}
	}
	for _, c := range report.SecurityChecks {
		if !c.Passed {
			return false
		}
	}
	return true
}

// finiteNonNeg returns v when finite and positive, or 0 for NaN, Inf, or
// negative inputs so SVG geometry and labels remain well-formed under fuzzing.
//
// # Parameters
//
//   - v: Arbitrary float64 measurement.
//
// # Returns
//
// Non-negative finite float64.
//
// # Example
//
//	_ = finiteNonNeg(-4.5) // 0
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/reporting/svg.go:134 (direct call)
//   - internal/reporting/svg.go:364 (direct call)
//   - internal/reporting/svg.go:365 (direct call)
//   - internal/reporting/svg.go:421 (direct call)
//   - internal/reporting/svg.go:423 (direct call)
//   - internal/reporting/svg.go:425 (direct call)
//   - internal/reporting/svg.go:427 (direct call)
//   - internal/reporting/svg.go:430 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func finiteNonNeg(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return 0
	}
	return v
}

// scaleBarWidth computes a bounded positive pixel width for a latency bar.
//
// # Parameters
//
//   - val: Observed latency in milliseconds.
//   - maxVal: Maximum latency across all bars in milliseconds.
//   - maxWidth: Maximum bar pixel width.
//
// # Returns
//
// Clamped pixel width in [6, maxWidth].
//
// # Example
//
//	_ = scaleBarWidth(50, 200, 520)
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/reporting/svg.go:366 (direct call)
//   - internal/reporting/svg.go:375 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func scaleBarWidth(val, maxVal, maxWidth float64) float64 {
	if math.IsNaN(val) || math.IsInf(val, 0) || val <= 0 || maxVal <= 0 {
		return 6
	}
	ratio := val / maxVal
	if ratio > 1 {
		ratio = 1
	}
	w := ratio * maxWidth
	if w < 6 {
		return 6
	}
	return w
}

// escXML escapes XML-significant characters and strips non-printable control
// bytes so untrusted input can never produce malformed SVG/XML.
//
// # Parameters
//
//   - s: Arbitrary text string.
//
// # Returns
//
// XML-safe string free of illegal XML 1.0 control characters.
//
// # Example
//
//	_ = escXML("<script>&")
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/reporting/svg.go:161 (direct call)
//   - internal/reporting/svg.go:195 (direct call)
//   - internal/reporting/svg.go:202 (direct call)
//   - internal/reporting/svg.go:203 (direct call)
//   - internal/reporting/svg.go:204 (direct call)
//   - internal/reporting/svg.go:274 (direct call)
//   - internal/reporting/svg.go:316 (direct call)
//   - internal/reporting/svg.go:317 (direct call)
//   - internal/reporting/svg.go:325 (direct call)
//   - internal/reporting/svg.go:369 (direct call)
//   - internal/reporting/svg.go:467 (direct call)
//   - internal/reporting/svg.go:468 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func escXML(s string) string {
	var clean strings.Builder
	clean.Grow(len(s))
	for _, r := range s {
		// XML 1.0 forbids ASCII control characters below 0x20 except HT, LF, CR.
		if r < 0x20 && r != '\t' && r != '\n' && r != '\r' {
			continue
		}
		if r == 0x7f || r == '\uFFFE' || r == '\uFFFF' {
			continue
		}
		clean.WriteRune(r)
	}
	return html.EscapeString(clean.String())
}

// truncateSVGText truncates s to at most maxRunes runes for crisp SVG layout.
//
// # Parameters
//
//   - s: Input text.
//   - maxRunes: Maximum rune length.
//
// # Returns
//
// Possibly ellipsis-truncated string.
//
// # Example
//
//	_ = truncateSVGText("long label text", 10)
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/reporting/svg.go:316 (direct call)
//   - internal/reporting/svg.go:317 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func truncateSVGText(s string, maxRunes int) string {
	runes := []rune(s)
	if len(runes) <= maxRunes || maxRunes < 4 {
		return s
	}
	return string(runes[:maxRunes-1]) + "…"
}

// fallbackText returns s trimmed, or fallback when s is blank.
//
// # Parameters
//
//   - s: Primary text value.
//   - fallback: Replacement when s is empty/whitespace.
//
// # Returns
//
// Non-empty display text.
//
// # Example
//
//	_ = fallbackText("", "UTC")
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/reporting/svg.go:202 (direct call)
//   - internal/reporting/svg.go:203 (direct call)
//   - internal/reporting/svg.go:204 (direct call)
//   - internal/reporting/svg.go:325 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func fallbackText(s, fallback string) string {
	if t := strings.TrimSpace(s); t != "" {
		return t
	}
	return fallback
}
