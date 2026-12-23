// Package reporting renders presentation DTOs for fleet CLI output (pretty,
// table, JSON, JSONL) and generates the deterministic vector SVG verification
// infographic written to docs/fleet-verification.svg.
package reporting

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/andreimerlescu/fleet/internal/execution"
	"github.com/andreimerlescu/fleet/internal/infra/discovery"
	"github.com/andreimerlescu/fleet/internal/inventory"
	"github.com/andreimerlescu/fleet/internal/security"
)

// ErrUnsupportedFormat is returned when a caller requests an unknown output format.
var ErrUnsupportedFormat = errors.New("unsupported output format")

// Format identifies a supported CLI output encoding.
type Format string

const (
	FormatPretty Format = "pretty"
	FormatTable  Format = "table"
	FormatJSON   Format = "json"
	FormatJSONL  Format = "jsonl"
)

const (
	ansiReset   = "\x1b[0m"
	ansiDim     = "\x1b[2m"
	ansiRed     = "\x1b[31m"
	ansiEmerald = "\x1b[32m"
	ansiAmber   = "\x1b[33m"
)

// RenderOptions configures optional terminal presentation behavior such as
// ANSI semantic color highlighting for pretty and table output formats.
type RenderOptions struct {
	Color bool
}

// ShouldUseColor reports whether ANSI color output should be enabled for w.
// Color is disabled when noColor is true, when NO_COLOR is set to a non-empty
// value, or when w is not an *os.File referring to a character device (TTY).
//
// # Parameters
//
//   - w: Destination io.Writer (typically os.Stdout or os.Stderr).
//   - noColor: Explicit caller opt-out (such as a --no-color CLI flag).
//
// # Returns
//
// true only when w is a TTY character device and neither noColor nor NO_COLOR
// suppresses ANSI styling.
//
// # Example
//
//	opts := RenderOptions{Color: ShouldUseColor(os.Stdout, false)}
//	_ = opts
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_copy.go:194 (direct call)
//   - cmd/fleet/cmd_list.go:95 (direct call)
//   - cmd/fleet/cmd_list.go:227 (direct call)
//   - cmd/fleet/cmd_list.go:328 (direct call)
//   - cmd/fleet/cmd_ping.go:139 (direct call)
//   - cmd/fleet/cmd_run.go:229 (direct call)
//   - internal/reporting/reporting_test.go:217 (direct call)
//   - internal/reporting/reporting_test.go:220 (direct call)
//   - internal/reporting/reporting_test.go:229 (direct call)
//   - internal/reporting/reporting_test.go:232 (direct call)
//   - internal/reporting/reporting_test.go:237 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func ShouldUseColor(w io.Writer, noColor bool) bool {
	if noColor {
		return false
	}
	if val, ok := os.LookupEnv("NO_COLOR"); ok && val != "" {
		return false
	}
	f, ok := w.(*os.File)
	if !ok || f == nil {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

// ParseFormat normalizes and validates a format flag string.
//
// # Parameters
//
//   - raw: Format name ("pretty", "table", "json", "jsonl"); empty defaults to FormatPretty.
//
// # Returns
//
// Validated Format constant, or ErrUnsupportedFormat.
//
// # Example
//
//	f, err := ParseFormat("json")
//	_, _ = f, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_copy.go:108 (direct call)
//   - cmd/fleet/cmd_list.go:89 (direct call)
//   - cmd/fleet/cmd_list.go:179 (direct call)
//   - cmd/fleet/cmd_list.go:322 (direct call)
//   - cmd/fleet/cmd_ping.go:70 (direct call)
//   - cmd/fleet/cmd_run.go:101 (direct call)
//   - cmd/fleet/cmd_trust.go:94 (direct call)
//   - internal/reporting/reporting_test.go:40 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func ParseFormat(raw string) (Format, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "pretty":
		return FormatPretty, nil
	case "table":
		return FormatTable, nil
	case "json":
		return FormatJSON, nil
	case "jsonl":
		return FormatJSONL, nil
	default:
		return "", fmt.Errorf("format %q (allowed: pretty, table, json, jsonl): %w", raw, ErrUnsupportedFormat)
	}
}

// RunDTO is the stable external JSON presentation projection of an
// execution.RunSnapshot.
type RunDTO struct {
	RunID      string          `json:"run_id"`
	Fleet      string          `json:"fleet"`
	Mode       string          `json:"mode"`
	Command    string          `json:"command,omitempty"`
	Status     string          `json:"status"`
	StartedAt  time.Time       `json:"started_at"`
	FinishedAt time.Time       `json:"finished_at"`
	Summary    SummaryDTO      `json:"summary"`
	Results    []HostResultDTO `json:"results"`
}

// SummaryDTO projects aggregate execution counts and latency metrics in milliseconds.
type SummaryDTO struct {
	Total     int     `json:"total"`
	Succeeded int     `json:"succeeded"`
	Failed    int     `json:"failed"`
	TimedOut  int     `json:"timed_out"`
	Cancelled int     `json:"cancelled"`
	DryRun    int     `json:"dry_run"`
	Denied    int     `json:"denied"`
	WallMS    float64 `json:"wall_ms"`
	MinMS     float64 `json:"min_ms"`
	P50MS     float64 `json:"p50_ms"`
	P95MS     float64 `json:"p95_ms"`
	MaxMS     float64 `json:"max_ms"`
}

// HostResultDTO projects a single host execution outcome for JSON/JSONL output.
type HostResultDTO struct {
	HostID          string  `json:"host_id"`
	Address         string  `json:"address"`
	Username        string  `json:"username"`
	Status          string  `json:"status"`
	ExitCode        int     `json:"exit_code"`
	DurationMS      float64 `json:"duration_ms"`
	Stdout          string  `json:"stdout,omitempty"`
	Stderr          string  `json:"stderr,omitempty"`
	StdoutTruncated bool    `json:"stdout_truncated,omitempty"`
	StderrTruncated bool    `json:"stderr_truncated,omitempty"`
	Error           string  `json:"error,omitempty"`
}

// CopyRunDTO is the stable external JSON presentation projection of an
// execution.CopyRunSnapshot.
type CopyRunDTO struct {
	RunID      string          `json:"run_id"`
	Fleet      string          `json:"fleet"`
	LocalPath  string          `json:"local_path"`
	RemotePath string          `json:"remote_path"`
	Mode       string          `json:"mode"`
	Status     string          `json:"status"`
	StartedAt  time.Time       `json:"started_at"`
	FinishedAt time.Time       `json:"finished_at"`
	Summary    CopySummaryDTO  `json:"summary"`
	Results    []CopyResultDTO `json:"results"`
}

// CopySummaryDTO projects aggregate file copy counts and latency metrics in milliseconds.
type CopySummaryDTO struct {
	Total     int     `json:"total"`
	Succeeded int     `json:"succeeded"`
	Failed    int     `json:"failed"`
	TimedOut  int     `json:"timed_out"`
	Cancelled int     `json:"cancelled"`
	DryRun    int     `json:"dry_run"`
	WallMS    float64 `json:"wall_ms"`
	MinMS     float64 `json:"min_ms"`
	P50MS     float64 `json:"p50_ms"`
	P95MS     float64 `json:"p95_ms"`
	MaxMS     float64 `json:"max_ms"`
}

// CopyResultDTO projects a single host file copy outcome for JSON/JSONL output.
type CopyResultDTO struct {
	HostID      string  `json:"host_id"`
	Address     string  `json:"address"`
	Username    string  `json:"username"`
	Status      string  `json:"status"`
	BytesCopied int64   `json:"bytes_copied"`
	SHA256      string  `json:"sha256,omitempty"`
	RemotePath  string  `json:"remote_path,omitempty"`
	DurationMS  float64 `json:"duration_ms"`
	Error       string  `json:"error,omitempty"`
}

// FleetDTO projects an inventory.Fleet for JSON display without exposing secrets.
type FleetDTO struct {
	Name  string    `json:"name"`
	Count int       `json:"count"`
	Hosts []HostDTO `json:"hosts"`
}

// HostDTO projects a single inventory.Host entity.
type HostDTO struct {
	ID       string            `json:"id"`
	Address  string            `json:"address"`
	Username string            `json:"username"`
	Groups   []string          `json:"groups,omitempty"`
	Tags     map[string]string `json:"tags,omitempty"`
}

// RenderRun writes snap to w using the requested output format with ANSI color
// disabled.
//
// # Parameters
//
//   - w: Destination io.Writer (typically os.Stdout). Must be non-nil.
//   - snap: Completed immutable execution.RunSnapshot.
//   - format: Output format constant.
//
// # Returns
//
// Any write or encoding error, or ErrUnsupportedFormat.
//
// # Example
//
//	if err := RenderRun(os.Stdout, snap, FormatPretty); err != nil {
//	    return err
//	}
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/reporting/reporting_test.go:136 (direct call)
//   - internal/reporting/reporting_test.go:177 (direct call)
//   - internal/reporting/reporting_test.go:180 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func RenderRun(w io.Writer, snap execution.RunSnapshot, format Format) error {
	return RenderRunWithOptions(w, snap, format, RenderOptions{})
}

// RenderRunWithOptions writes snap to w using the requested format and terminal
// color options. ANSI colors are emitted only in FormatPretty and FormatTable
// when opts.Color is true.
//
// # Parameters
//
//   - w: Destination io.Writer. Must be non-nil.
//   - snap: Completed immutable execution.RunSnapshot.
//   - format: Output format constant.
//   - opts: Presentation options controlling ANSI color output.
//
// # Returns
//
// Any write or encoding error, or ErrUnsupportedFormat.
//
// # Example
//
//	opts := RenderOptions{Color: ShouldUseColor(os.Stdout, false)}
//	if err := RenderRunWithOptions(os.Stdout, snap, FormatPretty, opts); err != nil {
//	    return err
//	}
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_ping.go:141 (direct call)
//   - cmd/fleet/cmd_run.go:231 (direct call)
//   - internal/reporting/renderer.go:282 (direct call)
//   - internal/reporting/reporting_test.go:158 (direct call)
//   - internal/reporting/reporting_test.go:164 (direct call)
//   - internal/reporting/reporting_test.go:170 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func RenderRunWithOptions(w io.Writer, snap execution.RunSnapshot, format Format, opts RenderOptions) error {
	if w == nil {
		return errors.New("render run: destination writer is nil")
	}
	switch format {
	case FormatPretty:
		return renderRunPretty(w, snap, opts)
	case FormatTable:
		return renderRunTable(w, snap, opts)
	case FormatJSON:
		return renderRunJSON(w, snap)
	case FormatJSONL:
		return renderRunJSONL(w, snap)
	default:
		return fmt.Errorf("render run format %q: %w", format, ErrUnsupportedFormat)
	}
}

// RenderCopyRun writes snap to w using the requested output format with ANSI
// color disabled.
//
// # Parameters
//
//   - w: Destination io.Writer. Must be non-nil.
//   - snap: Completed immutable execution.CopyRunSnapshot.
//   - format: Output format constant.
//
// # Returns
//
// Any write or encoding error, or ErrUnsupportedFormat.
//
// # Example
//
//	if err := RenderCopyRun(os.Stdout, snap, FormatTable); err != nil {
//	    return err
//	}
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/reporting/reporting_test.go:303 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func RenderCopyRun(w io.Writer, snap execution.CopyRunSnapshot, format Format) error {
	return RenderCopyRunWithOptions(w, snap, format, RenderOptions{})
}

// RenderCopyRunWithOptions writes a completed file copy run snapshot to w,
// showing per-host bytes transferred, SHA-256 prefix, latency, and status
// across pretty, table, JSON, and JSONL formats.
//
// # Parameters
//
//   - w: Destination io.Writer. Must be non-nil.
//   - snap: Completed immutable execution.CopyRunSnapshot.
//   - format: Output format constant.
//   - opts: Presentation options controlling ANSI color output.
//
// # Returns
//
// Any write or encoding error, or ErrUnsupportedFormat.
//
// # Example
//
//	opts := RenderOptions{Color: ShouldUseColor(os.Stdout, false)}
//	if err := RenderCopyRunWithOptions(os.Stdout, snap, FormatPretty, opts); err != nil {
//	    return err
//	}
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_copy.go:196 (direct call)
//   - internal/reporting/renderer.go:364 (direct call)
//   - internal/reporting/reporting_test.go:325 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func RenderCopyRunWithOptions(w io.Writer, snap execution.CopyRunSnapshot, format Format, opts RenderOptions) error {
	if w == nil {
		return errors.New("render copy run: destination writer is nil")
	}
	switch format {
	case FormatPretty:
		return renderCopyRunPretty(w, snap, opts)
	case FormatTable:
		return renderCopyRunTable(w, snap, opts)
	case FormatJSON:
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(toCopyRunDTO(snap))
	case FormatJSONL:
		dto := toCopyRunDTO(snap)
		enc := json.NewEncoder(w)
		for _, res := range dto.Results {
			if err := enc.Encode(res); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("render copy run format %q: %w", format, ErrUnsupportedFormat)
	}
}

// RenderFleet writes an inventory.Fleet summary to w in pretty, table, JSON,
// or JSONL format with ANSI color disabled.
//
// # Parameters
//
//   - w: Destination io.Writer.
//   - fl: Validated inventory.Fleet.
//   - format: Output format constant.
//
// # Returns
//
// Any write or encoding error, or ErrUnsupportedFormat.
//
// # Example
//
//	if err := RenderFleet(os.Stdout, fl, FormatTable); err != nil {
//	    return err
//	}
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/reporting/reporting_test.go:189 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func RenderFleet(w io.Writer, fl inventory.Fleet, format Format) error {
	return RenderFleetWithOptions(w, fl, format, RenderOptions{})
}

// RenderFleetWithOptions writes an inventory.Fleet summary to w in pretty,
// table, JSON, or JSONL format with optional ANSI terminal styling.
//
// # Parameters
//
//   - w: Destination io.Writer. Must be non-nil.
//   - fl: Validated inventory.Fleet.
//   - format: Output format constant.
//   - opts: Presentation options controlling ANSI color output.
//
// # Returns
//
// Any write or encoding error, or ErrUnsupportedFormat.
//
// # Example
//
//	opts := RenderOptions{Color: ShouldUseColor(os.Stdout, false)}
//	if err := RenderFleetWithOptions(os.Stdout, fl, FormatTable, opts); err != nil {
//	    return err
//	}
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_list.go:118 (direct call)
//   - internal/reporting/renderer.go:452 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func RenderFleetWithOptions(w io.Writer, fl inventory.Fleet, format Format, opts RenderOptions) error {
	if w == nil {
		return errors.New("render fleet: destination writer is nil")
	}
	dto := toFleetDTO(fl)
	switch format {
	case FormatJSON:
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(dto)
	case FormatJSONL:
		enc := json.NewEncoder(w)
		for _, h := range dto.Hosts {
			if err := enc.Encode(h); err != nil {
				return err
			}
		}
		return nil
	case FormatPretty, FormatTable:
		title := fmt.Sprintf("Fleet: %s (%d hosts)", dto.Name, dto.Count)
		if opts.Color {
			title = colorWrap(title, ansiDim, true)
		}
		if _, err := fmt.Fprintln(w, title); err != nil {
			return err
		}
		rows := make([][]tableCell, 0, len(dto.Hosts))
		for _, h := range dto.Hosts {
			groups := strings.Join(h.Groups, ",")
			if groups == "" {
				groups = "-"
			}
			rows = append(rows, []tableCell{
				{text: h.ID},
				{text: h.Address},
				{text: h.Username},
				{text: groups},
				{text: formatTags(h.Tags)},
			})
		}
		return writeAlignedTable(w, []string{"ID", "ADDRESS", "USER", "GROUPS", "TAGS"}, rows, opts.Color)
	default:
		return fmt.Errorf("render fleet format %q: %w", format, ErrUnsupportedFormat)
	}
}

// RenderWorkspaceReport writes a zero-index IaC discovery WorkspaceReport to w
// with ANSI color disabled.
//
// # Parameters
//
//   - w: Destination io.Writer. Must be non-nil.
//   - report: Completed discovery.WorkspaceReport.
//   - format: Output format constant.
//
// # Returns
//
// Any write or encoding error, or ErrUnsupportedFormat.
//
// # Example
//
//	if err := RenderWorkspaceReport(os.Stdout, report, FormatTable); err != nil {
//	    return err
//	}
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/reporting/reporting_test.go:398 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func RenderWorkspaceReport(w io.Writer, report discovery.WorkspaceReport, format Format) error {
	return RenderWorkspaceReportWithOptions(w, report, format, RenderOptions{})
}

// RenderWorkspaceReportWithOptions writes a discovery.WorkspaceReport to w,
// presenting discovered hosts, provider, readiness state, endpoint, and
// concrete NextAction across pretty, table, JSON, and JSONL formats.
//
// # Parameters
//
//   - w: Destination io.Writer. Must be non-nil.
//   - report: Completed discovery.WorkspaceReport.
//   - format: Output format constant.
//   - opts: Presentation options controlling ANSI color output.
//
// # Returns
//
// Any write or encoding error, or ErrUnsupportedFormat.
//
// # Example
//
//	opts := RenderOptions{Color: ShouldUseColor(os.Stdout, false)}
//	if err := RenderWorkspaceReportWithOptions(os.Stdout, report, FormatPretty, opts); err != nil {
//	    return err
//	}
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_list.go:410 (direct call)
//   - internal/reporting/renderer.go:557 (direct call)
//   - internal/reporting/reporting_test.go:417 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func RenderWorkspaceReportWithOptions(w io.Writer, report discovery.WorkspaceReport, format Format, opts RenderOptions) error {
	if w == nil {
		return errors.New("render workspace report: destination writer is nil")
	}
	switch format {
	case FormatJSON:
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	case FormatJSONL:
		enc := json.NewEncoder(w)
		for _, h := range report.Hosts {
			if err := enc.Encode(h); err != nil {
				return err
			}
		}
		return nil
	case FormatPretty:
		return renderWorkspacePretty(w, report, opts)
	case FormatTable:
		return renderWorkspaceTable(w, report, opts)
	default:
		return fmt.Errorf("render workspace report format %q: %w", format, ErrUnsupportedFormat)
	}
}

// FormatTraceLine formats a single bash-style trace line (`+ [stage target] detail`)
// while stripping line breaks and redacting every non-zero secret value.
//
// # Parameters
//
//   - stage: Short lifecycle stage label (for example, "ssh", "sftp", "discover").
//   - target: Target identifier (such as host address or provider name); omitted if empty.
//   - detail: Operation summary string.
//   - secrets: Optional sensitive security.Secret values to scrub with security.Placeholder.
//
// # Returns
//
// Single-line trace string free of raw secret bytes and embedded newlines.
//
// # Example
//
//	line := FormatTraceLine("ssh", "127.0.0.1:2201", "exec exit=0 14ms", passphrase)
//	fmt.Fprintln(os.Stderr, line)
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/fleet/cmd_copy.go:142 (direct call)
//   - cmd/fleet/cmd_copy.go:190 (direct call)
//   - cmd/fleet/cmd_list.go:393 (direct call)
//   - cmd/fleet/cmd_ping.go:135 (direct call)
//   - cmd/fleet/cmd_run.go:180 (direct call)
//   - cmd/fleet/cmd_run.go:225 (direct call)
//   - cmd/fleet/flags.go:425 (direct call)
//   - cmd/fleet/flags.go:484 (direct call)
//   - internal/reporting/reporting_test.go:70 (direct call)
//   - internal/reporting/reporting_test.go:449 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func FormatTraceLine(stage, target, detail string, secrets ...security.Secret) string {
	// Redact secrets before normalizing whitespace so multi-line secrets are
	// replaced atomically rather than split into unredacted fragments.
	cleanStage := sanitizeTraceField(redactSecrets(stage, secrets...))
	cleanTarget := sanitizeTraceField(redactSecrets(target, secrets...))
	cleanDetail := sanitizeTraceField(redactSecrets(detail, secrets...))

	header := cleanStage
	if cleanTarget != "" {
		if header != "" {
			header += " " + cleanTarget
		} else {
			header = cleanTarget
		}
	}

	var line string
	if cleanDetail != "" {
		line = fmt.Sprintf("+ [%s] %s", header, cleanDetail)
	} else {
		line = fmt.Sprintf("+ [%s]", header)
	}
	return redactSecrets(line, secrets...)
}

// redactSecrets replaces every non-empty raw secret in text with
// security.Placeholder, sorting longest secrets first so shorter substrings
// cannot leave unredacted fragments behind.
//
// # Parameters
//
//   - text: Input string to scrub.
//   - secrets: Secret values whose Reveal() strings must never appear in text.
//
// # Returns
//
// Scrubbed string with all non-zero secret occurrences replaced by security.Placeholder.
//
// # Example
//
//	clean := redactSecrets("token=abc", security.NewSecret("abc"))
//	_ = clean
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/reporting/renderer.go:655 (direct call)
//   - internal/reporting/renderer.go:656 (direct call)
//   - internal/reporting/renderer.go:657 (direct call)
//   - internal/reporting/renderer.go:674 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func redactSecrets(text string, secrets ...security.Secret) string {
	if text == "" || len(secrets) == 0 {
		return text
	}
	raws := make([]string, 0, len(secrets))
	for _, sec := range secrets {
		if !sec.IsZero() {
			raws = append(raws, sec.Reveal())
		}
	}
	if len(raws) == 0 {
		return text
	}
	slices.SortFunc(raws, func(a, b string) int {
		return len(b) - len(a)
	})
	for _, raw := range raws {
		if raw != "" {
			text = strings.ReplaceAll(text, raw, security.Placeholder)
		}
	}
	return text
}

// sanitizeTraceField collapses CR, LF, and ASCII control bytes so trace lines
// remain single-line and cannot forge subsequent trace records.
//
// # Parameters
//
//   - s: Raw trace component string.
//
// # Returns
//
// Trimmed single-line trace field.
//
// # Example
//
//	_ = sanitizeTraceField("ok\nfake")
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/reporting/renderer.go:655 (direct call)
//   - internal/reporting/renderer.go:656 (direct call)
//   - internal/reporting/renderer.go:657 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func sanitizeTraceField(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\r' || r == '\n' || r == '\t' {
			b.WriteByte(' ')
			continue
		}
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// toRunDTO maps a domain execution.RunSnapshot to its stable JSON DTO.
//
// # Parameters
//
//   - snap: Completed RunSnapshot.
//
// # Returns
//
// RunDTO with millisecond latency projections.
//
// # Example
//
//	dto := toRunDTO(snap)
//	_ = dto
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/reporting/renderer.go:1373 (direct call)
//   - internal/reporting/renderer.go:1400 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func toRunDTO(snap execution.RunSnapshot) RunDTO {
	results := make([]HostResultDTO, 0, len(snap.Results))
	for _, r := range snap.Results {
		results = append(results, HostResultDTO{
			HostID:          r.HostID,
			Address:         r.Address,
			Username:        r.Username,
			Status:          string(r.Status),
			ExitCode:        r.ExitCode,
			DurationMS:      durationMS(r.Duration),
			Stdout:          r.Stdout,
			Stderr:          r.Stderr,
			StdoutTruncated: r.StdoutTruncated,
			StderrTruncated: r.StderrTruncated,
			Error:           r.ErrorMessage,
		})
	}
	return RunDTO{
		RunID:      snap.ID,
		Fleet:      snap.FleetName,
		Mode:       string(snap.Mode),
		Command:    snap.Command,
		Status:     string(snap.Status),
		StartedAt:  snap.StartedAt,
		FinishedAt: snap.FinishedAt,
		Summary: SummaryDTO{
			Total:     snap.Summary.Total,
			Succeeded: snap.Summary.Succeeded,
			Failed:    snap.Summary.Failed,
			TimedOut:  snap.Summary.TimedOut,
			Cancelled: snap.Summary.Cancelled,
			DryRun:    snap.Summary.DryRun,
			Denied:    snap.Summary.Denied,
			WallMS:    durationMS(snap.Summary.WallDuration),
			MinMS:     durationMS(snap.Summary.MinDuration),
			P50MS:     durationMS(snap.Summary.P50Duration),
			P95MS:     durationMS(snap.Summary.P95Duration),
			MaxMS:     durationMS(snap.Summary.MaxDuration),
		},
		Results: results,
	}
}

// toCopyRunDTO maps an execution.CopyRunSnapshot to its stable JSON DTO.
//
// # Parameters
//
//   - snap: Completed CopyRunSnapshot.
//
// # Returns
//
// CopyRunDTO with millisecond latency projections and octal mode formatting.
//
// # Example
//
//	dto := toCopyRunDTO(snap)
//	_ = dto
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/reporting/renderer.go:410 (direct call)
//   - internal/reporting/renderer.go:412 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func toCopyRunDTO(snap execution.CopyRunSnapshot) CopyRunDTO {
	results := make([]CopyResultDTO, 0, len(snap.Results))
	for _, r := range snap.Results {
		results = append(results, CopyResultDTO{
			HostID:      r.HostID,
			Address:     r.Address,
			Username:    r.Username,
			Status:      string(r.Status),
			BytesCopied: r.BytesCopied,
			SHA256:      r.SHA256,
			RemotePath:  r.RemotePath,
			DurationMS:  durationMS(r.Duration),
			Error:       r.ErrorMessage,
		})
	}
	return CopyRunDTO{
		RunID:      snap.ID,
		Fleet:      snap.FleetName,
		LocalPath:  snap.LocalPath,
		RemotePath: snap.RemotePath,
		Mode:       fmt.Sprintf("%04o", snap.Mode),
		Status:     string(snap.Status),
		StartedAt:  snap.StartedAt,
		FinishedAt: snap.FinishedAt,
		Summary: CopySummaryDTO{
			Total:     snap.Summary.Total,
			Succeeded: snap.Summary.Succeeded,
			Failed:    snap.Summary.Failed,
			TimedOut:  snap.Summary.TimedOut,
			Cancelled: snap.Summary.Cancelled,
			DryRun:    snap.Summary.DryRun,
			WallMS:    durationMS(snap.Summary.WallDuration),
			MinMS:     durationMS(snap.Summary.MinDuration),
			P50MS:     durationMS(snap.Summary.P50Duration),
			P95MS:     durationMS(snap.Summary.P95Duration),
			MaxMS:     durationMS(snap.Summary.MaxDuration),
		},
		Results: results,
	}
}

// toFleetDTO maps an inventory.Fleet to its external JSON DTO.
//
// # Parameters
//
//   - fl: Validated Fleet snapshot.
//
// # Returns
//
// FleetDTO containing defensive copies of groups and tags.
//
// # Example
//
//	dto := toFleetDTO(fl)
//	_ = dto
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/reporting/renderer.go:488 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func toFleetDTO(fl inventory.Fleet) FleetDTO {
	hosts := fl.Hosts()
	out := make([]HostDTO, 0, len(hosts))
	for _, h := range hosts {
		out = append(out, HostDTO{
			ID:       h.ID(),
			Address:  h.Endpoint().Address(),
			Username: h.Username().String(),
			Groups:   h.Groups(),
			Tags:     h.Tags(),
		})
	}
	return FleetDTO{
		Name:  fl.Name(),
		Count: fl.Len(),
		Hosts: out,
	}
}

// renderRunPretty prints a human-friendly grouped summary and per-host output.
//
// # Parameters
//
//   - w: Destination io.Writer.
//   - snap: Completed RunSnapshot.
//   - opts: Presentation options controlling ANSI color output.
//
// # Returns
//
// Any write error.
//
// # Example
//
//	err := renderRunPretty(os.Stdout, snap, RenderOptions{})
//	_ = err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/reporting/renderer.go:325 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func renderRunPretty(w io.Writer, snap execution.RunSnapshot, opts RenderOptions) error {
	statusStr := colorWrap(string(snap.Status), runStatusColor(snap.Status), opts.Color)
	header := fmt.Sprintf("fleet %s | %s | status=%s | ok=%d/%d | wall=%s p95=%s\n",
		snap.Mode, snap.FleetName, statusStr,
		snap.Summary.Succeeded+snap.Summary.DryRun, snap.Summary.Total,
		snap.Summary.WallDuration.Round(time.Millisecond),
		snap.Summary.P95Duration.Round(time.Millisecond))
	if _, err := io.WriteString(w, header); err != nil {
		return err
	}
	if snap.Command != "" {
		cmdLine := fmt.Sprintf("command: %s", snap.Command)
		if opts.Color {
			cmdLine = colorWrap(cmdLine, ansiDim, true)
		}
		if _, err := fmt.Fprintln(w, cmdLine); err != nil {
			return err
		}
	}
	sep := strings.Repeat("-", 72)
	if opts.Color {
		sep = colorWrap(sep, ansiDim, true)
	}
	if _, err := fmt.Fprintln(w, sep); err != nil {
		return err
	}

	for _, r := range snap.Results {
		badge := colorWrap(statusBadge(r.Status), hostStatusColor(r.Status), opts.Color)
		meta := fmt.Sprintf("(%s@%s) exit=%d time=%s",
			r.Username, r.Address, r.ExitCode, r.Duration.Round(time.Millisecond))
		if opts.Color {
			meta = colorWrap(meta, ansiDim, true)
		}
		if _, err := fmt.Fprintf(w, "%s %s %s\n", badge, r.HostID, meta); err != nil {
			return err
		}
		if out := strings.TrimRight(r.Stdout, "\n"); out != "" {
			for _, line := range strings.Split(out, "\n") {
				if _, err := fmt.Fprintf(w, "  | %s\n", line); err != nil {
					return err
				}
			}
			if r.StdoutTruncated {
				truncMsg := "  | [stdout truncated at max-output-bytes]"
				if opts.Color {
					truncMsg = colorWrap(truncMsg, ansiAmber, true)
				}
				if _, err := fmt.Fprintln(w, truncMsg); err != nil {
					return err
				}
			}
		}
		if errOut := strings.TrimRight(r.Stderr, "\n"); errOut != "" {
			for _, line := range strings.Split(errOut, "\n") {
				errLine := fmt.Sprintf("  ! %s", line)
				if opts.Color {
					errLine = colorWrap(errLine, ansiAmber, true)
				}
				if _, err := fmt.Fprintln(w, errLine); err != nil {
					return err
				}
			}
		}
		if r.ErrorMessage != "" && !r.OK() {
			errMsg := fmt.Sprintf("  err: %s", r.ErrorMessage)
			if opts.Color {
				errMsg = colorWrap(errMsg, ansiRed, true)
			}
			if _, err := fmt.Fprintln(w, errMsg); err != nil {
				return err
			}
		}
	}
	return nil
}

// renderRunTable writes an aligned compact table of per-host status and timing.
//
// # Parameters
//
//   - w: Destination io.Writer.
//   - snap: Completed RunSnapshot.
//   - opts: Presentation options controlling ANSI color output.
//
// # Returns
//
// Any write error.
//
// # Example
//
//	err := renderRunTable(os.Stdout, snap, RenderOptions{})
//	_ = err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/reporting/renderer.go:327 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func renderRunTable(w io.Writer, snap execution.RunSnapshot, opts RenderOptions) error {
	rows := make([][]tableCell, 0, len(snap.Results))
	for _, r := range snap.Results {
		detail := firstLine(r.Stdout)
		if detail == "" {
			detail = firstLine(r.Stderr)
		}
		if detail == "" {
			detail = r.ErrorMessage
		}
		rows = append(rows, []tableCell{
			{text: r.HostID},
			{text: r.Address},
			{text: string(r.Status), color: hostStatusColor(r.Status)},
			{text: fmt.Sprintf("%d", r.ExitCode)},
			{text: r.Duration.Round(time.Millisecond).String()},
			{text: detail},
		})
	}
	return writeAlignedTable(w, []string{"HOST", "ADDRESS", "STATUS", "EXIT", "DURATION", "DETAIL"}, rows, opts.Color)
}

// renderCopyRunPretty prints a human-friendly grouped summary and per-host
// transfer metrics for a completed CopyRunSnapshot.
//
// # Parameters
//
//   - w: Destination io.Writer.
//   - snap: Completed CopyRunSnapshot.
//   - opts: Presentation options controlling ANSI color output.
//
// # Returns
//
// Any write error.
//
// # Example
//
//	err := renderCopyRunPretty(os.Stdout, snap, RenderOptions{})
//	_ = err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/reporting/renderer.go:404 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func renderCopyRunPretty(w io.Writer, snap execution.CopyRunSnapshot, opts RenderOptions) error {
	statusStr := colorWrap(string(snap.Status), runStatusColor(snap.Status), opts.Color)
	header := fmt.Sprintf("fleet copy | %s | status=%s | ok=%d/%d | wall=%s p95=%s\n",
		snap.FleetName, statusStr,
		snap.Summary.Succeeded+snap.Summary.DryRun, snap.Summary.Total,
		snap.Summary.WallDuration.Round(time.Millisecond),
		snap.Summary.P95Duration.Round(time.Millisecond))
	if _, err := io.WriteString(w, header); err != nil {
		return err
	}
	pathLine := fmt.Sprintf("copy: %s -> %s (mode=%04o)", snap.LocalPath, snap.RemotePath, snap.Mode)
	if opts.Color {
		pathLine = colorWrap(pathLine, ansiDim, true)
	}
	if _, err := fmt.Fprintln(w, pathLine); err != nil {
		return err
	}
	sep := strings.Repeat("-", 72)
	if opts.Color {
		sep = colorWrap(sep, ansiDim, true)
	}
	if _, err := fmt.Fprintln(w, sep); err != nil {
		return err
	}

	for _, r := range snap.Results {
		badge := colorWrap(statusBadge(r.Status), hostStatusColor(r.Status), opts.Color)
		meta := fmt.Sprintf("(%s@%s) bytes=%d sha256=%s time=%s",
			r.Username, r.Address, r.BytesCopied, shortSHA256(r.SHA256), r.Duration.Round(time.Millisecond))
		if opts.Color {
			meta = colorWrap(meta, ansiDim, true)
		}
		if _, err := fmt.Fprintf(w, "%s %s %s\n", badge, r.HostID, meta); err != nil {
			return err
		}
		if r.ErrorMessage != "" && !r.OK() {
			errMsg := fmt.Sprintf("  err: %s", r.ErrorMessage)
			if opts.Color {
				errMsg = colorWrap(errMsg, ansiRed, true)
			}
			if _, err := fmt.Fprintln(w, errMsg); err != nil {
				return err
			}
		}
	}
	return nil
}

// renderCopyRunTable writes an aligned compact table of per-host copy results.
//
// # Parameters
//
//   - w: Destination io.Writer.
//   - snap: Completed CopyRunSnapshot.
//   - opts: Presentation options controlling ANSI color output.
//
// # Returns
//
// Any write error.
//
// # Example
//
//	err := renderCopyRunTable(os.Stdout, snap, RenderOptions{})
//	_ = err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/reporting/renderer.go:406 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func renderCopyRunTable(w io.Writer, snap execution.CopyRunSnapshot, opts RenderOptions) error {
	rows := make([][]tableCell, 0, len(snap.Results))
	for _, r := range snap.Results {
		detail := r.RemotePath
		if r.ErrorMessage != "" && !r.OK() {
			detail = r.ErrorMessage
		}
		rows = append(rows, []tableCell{
			{text: r.HostID},
			{text: r.Address},
			{text: string(r.Status), color: hostStatusColor(r.Status)},
			{text: fmt.Sprintf("%d", r.BytesCopied)},
			{text: shortSHA256(r.SHA256)},
			{text: r.Duration.Round(time.Millisecond).String()},
			{text: detail},
		})
	}
	return writeAlignedTable(w, []string{"HOST", "ADDRESS", "STATUS", "BYTES", "SHA256", "DURATION", "DETAIL"}, rows, opts.Color)
}

// renderWorkspacePretty prints discovered infrastructure hosts, readiness state,
// endpoint, and concrete next actions in human-readable form.
//
// # Parameters
//
//   - w: Destination io.Writer.
//   - report: Completed discovery.WorkspaceReport.
//   - opts: Presentation options controlling ANSI color output.
//
// # Returns
//
// Any write error.
//
// # Example
//
//	err := renderWorkspacePretty(os.Stdout, report, RenderOptions{})
//	_ = err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/reporting/renderer.go:609 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func renderWorkspacePretty(w io.Writer, report discovery.WorkspaceReport, opts RenderOptions) error {
	providers := strings.Join(report.Providers, ",")
	if providers == "" {
		providers = "none"
	}
	header := fmt.Sprintf("workspace | %s | providers=%s | live=%t | hosts=%d\n",
		report.RootDir, providers, report.Live, len(report.Hosts))
	if _, err := io.WriteString(w, header); err != nil {
		return err
	}
	sep := strings.Repeat("-", 72)
	if opts.Color {
		sep = colorWrap(sep, ansiDim, true)
	}
	if _, err := fmt.Fprintln(w, sep); err != nil {
		return err
	}
	if len(report.Hosts) == 0 {
		msg := "no infrastructure hosts discovered"
		if opts.Color {
			msg = colorWrap(msg, ansiAmber, true)
		}
		if _, err := fmt.Fprintln(w, msg); err != nil {
			return err
		}
	}
	for _, h := range report.Hosts {
		badge := colorWrap(readinessBadge(h.Readiness), readinessColor(h.Readiness), opts.Color)
		endpoint := formatDiscoveredEndpoint(h)
		meta := fmt.Sprintf("provider=%s readiness=%s endpoint=%s source=%s",
			h.Provider, h.Readiness, endpoint, h.SourceFile)
		if opts.Color {
			meta = colorWrap(meta, ansiDim, true)
		}
		if _, err := fmt.Fprintf(w, "%s %s %s\n", badge, h.Name, meta); err != nil {
			return err
		}
		if h.NextAction != "" {
			if _, err := fmt.Fprintf(w, "  -> next: %s\n", h.NextAction); err != nil {
				return err
			}
		}
	}
	for _, warn := range report.Warnings {
		warnLine := fmt.Sprintf("  ! warning: %s", warn)
		if opts.Color {
			warnLine = colorWrap(warnLine, ansiAmber, true)
		}
		if _, err := fmt.Fprintln(w, warnLine); err != nil {
			return err
		}
	}
	return nil
}

// renderWorkspaceTable prints discovered infrastructure hosts as an aligned table
// alongside provider, readiness, endpoint, and NextAction columns.
//
// # Parameters
//
//   - w: Destination io.Writer.
//   - report: Completed discovery.WorkspaceReport.
//   - opts: Presentation options controlling ANSI color output.
//
// # Returns
//
// Any write error.
//
// # Example
//
//	err := renderWorkspaceTable(os.Stdout, report, RenderOptions{})
//	_ = err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/reporting/renderer.go:611 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func renderWorkspaceTable(w io.Writer, report discovery.WorkspaceReport, opts RenderOptions) error {
	providers := strings.Join(report.Providers, ",")
	if providers == "" {
		providers = "none"
	}
	title := fmt.Sprintf("Workspace: %s (providers: %s, hosts: %d)", report.RootDir, providers, len(report.Hosts))
	if opts.Color {
		title = colorWrap(title, ansiDim, true)
	}
	if _, err := fmt.Fprintln(w, title); err != nil {
		return err
	}

	rows := make([][]tableCell, 0, len(report.Hosts))
	for _, h := range report.Hosts {
		rows = append(rows, []tableCell{
			{text: h.Name},
			{text: h.Provider},
			{text: string(h.Readiness), color: readinessColor(h.Readiness)},
			{text: formatDiscoveredEndpoint(h)},
			{text: h.NextAction},
		})
	}
	if err := writeAlignedTable(w, []string{"HOST", "PROVIDER", "READINESS", "ENDPOINT", "NEXT ACTION"}, rows, opts.Color); err != nil {
		return err
	}
	for _, warn := range report.Warnings {
		warnLine := fmt.Sprintf("warning: %s", warn)
		if opts.Color {
			warnLine = colorWrap(warnLine, ansiAmber, true)
		}
		if _, err := fmt.Fprintln(w, warnLine); err != nil {
			return err
		}
	}
	return nil
}

// renderRunJSON writes an indented RunDTO JSON document.
//
// # Parameters
//
//   - w: Destination io.Writer.
//   - snap: Completed RunSnapshot.
//
// # Returns
//
// Any JSON encoding or write error.
//
// # Example
//
//	err := renderRunJSON(os.Stdout, snap)
//	_ = err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/reporting/renderer.go:329 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func renderRunJSON(w io.Writer, snap execution.RunSnapshot) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(toRunDTO(snap))
}

// renderRunJSONL writes one compact JSON HostResultDTO per line.
//
// # Parameters
//
//   - w: Destination io.Writer.
//   - snap: Completed RunSnapshot.
//
// # Returns
//
// Any JSON encoding or write error.
//
// # Example
//
//	err := renderRunJSONL(os.Stdout, snap)
//	_ = err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/reporting/renderer.go:331 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func renderRunJSONL(w io.Writer, snap execution.RunSnapshot) error {
	dto := toRunDTO(snap)
	enc := json.NewEncoder(w)
	for _, res := range dto.Results {
		if err := enc.Encode(res); err != nil {
			return err
		}
	}
	return nil
}

type tableCell struct {
	text  string
	color string
}

// writeAlignedTable computes column widths from unstyled cell text so ANSI
// escape sequences never skew column padding.
//
// # Parameters
//
//   - w: Destination io.Writer.
//   - headers: Column header labels.
//   - rows: Matrix of tableCell rows matching len(headers).
//   - useColor: When true, renders headers dim and applies non-empty cell colors.
//
// # Returns
//
// Any write error.
//
// # Example
//
//	err := writeAlignedTable(os.Stdout, []string{"HOST", "STATUS"}, nil, false)
//	_ = err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/reporting/renderer.go:524 (direct call)
//   - internal/reporting/renderer.go:1084 (direct call)
//   - internal/reporting/renderer.go:1201 (direct call)
//   - internal/reporting/renderer.go:1332 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func writeAlignedTable(w io.Writer, headers []string, rows [][]tableCell, useColor bool) error {
	widths := make([]int, len(headers))
	for i, h := range headers {
		widths[i] = utf8.RuneCountInString(h)
	}
	for _, row := range rows {
		for i := 0; i < len(headers) && i < len(row); i++ {
			if n := utf8.RuneCountInString(row[i].text); n > widths[i] {
				widths[i] = n
			}
		}
	}

	var b strings.Builder
	for i, h := range headers {
		if i > 0 {
			b.WriteString("  ")
		}
		rendered := h
		if useColor {
			rendered = colorWrap(h, ansiDim, true)
		}
		b.WriteString(rendered)
		if i < len(headers)-1 {
			b.WriteString(strings.Repeat(" ", widths[i]-utf8.RuneCountInString(h)))
		}
	}
	b.WriteByte('\n')
	if _, err := io.WriteString(w, b.String()); err != nil {
		return err
	}

	for _, row := range rows {
		b.Reset()
		for i := range headers {
			if i > 0 {
				b.WriteString("  ")
			}
			var cell tableCell
			if i < len(row) {
				cell = row[i]
			}
			rendered := cell.text
			if useColor && cell.color != "" {
				rendered = colorWrap(cell.text, cell.color, true)
			}
			b.WriteString(rendered)
			if i < len(headers)-1 {
				pad := widths[i] - utf8.RuneCountInString(cell.text)
				if pad > 0 {
					b.WriteString(strings.Repeat(" ", pad))
				}
			}
		}
		b.WriteByte('\n')
		if _, err := io.WriteString(w, b.String()); err != nil {
			return err
		}
	}
	return nil
}

// colorWrap wraps s in ANSI escape sequences only when enabled is true and code
// is non-empty.
//
// # Parameters
//
//   - s: Visible text string.
//   - code: ANSI SGR prefix sequence (e.g., ansiEmerald).
//   - enabled: Master color toggle.
//
// # Returns
//
// Styled string when enabled and code are active; otherwise s unchanged.
//
// # Example
//
//	_ = colorWrap("ok", ansiEmerald, true)
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/reporting/renderer.go:505 (direct call)
//   - internal/reporting/renderer.go:965 (direct call)
//   - internal/reporting/renderer.go:977 (direct call)
//   - internal/reporting/renderer.go:985 (direct call)
//   - internal/reporting/renderer.go:992 (direct call)
//   - internal/reporting/renderer.go:996 (direct call)
//   - internal/reporting/renderer.go:1010 (direct call)
//   - internal/reporting/renderer.go:1021 (direct call)
//   - internal/reporting/renderer.go:1031 (direct call)
//   - internal/reporting/renderer.go:1113 (direct call)
//   - internal/reporting/renderer.go:1124 (direct call)
//   - internal/reporting/renderer.go:1131 (direct call)
//   - internal/reporting/renderer.go:1138 (direct call)
//   - internal/reporting/renderer.go:1142 (direct call)
//   - internal/reporting/renderer.go:1150 (direct call)
//   - internal/reporting/renderer.go:1241 (direct call)
//   - internal/reporting/renderer.go:1249 (direct call)
//   - internal/reporting/renderer.go:1256 (direct call)
//   - internal/reporting/renderer.go:1261 (direct call)
//   - internal/reporting/renderer.go:1275 (direct call)
//   - internal/reporting/renderer.go:1316 (direct call)
//   - internal/reporting/renderer.go:1338 (direct call)
//   - internal/reporting/renderer.go:1464 (direct call)
//   - internal/reporting/renderer.go:1488 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func colorWrap(s, code string, enabled bool) string {
	if !enabled || code == "" || s == "" {
		return s
	}
	return code + s + ansiReset
}

// hostStatusColor maps an execution.HostStatus to its semantic ANSI accent.
//
// # Parameters
//
//   - s: HostStatus value.
//
// # Returns
//
// ANSI color sequence (emerald, amber, or red).
//
// # Example
//
//	_ = hostStatusColor(execution.HostStatusSucceeded)
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/reporting/renderer.go:992 (direct call)
//   - internal/reporting/renderer.go:1078 (direct call)
//   - internal/reporting/renderer.go:1138 (direct call)
//   - internal/reporting/renderer.go:1194 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func hostStatusColor(s execution.HostStatus) string {
	switch s {
	case execution.HostStatusSucceeded:
		return ansiEmerald
	case execution.HostStatusDryRun, execution.HostStatusTimedOut, execution.HostStatusCancelled:
		return ansiAmber
	default:
		return ansiRed
	}
}

// runStatusColor maps an execution.RunStatus to its semantic ANSI accent.
//
// # Parameters
//
//   - s: RunStatus value.
//
// # Returns
//
// ANSI color sequence (emerald, amber, or red).
//
// # Example
//
//	_ = runStatusColor(execution.RunStatusCompleted)
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/reporting/renderer.go:965 (direct call)
//   - internal/reporting/renderer.go:1113 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func runStatusColor(s execution.RunStatus) string {
	switch s {
	case execution.RunStatusCompleted:
		return ansiEmerald
	case execution.RunStatusPartialFailure, execution.RunStatusPending, execution.RunStatusRunning:
		return ansiAmber
	default:
		return ansiRed
	}
}

// readinessColor maps a discovery.Readiness value to its semantic ANSI accent.
//
// # Parameters
//
//   - r: Discovered host readiness status.
//
// # Returns
//
// ANSI color sequence (emerald for ssh-ready/provisioned, amber otherwise).
//
// # Example
//
//	_ = readinessColor(discovery.ReadinessSSHReady)
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/reporting/renderer.go:1256 (direct call)
//   - internal/reporting/renderer.go:1327 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func readinessColor(r discovery.Readiness) string {
	switch r {
	case discovery.ReadinessSSHReady, discovery.ReadinessProvisioned:
		return ansiEmerald
	default:
		return ansiAmber
	}
}

// readinessBadge maps a discovery.Readiness state to a fixed-width ASCII tag.
//
// # Parameters
//
//   - r: Discovered host readiness state.
//
// # Returns
//
// Fixed-width terminal tag.
//
// # Example
//
//	_ = readinessBadge(discovery.ReadinessSSHReady)
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/reporting/renderer.go:1256 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func readinessBadge(r discovery.Readiness) string {
	switch r {
	case discovery.ReadinessSSHReady:
		return "[READY]"
	case discovery.ReadinessProvisioned:
		return "[PROV] "
	case discovery.ReadinessBootstrapRequired:
		return "[BOOT] "
	case discovery.ReadinessDeclared:
		return "[DECL] "
	default:
		return "[INFO] "
	}
}

// formatDiscoveredEndpoint builds a display endpoint string from a
// discovery.DiscoveredHost without fabricating missing addresses.
//
// # Parameters
//
//   - h: DiscoveredHost metadata.
//
// # Returns
//
// Endpoint formatted as "[user@]address[:port]" or "-" when Address is empty.
//
// # Example
//
//	_ = formatDiscoveredEndpoint(discovery.DiscoveredHost{Address: "10.0.0.5", Port: 22})
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/reporting/renderer.go:1257 (direct call)
//   - internal/reporting/renderer.go:1328 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func formatDiscoveredEndpoint(h discovery.DiscoveredHost) string {
	addr := strings.TrimSpace(h.Address)
	if addr == "" {
		return "-"
	}
	endpoint := addr
	if h.Port > 0 && !strings.Contains(addr, ":") {
		endpoint = fmt.Sprintf("%s:%d", addr, h.Port)
	}
	if strings.TrimSpace(h.User) != "" {
		return h.User + "@" + endpoint
	}
	return endpoint
}

// shortSHA256 returns a 12-character hex digest prefix or "-" when empty.
//
// # Parameters
//
//   - digest: Full lowercase hex SHA-256 string.
//
// # Returns
//
// Abbreviated hex digest prefix for compact terminal tables.
//
// # Example
//
//	_ = shortSHA256("e3b0c44298fc1c149afbf4c8996fb924")
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/reporting/renderer.go:1140 (direct call)
//   - internal/reporting/renderer.go:1196 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func shortSHA256(digest string) string {
	d := strings.TrimSpace(digest)
	if d == "" {
		return "-"
	}
	if len(d) > 12 {
		return d[:12]
	}
	return d
}

// statusBadge maps a HostStatus to a short terminal status tag.
//
// # Parameters
//
//   - s: HostStatus value.
//
// # Returns
//
// Fixed-width ASCII status indicator.
//
// # Example
//
//	_ = statusBadge(execution.HostStatusSucceeded)
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/reporting/renderer.go:992 (direct call)
//   - internal/reporting/renderer.go:1138 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func statusBadge(s execution.HostStatus) string {
	switch s {
	case execution.HostStatusSucceeded:
		return "[OK]  "
	case execution.HostStatusDryRun:
		return "[DRY] "
	case execution.HostStatusTimedOut:
		return "[TIME]"
	case execution.HostStatusCancelled:
		return "[SKIP]"
	case execution.HostStatusDenied:
		return "[DENY]"
	default:
		return "[FAIL]"
	}
}

// durationMS converts d into fractional milliseconds rounded to 2 decimal places.
//
// # Parameters
//
//   - d: Duration to convert.
//
// # Returns
//
// Milliseconds as float64.
//
// # Example
//
//	_ = durationMS(12500 * time.Microsecond) // 12.5
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/reporting/renderer.go:801 (direct call)
//   - internal/reporting/renderer.go:825 (direct call)
//   - internal/reporting/renderer.go:826 (direct call)
//   - internal/reporting/renderer.go:827 (direct call)
//   - internal/reporting/renderer.go:828 (direct call)
//   - internal/reporting/renderer.go:829 (direct call)
//   - internal/reporting/renderer.go:869 (direct call)
//   - internal/reporting/renderer.go:889 (direct call)
//   - internal/reporting/renderer.go:890 (direct call)
//   - internal/reporting/renderer.go:891 (direct call)
//   - internal/reporting/renderer.go:892 (direct call)
//   - internal/reporting/renderer.go:893 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func durationMS(d time.Duration) float64 {
	return float64(d.Microseconds()) / 1000.0
}

// firstLine extracts the first non-empty trimmed line of s, capped at 72 bytes.
//
// # Parameters
//
//   - s: Input multi-line output string.
//
// # Returns
//
// Compact single-line preview string.
//
// # Example
//
//	_ = firstLine("line1\nline2")
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/reporting/renderer.go:1068 (direct call)
//   - internal/reporting/renderer.go:1070 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func firstLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		if t := strings.TrimSpace(line); t != "" {
			if len(t) > 72 {
				return t[:69] + "..."
			}
			return t
		}
	}
	return ""
}

// formatTags renders a map of host tags as a deterministically sorted
// comma-separated "k=v" string.
//
// # Parameters
//
//   - tags: Optional host tag map.
//
// # Returns
//
// Sorted "k=v,..." representation or "-".
//
// # Example
//
//	_ = formatTags(map[string]string{"env": "prod"})
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/reporting/renderer.go:521 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func formatTags(tags map[string]string) string {
	if len(tags) == 0 {
		return "-"
	}
	keys := slices.Sorted(maps.Keys(tags))
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+tags[k])
	}
	return strings.Join(parts, ",")
}
