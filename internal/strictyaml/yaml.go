// Package strictyaml implements a strict, fail-closed, Go-stdlib YAML parser
// tailored to fleet's configuration, inventory, profile, policy, Ansible YAML,
// and CloudFormation YAML template subsets.
//
// Rather than attempting full YAML 1.2 recovery, strictyaml enforces hard size,
// depth, and node-count bounds and rejects unsupported or ambiguous constructs
// (tabs in leading indentation, anchors, aliases, merge keys, complex keys,
// multi-document streams, duplicate mapping keys, and unapproved tags).
package strictyaml

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Resource limits enforced by Parse and ParseWithOptions to bound memory and
// stack/recursion depth on untrusted inputs.
const (
	MaxBytes = 4 << 20 // 4 MiB maximum YAML payload size.
	MaxDepth = 32      // Maximum nesting depth across block and flow collections.
	MaxNodes = 10000   // Maximum AST nodes allocated during a single parse.
)

// Sentinel errors returned by strictyaml parsing and extraction helpers.
var (
	ErrInvalidYAML     = errors.New("invalid YAML")
	ErrUnsupportedYAML = errors.New("unsupported YAML construct")
	ErrDuplicateKey    = errors.New("duplicate YAML mapping key")
	ErrTooLarge        = errors.New("YAML input exceeds size or node limit")
	ErrMaxDepth        = errors.New("YAML nesting exceeds maximum depth")
)

// Kind identifies the AST node type produced by strictyaml.
type Kind uint8

const (
	// KindNull represents an empty document, explicit null/~/Null/NULL, or empty mapping value.
	KindNull Kind = iota
	// KindScalar represents a string/number/boolean scalar value.
	KindScalar
	// KindMap represents an ordered key-value mapping.
	KindMap
	// KindSeq represents an ordered sequence of child nodes.
	KindSeq
)

// String returns a human-readable label for Kind used in diagnostics.
//
// # Parameters
//
// None. Operates on the Kind value.
//
// # Returns
//
// One of "null", "scalar", "map", "seq", or "unknown".
//
// # Example
//
//	fmt.Println(KindMap.String()) // map
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - No statically resolvable in-repo references found in the stated scope.
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (k Kind) String() string {
	switch k {
	case KindNull:
		return "null"
	case KindScalar:
		return "scalar"
	case KindMap:
		return "map"
	case KindSeq:
		return "seq"
	default:
		return "unknown"
	}
}

// Options configures optional strictyaml parser modes.
type Options struct {
	// AllowCFNTags permits the closed allowlist of CloudFormation short
	// intrinsic tags (!Ref, !GetAtt, !Sub, etc.). When false, all YAML tags
	// fail closed with ErrUnsupportedYAML.
	AllowCFNTags bool
}

// Node represents a single parsed YAML value in the strictyaml AST.
// Nodes are immutable after Parse or ParseWithOptions returns.
type Node struct {
	Kind    Kind
	Tag     string
	Scalar  string
	Quoted  bool
	Line    int
	MapKeys []string
	Map     map[string]*Node
	Seq     []*Node
}

var cfnTagAllowlist = map[string]struct{}{
	"!Ref":         {},
	"!GetAtt":      {},
	"!Sub":         {},
	"!Base64":      {},
	"!Join":        {},
	"!If":          {},
	"!Select":      {},
	"!ImportValue": {},
	"!FindInMap":   {},
	"!And":         {},
	"!Or":          {},
	"!Not":         {},
	"!Equals":      {},
	"!Condition":   {},
	"!Split":       {},
	"!Transform":   {},
	"!Cidr":        {},
}

type sourceLine struct {
	num           int
	raw           string
	indent        int
	hasLeadingTab bool
	text          string
}

type parser struct {
	lines []sourceLine
	idx   int
	nodes int
	opts  Options
}

// Parse parses YAML bytes using default strict options (all tags rejected).
//
// # Parameters
//
//   - data: UTF-8 YAML payload not exceeding MaxBytes. The slice is read-only.
//
// # Returns
//
// The root *Node (KindNull for empty/comment-only documents), or nil and an
// error matching ErrTooLarge, ErrMaxDepth, ErrDuplicateKey, ErrUnsupportedYAML,
// or ErrInvalidYAML.
//
// # Example
//
//	root, err := Parse([]byte("user: fleetop\nport: 22\n"))
//	if err != nil {
//	    return err
//	}
//	_ = root.Map["user"].Scalar
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/ansible.go:646 (direct call)
//   - internal/infra/discovery/ansible.go:813 (direct call)
//   - internal/infra/inventory/sources.go:281 (direct call)
//   - internal/inventory/profile.go:212 (direct call)
//   - internal/security/policy.go:214 (direct call)
//   - internal/strictyaml/yaml_test.go:34 (direct call)
//   - internal/strictyaml/yaml_test.go:99 (direct call)
//   - internal/strictyaml/yaml_test.go:154 (direct call)
//   - internal/strictyaml/yaml_test.go:207 (direct call)
//   - internal/strictyaml/yaml_test.go:222 (direct call)
//   - internal/strictyaml/yaml_test.go:244 (direct call)
//   - internal/strictyaml/yaml_test.go:299 (direct call)
//   - internal/strictyaml/yaml_test.go:350 (direct call)
//   - internal/strictyaml/yaml_test.go:439 (direct call)
//   - internal/strictyaml/yaml_test.go:469 (direct call)
//   - internal/strictyaml/yaml_test.go:475 (direct call)
//   - internal/strictyaml/yaml_test.go:479 (direct call)
//   - internal/strictyaml/yaml_test.go:491 (direct call)
//   - internal/strictyaml/yaml_test.go:500 (direct call)
//   - internal/strictyaml/yaml_test.go:526 (direct call)
//   - internal/strictyaml/yaml_test.go:592 (direct call)
//   - internal/strictyaml/yaml_test.go:630 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func Parse(data []byte) (*Node, error) {
	return ParseWithOptions(data, Options{})
}

// ParseWithOptions parses YAML bytes with explicit parser options under strict
// byte, depth, and node-count bounds.
//
// # Parameters
//
//   - data: UTF-8 YAML payload not exceeding MaxBytes. The slice is read-only.
//   - opts: Parser configuration (such as Options{AllowCFNTags: true}).
//
// # Returns
//
// The root *Node on success, or nil and an error wrapping ErrTooLarge,
// ErrMaxDepth, ErrDuplicateKey, ErrUnsupportedYAML, or ErrInvalidYAML.
//
// # Example
//
//	root, err := ParseWithOptions([]byte("VpcId: !Ref MyVPC\n"), Options{AllowCFNTags: true})
//	if err != nil {
//	    return err
//	}
//	_ = root.Map["VpcId"].Tag
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/cloudformation.go:494 (direct call)
//   - internal/strictyaml/yaml.go:193 (direct call)
//   - internal/strictyaml/yaml_test.go:69 (direct call)
//   - internal/strictyaml/yaml_test.go:353 (direct call)
//   - internal/strictyaml/yaml_test.go:364 (direct call)
//   - internal/strictyaml/yaml_test.go:378 (direct call)
//   - internal/strictyaml/yaml_test.go:601 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func ParseWithOptions(data []byte, opts Options) (*Node, error) {
	if len(data) > MaxBytes {
		return nil, fmt.Errorf("YAML payload %d bytes exceeds limit %d: %w", len(data), MaxBytes, ErrTooLarge)
	}
	// Strip an optional UTF-8 BOM before validating UTF-8 and control bytes.
	if bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}) {
		data = data[3:]
	}
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("YAML input is not valid UTF-8: %w", ErrInvalidYAML)
	}

	lines, err := preprocessLines(data)
	if err != nil {
		return nil, err
	}

	p := &parser{
		lines: lines,
		opts:  opts,
	}
	return p.parseDocument()
}

// RejectUnknownKeys verifies that node is either nil/KindNull or a KindMap whose
// keys all appear in allowed. Unknown keys or non-mapping values fail closed.
//
// # Parameters
//
//   - node: Parsed YAML AST node (typically the document root or a section node).
//   - allowed: Variadic list of permitted mapping key names. Passing zero
//     keys rejects any non-empty mapping.
//
// # Returns
//
// nil when node is nil, KindNull, or a mapping containing only allowed keys;
// otherwise an error wrapping ErrInvalidYAML naming the unexpected key or kind.
//
// # Example
//
//	root, err := Parse([]byte("user: fleetop\n"))
//	if err != nil {
//	    return err
//	}
//	if err := RejectUnknownKeys(root, "user", "port"); err != nil {
//	    return err
//	}
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/inventory/sources.go:285 (direct call)
//   - internal/infra/inventory/sources.go:299 (direct call)
//   - internal/infra/inventory/sources.go:334 (direct call)
//   - internal/inventory/profile.go:216 (direct call)
//   - internal/security/policy.go:218 (direct call)
//   - internal/strictyaml/yaml_test.go:38 (direct call)
//   - internal/strictyaml/yaml_test.go:103 (direct call)
//   - internal/strictyaml/yaml_test.go:158 (direct call)
//   - internal/strictyaml/yaml_test.go:214 (direct call)
//   - internal/strictyaml/yaml_test.go:545 (direct call)
//   - internal/strictyaml/yaml_test.go:548 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func RejectUnknownKeys(node *Node, allowed ...string) error {
	if node == nil || node.Kind == KindNull {
		return nil
	}
	if node.Kind != KindMap {
		return fmt.Errorf("line %d: expected YAML mapping, got %s: %w", node.Line, node.Kind, ErrInvalidYAML)
	}
	allowSet := make(map[string]struct{}, len(allowed))
	for _, k := range allowed {
		allowSet[k] = struct{}{}
	}
	for _, k := range node.MapKeys {
		if _, ok := allowSet[k]; !ok {
			line := node.Line
			if child := node.Map[k]; child != nil && child.Line > 0 {
				line = child.Line
			}
			return fmt.Errorf("line %d: unknown YAML key %q: %w", line, k, ErrInvalidYAML)
		}
	}
	return nil
}

// String extracts a scalar string value when the receiver is a KindScalar node.
//
// # Parameters
//
// None. Operates on the receiver *Node (nil-safe).
//
// # Returns
//
// The scalar string and true if n is non-nil and KindScalar; otherwise "", false.
//
// # Example
//
//	root, _ := Parse([]byte("name: prod\n"))
//	val, ok := root.Map["name"].String()
//	_, _ = val, ok
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/inventory/sources.go:421 (direct call)
//   - internal/inventory/profile.go:226 (direct call)
//   - internal/inventory/profile.go:243 (direct call)
//   - internal/inventory/profile.go:250 (direct call)
//   - internal/inventory/profile.go:257 (direct call)
//   - internal/strictyaml/yaml_test.go:41 (direct call)
//   - internal/strictyaml/yaml_test.go:162 (direct call)
//   - internal/strictyaml/yaml_test.go:182 (direct call)
//   - internal/strictyaml/yaml_test.go:199 (direct call)
//   - internal/strictyaml/yaml_test.go:230 (direct call)
//   - internal/strictyaml/yaml_test.go:314 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (n *Node) String() (string, bool) {
	if n == nil || n.Kind != KindScalar {
		return "", false
	}
	return n.Scalar, true
}

// Uint16 parses a KindScalar node as an unsigned 16-bit integer (0..65535).
//
// # Parameters
//
// None. Operates on the receiver *Node (nil-safe).
//
// # Returns
//
// The parsed uint16 value on success, or 0 and an error wrapping ErrInvalidYAML
// when n is nil, non-scalar, or not a valid base-10 uint16.
//
// # Example
//
//	root, _ := Parse([]byte("port: 2222\n"))
//	port, err := root.Map["port"].Uint16()
//	_, _ = port, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/inventory/sources.go:459 (direct call)
//   - internal/inventory/profile.go:233 (direct call)
//   - internal/strictyaml/yaml_test.go:42 (direct call)
//   - internal/strictyaml/yaml_test.go:168 (direct call)
//   - internal/strictyaml/yaml_test.go:530 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (n *Node) Uint16() (uint16, error) {
	if n == nil || n.Kind != KindScalar {
		line := 0
		kind := KindNull
		if n != nil {
			line = n.Line
			kind = n.Kind
		}
		return 0, fmt.Errorf("line %d: expected scalar uint16, got %s: %w", line, kind, ErrInvalidYAML)
	}
	v, err := strconv.ParseUint(strings.TrimSpace(n.Scalar), 10, 16)
	if err != nil {
		return 0, fmt.Errorf("line %d: invalid uint16 %q: %w", n.Line, n.Scalar, ErrInvalidYAML)
	}
	return uint16(v), nil
}

// Bool parses a KindScalar node as a YAML boolean (true/True/TRUE or
// false/False/FALSE).
//
// # Parameters
//
// None. Operates on the receiver *Node (nil-safe).
//
// # Returns
//
// The parsed boolean value, or false and an error wrapping ErrInvalidYAML when
// n is nil, non-scalar, or not a recognized boolean literal.
//
// # Example
//
//	root, _ := Parse([]byte("enabled: true\n"))
//	enabled, err := root.Map["enabled"].Bool()
//	_, _ = enabled, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/strictyaml/yaml_test.go:172 (direct call)
//   - internal/strictyaml/yaml_test.go:533 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (n *Node) Bool() (bool, error) {
	if n == nil || n.Kind != KindScalar {
		line := 0
		kind := KindNull
		if n != nil {
			line = n.Line
			kind = n.Kind
		}
		return false, fmt.Errorf("line %d: expected scalar bool, got %s: %w", line, kind, ErrInvalidYAML)
	}
	switch n.Scalar {
	case "true", "True", "TRUE":
		return true, nil
	case "false", "False", "FALSE":
		return false, nil
	default:
		return false, fmt.Errorf("line %d: invalid boolean %q: %w", n.Line, n.Scalar, ErrInvalidYAML)
	}
}

// StringSlice extracts a KindSeq of KindScalar items into a new []string.
// A nil or KindNull node yields (nil, nil).
//
// # Parameters
//
// None. Operates on the receiver *Node (nil-safe).
//
// # Returns
//
// A newly allocated []string slice (or nil for KindNull), or an error wrapping
// ErrInvalidYAML if the node is not a sequence or contains non-scalar items.
//
// # Example
//
//	root, _ := Parse([]byte("hosts:\n  - web-01\n  - web-02\n"))
//	hosts, err := root.Map["hosts"].StringSlice()
//	_, _ = hosts, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/inventory/sources.go:352 (direct call)
//   - internal/inventory/profile.go:264 (direct call)
//   - internal/inventory/profile.go:278 (direct call)
//   - internal/security/policy.go:224 (direct call)
//   - internal/security/policy.go:228 (direct call)
//   - internal/strictyaml/yaml_test.go:43 (direct call)
//   - internal/strictyaml/yaml_test.go:191 (direct call)
//   - internal/strictyaml/yaml_test.go:536 (direct call)
//   - internal/strictyaml/yaml_test.go:539 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (n *Node) StringSlice() ([]string, error) {
	if n == nil || n.Kind == KindNull {
		return nil, nil
	}
	if n.Kind != KindSeq {
		return nil, fmt.Errorf("line %d: expected YAML sequence, got %s: %w", n.Line, n.Kind, ErrInvalidYAML)
	}
	out := make([]string, 0, len(n.Seq))
	for i, item := range n.Seq {
		if item == nil || item.Kind != KindScalar {
			line := n.Line
			kind := KindNull
			if item != nil {
				line = item.Line
				kind = item.Kind
			}
			return nil, fmt.Errorf("line %d: sequence item %d expected scalar, got %s: %w", line, i, kind, ErrInvalidYAML)
		}
		out = append(out, item.Scalar)
	}
	return out, nil
}

// StringMap extracts a KindMap whose values are all KindScalar nodes into a
// new map[string]string. A nil or KindNull node yields (nil, nil).
//
// # Parameters
//
// None. Operates on the receiver *Node (nil-safe).
//
// # Returns
//
// A newly allocated map[string]string (or nil for KindNull), or an error
// wrapping ErrInvalidYAML if the node is not a mapping or has non-scalar values.
//
// # Example
//
//	root, _ := Parse([]byte("tags:\n  env: prod\n"))
//	tags, err := root.Map["tags"].StringMap()
//	_, _ = tags, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/inventory/sources.go:359 (direct call)
//   - internal/inventory/profile.go:271 (direct call)
//   - internal/strictyaml/yaml_test.go:195 (direct call)
//   - internal/strictyaml/yaml_test.go:542 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (n *Node) StringMap() (map[string]string, error) {
	if n == nil || n.Kind == KindNull {
		return nil, nil
	}
	if n.Kind != KindMap {
		return nil, fmt.Errorf("line %d: expected YAML mapping, got %s: %w", n.Line, n.Kind, ErrInvalidYAML)
	}
	out := make(map[string]string, len(n.MapKeys))
	for _, k := range n.MapKeys {
		v := n.Map[k]
		if v == nil || v.Kind != KindScalar {
			line := n.Line
			kind := KindNull
			if v != nil {
				line = v.Line
				kind = v.Kind
			}
			return nil, fmt.Errorf("line %d: map key %q expected scalar value, got %s: %w", line, k, kind, ErrInvalidYAML)
		}
		out[k] = v.Scalar
	}
	return out, nil
}

// preprocessLines validates control bytes, normalizes CRLF to LF, rejects stray
// CR, and splits data into sourceLine entries with leading-indent metadata.
//
// # Parameters
//
//   - data: Validated UTF-8 YAML bytes without a leading BOM.
//
// # Returns
//
// Slice of 1-based sourceLine records, or an error wrapping ErrInvalidYAML on
// stray CR, NUL, or disallowed ASCII control characters.
//
// # Example
//
//	lines, err := preprocessLines([]byte("a: 1\r\nb: 2\n"))
//	_, _ = lines, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/strictyaml/yaml.go:242 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func preprocessLines(data []byte) ([]sourceLine, error) {
	var lines []sourceLine
	var buf strings.Builder
	lineNum := 1

	flushLine := func() {
		raw := buf.String()
		buf.Reset()
		spaces := 0
		for spaces < len(raw) && raw[spaces] == ' ' {
			spaces++
		}
		hasTab := spaces < len(raw) && raw[spaces] == '\t'
		lines = append(lines, sourceLine{
			num:           lineNum,
			raw:           raw,
			indent:        spaces,
			hasLeadingTab: hasTab,
			text:          raw[spaces:],
		})
		lineNum++
	}

	for i := 0; i < len(data); i++ {
		b := data[i]
		switch {
		case b == '\r':
			if i+1 >= len(data) || data[i+1] != '\n' {
				return nil, fmt.Errorf("line %d: stray carriage return: %w", lineNum, ErrInvalidYAML)
			}
			// Normalize CRLF by skipping '\r' and letting '\n' flush the line.
		case b == '\n':
			flushLine()
		case b == 0 || b == 0x7f || (b < 0x20 && b != '\t'):
			return nil, fmt.Errorf("line %d: disallowed control byte 0x%02x: %w", lineNum, b, ErrInvalidYAML)
		default:
			buf.WriteByte(b)
		}
	}
	if buf.Len() > 0 || len(lines) == 0 {
		flushLine()
	}
	return lines, nil
}

// newNode allocates a Node while enforcing MaxNodes across the parse.
//
// # Parameters
//
//   - kind: AST node kind.
//   - line: 1-based source line number where the node begins.
//
// # Returns
//
// A newly allocated *Node, or ErrTooLarge if allocating it exceeds MaxNodes.
//
// # Example
//
//	n, err := p.newNode(KindScalar, 1)
//	_, _ = n, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/strictyaml/yaml.go:762 (direct call)
//   - internal/strictyaml/yaml.go:773 (direct call)
//   - internal/strictyaml/yaml.go:783 (direct call)
//   - internal/strictyaml/yaml.go:985 (direct call)
//   - internal/strictyaml/yaml.go:1088 (direct call)
//   - internal/strictyaml/yaml.go:1092 (direct call)
//   - internal/strictyaml/yaml.go:1095 (direct call)
//   - internal/strictyaml/yaml.go:1102 (direct call)
//   - internal/strictyaml/yaml.go:1137 (direct call)
//   - internal/strictyaml/yaml.go:1221 (direct call)
//   - internal/strictyaml/yaml.go:1225 (direct call)
//   - internal/strictyaml/yaml.go:1235 (direct call)
//   - internal/strictyaml/yaml.go:1328 (direct call)
//   - internal/strictyaml/yaml.go:1500 (direct call)
//   - internal/strictyaml/yaml.go:1509 (direct call)
//   - internal/strictyaml/yaml.go:1525 (direct call)
//   - internal/strictyaml/yaml.go:1621 (direct call)
//   - internal/strictyaml/yaml.go:1637 (direct call)
//   - internal/strictyaml/yaml.go:1657 (direct call)
//   - internal/strictyaml/yaml.go:1659 (direct call)
//   - internal/strictyaml/yaml.go:1873 (direct call)
//   - internal/strictyaml/yaml.go:2131 (direct call)
//   - internal/strictyaml/yaml.go:2221 (direct call)
//   - internal/strictyaml/yaml.go:2468 (direct call)
//   - internal/strictyaml/yaml.go:2485 (direct call)
//   - internal/strictyaml/yaml.go:2523 (direct call)
//   - internal/strictyaml/yaml.go:2525 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (p *parser) newNode(kind Kind, line int) (*Node, error) {
	p.nodes++
	if p.nodes > MaxNodes {
		return nil, fmt.Errorf("line %d: node count exceeds %d: %w", line, MaxNodes, ErrTooLarge)
	}
	return &Node{Kind: kind, Line: line}, nil
}

// skipBlankAndComments advances p.idx past blank or comment-only lines while
// rejecting leading tabs on any skipped structural line.
//
// # Parameters
//
// None. Operates on parser state.
//
// # Returns
//
// An error wrapping ErrUnsupportedYAML if a skipped line contains leading tab
// indentation; otherwise nil.
//
// # Example
//
//	if err := p.skipBlankAndComments(); err != nil {
//	    return nil, err
//	}
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/strictyaml/yaml.go:758 (direct call)
//   - internal/strictyaml/yaml.go:769 (direct call)
//   - internal/strictyaml/yaml.go:794 (direct call)
//   - internal/strictyaml/yaml.go:841 (direct call)
//   - internal/strictyaml/yaml.go:992 (direct call)
//   - internal/strictyaml/yaml.go:1084 (direct call)
//   - internal/strictyaml/yaml.go:1143 (direct call)
//   - internal/strictyaml/yaml.go:1217 (direct call)
//   - internal/strictyaml/yaml.go:1246 (direct call)
//   - internal/strictyaml/yaml.go:1344 (direct call)
//   - internal/strictyaml/yaml.go:1496 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (p *parser) skipBlankAndComments() error {
	for p.idx < len(p.lines) {
		ln := p.lines[p.idx]
		if ln.hasLeadingTab {
			return fmt.Errorf("line %d: tab character in leading indentation: %w", ln.num, ErrUnsupportedYAML)
		}
		trimmed := strings.TrimSpace(ln.text)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			p.idx++
			continue
		}
		return nil
	}
	return nil
}

// parseDocument parses a single optional-marker YAML document and rejects
// trailing documents or unconsumed tokens.
//
// # Parameters
//
// None. Operates on parser state initialized by ParseWithOptions.
//
// # Returns
//
// Root *Node (KindNull when empty) or an error matching strictyaml sentinels.
//
// # Example
//
//	root, err := p.parseDocument()
//	_, _ = root, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/strictyaml/yaml.go:251 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (p *parser) parseDocument() (*Node, error) {
	if err := p.skipBlankAndComments(); err != nil {
		return nil, err
	}
	if p.idx >= len(p.lines) {
		return p.newNode(KindNull, 1)
	}

	// Consume an optional leading "---" document-start marker.
	first := p.lines[p.idx]
	if isDocStartMarker(first.raw) {
		p.idx++
		if err := p.skipBlankAndComments(); err != nil {
			return nil, err
		}
		if p.idx >= len(p.lines) {
			return p.newNode(KindNull, first.num)
		}
	}

	cur := p.lines[p.idx]
	if isDocEndMarker(cur.raw) {
		p.idx++
		if err := p.verifyTrailingEOF(); err != nil {
			return nil, err
		}
		return p.newNode(KindNull, cur.num)
	}
	if isDocStartMarker(cur.raw) {
		return nil, fmt.Errorf("line %d: multi-document YAML streams are not supported: %w", cur.num, ErrUnsupportedYAML)
	}

	root, err := p.parseBlockValue(cur.indent, -1, 1)
	if err != nil {
		return nil, err
	}

	if err := p.skipBlankAndComments(); err != nil {
		return nil, err
	}
	if p.idx < len(p.lines) {
		rem := p.lines[p.idx]
		if isDocStartMarker(rem.raw) {
			return nil, fmt.Errorf("line %d: multi-document YAML streams are not supported: %w", rem.num, ErrUnsupportedYAML)
		}
		if isDocEndMarker(rem.raw) {
			p.idx++
			if err := p.verifyTrailingEOF(); err != nil {
				return nil, err
			}
			return root, nil
		}
		return nil, fmt.Errorf("line %d: unexpected trailing YAML content: %w", rem.num, ErrInvalidYAML)
	}
	return root, nil
}

// verifyTrailingEOF ensures only blank lines and comments remain after a "..."
// document-end marker, rejecting multi-document streams and trailing tokens.
//
// # Parameters
//
// None. Operates on parser state.
//
// # Returns
//
// nil if EOF is reached with only blanks/comments; ErrUnsupportedYAML on a
// second "---" or ErrInvalidYAML on any other trailing content.
//
// # Example
//
//	if err := p.verifyTrailingEOF(); err != nil {
//	    return nil, err
//	}
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/strictyaml/yaml.go:780 (direct call)
//   - internal/strictyaml/yaml.go:804 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (p *parser) verifyTrailingEOF() error {
	if err := p.skipBlankAndComments(); err != nil {
		return err
	}
	if p.idx < len(p.lines) {
		rem := p.lines[p.idx]
		if isDocStartMarker(rem.raw) {
			return fmt.Errorf("line %d: multi-document YAML streams are not supported: %w", rem.num, ErrUnsupportedYAML)
		}
		return fmt.Errorf("line %d: unexpected content after document end marker: %w", rem.num, ErrInvalidYAML)
	}
	return nil
}

// parseBlockValue parses a block mapping, block sequence, flow collection,
// block scalar, or scalar value starting at p.idx and expectedIndent.
//
// # Parameters
//
//   - expectedIndent: Column indentation required for block elements here.
//   - parentIndent: Enclosing key/sequence indentation (-1 at document root).
//   - depth: Current 1-based nesting depth checked against MaxDepth.
//
// # Returns
//
// Parsed *Node or an error matching strictyaml sentinels.
//
// # Example
//
//	node, err := p.parseBlockValue(0, -1, 1)
//	_, _ = node, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/strictyaml/yaml.go:789 (direct call)
//   - internal/strictyaml/yaml.go:1104 (direct call)
//   - internal/strictyaml/yaml.go:1227 (direct call)
//   - internal/strictyaml/yaml.go:1532 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (p *parser) parseBlockValue(expectedIndent, parentIndent, depth int) (*Node, error) {
	if depth > MaxDepth {
		return nil, fmt.Errorf("line %d: nesting depth exceeds %d: %w", p.lines[p.idx].num, MaxDepth, ErrMaxDepth)
	}
	ln := p.lines[p.idx]
	if ln.hasLeadingTab {
		return nil, fmt.Errorf("line %d: tab character in leading indentation: %w", ln.num, ErrUnsupportedYAML)
	}
	if ln.indent != expectedIndent {
		return nil, fmt.Errorf("line %d: misaligned indentation (got %d spaces, expected %d): %w", ln.num, ln.indent, expectedIndent, ErrInvalidYAML)
	}

	if isSequenceItemStart(ln.text) {
		return p.parseBlockSeq(expectedIndent, depth)
	}
	if strings.HasPrefix(ln.text, "?") && (len(ln.text) == 1 || ln.text[1] == ' ' || ln.text[1] == '\t') {
		return nil, fmt.Errorf("line %d: explicit complex keys (?) are not supported: %w", ln.num, ErrUnsupportedYAML)
	}
	if strings.HasPrefix(ln.text, "&") || strings.HasPrefix(ln.text, "*") {
		return nil, fmt.Errorf("line %d: YAML anchors and aliases are not supported: %w", ln.num, ErrUnsupportedYAML)
	}

	// Check if the current line begins a flow collection at root or nested block.
	if strings.HasPrefix(ln.text, "[") || strings.HasPrefix(ln.text, "{") {
		return p.parseFlowFromBlock(p.idx, ln.indent, depth)
	}

	// Check for a leading explicit tag at block start (e.g. "!Ref Foo").
	if strings.HasPrefix(ln.text, "!") {
		tag, rest, err := p.consumeTag(ln.num, ln.text)
		if err != nil {
			return nil, err
		}
		if strings.HasPrefix(rest, "!") {
			return nil, fmt.Errorf("line %d: multiple YAML tags on a single node are not supported: %w", ln.num, ErrUnsupportedYAML)
		}
		if rest == "" {
			// Tagged value may be on following indented lines, or tagged null.
			p.idx++
			return p.parseNestedAfterTag(tag, ln.num, ln.indent, depth)
		}
		col := ln.indent + (len(ln.text) - len(rest))
		node, err := p.parseInlineValue(ln.num, p.idx, col, ln.indent, rest, depth)
		if err != nil {
			return nil, err
		}
		node.Tag = tag
		return node, nil
	}

	// Check if the line is a block scalar header ("|" or ">").
	if strings.HasPrefix(ln.text, "|") || strings.HasPrefix(ln.text, ">") {
		p.idx++
		return p.parseBlockScalar(ln.num, ln.text, parentIndent)
	}

	// Detect mapping entry ("key: ..." or "key:") before treating as scalar.
	isMap, _, _, _, err := splitMappingLine(ln.num, ln.text)
	if err != nil {
		return nil, err
	}
	if isMap {
		return p.parseBlockMap(expectedIndent, depth)
	}

	// Otherwise parse a single scalar line.
	node, err := p.parseInlineScalar(ln.num, ln.text)
	if err != nil {
		return nil, err
	}
	p.idx++
	return node, nil
}

// parseBlockMap parses consecutive mapping entries aligned at mapIndent.
//
// # Parameters
//
//   - mapIndent: Required leading space count for keys in this mapping.
//   - depth: Current 1-based nesting depth.
//
// # Returns
//
// A KindMap *Node preserving source key order, or an error matching
// ErrDuplicateKey, ErrMaxDepth, ErrUnsupportedYAML, or ErrInvalidYAML.
//
// # Example
//
//	m, err := p.parseBlockMap(0, 1)
//	_, _ = m, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/strictyaml/yaml.go:944 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (p *parser) parseBlockMap(mapIndent, depth int) (*Node, error) {
	if depth > MaxDepth {
		return nil, fmt.Errorf("line %d: mapping depth exceeds %d: %w", p.lines[p.idx].num, MaxDepth, ErrMaxDepth)
	}
	startLine := p.lines[p.idx].num
	mapNode, err := p.newNode(KindMap, startLine)
	if err != nil {
		return nil, err
	}
	mapNode.Map = make(map[string]*Node)

	for {
		if err := p.skipBlankAndComments(); err != nil {
			return nil, err
		}
		if p.idx >= len(p.lines) {
			break
		}
		ln := p.lines[p.idx]
		if isDocStartMarker(ln.raw) || isDocEndMarker(ln.raw) {
			break
		}
		if ln.indent < mapIndent {
			break
		}
		if ln.indent > mapIndent {
			return nil, fmt.Errorf("line %d: misaligned mapping indentation (got %d spaces, expected %d): %w", ln.num, ln.indent, mapIndent, ErrInvalidYAML)
		}
		// A "-" at mapIndent terminates an outer mapping when inside a sequence item.
		if isSequenceItemStart(ln.text) {
			break
		}

		if strings.HasPrefix(ln.text, "?") && (len(ln.text) == 1 || ln.text[1] == ' ' || ln.text[1] == '\t') {
			return nil, fmt.Errorf("line %d: explicit complex keys (?) are not supported: %w", ln.num, ErrUnsupportedYAML)
		}
		if strings.HasPrefix(ln.text, "&") || strings.HasPrefix(ln.text, "*") {
			return nil, fmt.Errorf("line %d: YAML anchors and aliases are not supported: %w", ln.num, ErrUnsupportedYAML)
		}
		if strings.HasPrefix(ln.text, "!") {
			return nil, fmt.Errorf("line %d: tagged mapping keys are not supported: %w", ln.num, ErrUnsupportedYAML)
		}

		isMap, key, quotedKey, rest, err := splitMappingLine(ln.num, ln.text)
		if err != nil {
			return nil, err
		}
		if !isMap {
			return nil, fmt.Errorf("line %d: expected mapping key: value entry: %w", ln.num, ErrInvalidYAML)
		}
		if !quotedKey && key == "<<" {
			return nil, fmt.Errorf("line %d: YAML merge keys (<<) are not supported: %w", ln.num, ErrUnsupportedYAML)
		}
		if _, exists := mapNode.Map[key]; exists {
			return nil, fmt.Errorf("line %d: duplicate key %q: %w", ln.num, key, ErrDuplicateKey)
		}

		valCol := ln.indent + (len(ln.text) - len(rest))
		valNode, err := p.parseMappingValue(ln.num, p.idx, valCol, mapIndent, rest, depth)
		if err != nil {
			return nil, err
		}
		mapNode.MapKeys = append(mapNode.MapKeys, key)
		mapNode.Map[key] = valNode
	}

	return mapNode, nil
}

// parseMappingValue parses the value side of a "key: ..." mapping entry.
//
// # Parameters
//
//   - keyLineNum: 1-based line number of the key.
//   - lineIdx: Index into p.lines of the key line.
//   - valCol: Byte offset on lineIdx where rest begins.
//   - keyIndent: Indentation of the key in spaces.
//   - rest: Trimmed inline remainder after ":" (already comment-checked if unquoted).
//   - depth: Current mapping nesting depth.
//
// # Returns
//
// The parsed value *Node, advancing p.idx past all consumed lines.
//
// # Example
//
//	val, err := p.parseMappingValue(1, 0, 5, 0, "true", 1)
//	_, _ = val, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/strictyaml/yaml.go:1038 (direct call)
//   - internal/strictyaml/yaml.go:1335 (direct call)
//   - internal/strictyaml/yaml.go:1387 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (p *parser) parseMappingValue(keyLineNum, lineIdx, valCol, keyIndent int, rest string, depth int) (*Node, error) {
	if rest != "" {
		return p.parseInlineValue(keyLineNum, lineIdx, valCol, keyIndent, rest, depth)
	}
	// Empty inline value: advance past key line and inspect the next line.
	p.idx++
	if err := p.skipBlankAndComments(); err != nil {
		return nil, err
	}
	if p.idx >= len(p.lines) {
		return p.newNode(KindNull, keyLineNum)
	}
	next := p.lines[p.idx]
	if isDocStartMarker(next.raw) || isDocEndMarker(next.raw) {
		return p.newNode(KindNull, keyLineNum)
	}
	if next.indent < keyIndent {
		return p.newNode(KindNull, keyLineNum)
	}
	if next.indent == keyIndent {
		// YAML permits block sequence "-" items aligned at the parent key's column.
		if isSequenceItemStart(next.text) {
			return p.parseBlockSeq(next.indent, depth+1)
		}
		return p.newNode(KindNull, keyLineNum)
	}
	return p.parseBlockValue(next.indent, keyIndent, depth+1)
}

// parseBlockSeq parses consecutive "-" sequence items aligned at seqIndent.
//
// # Parameters
//
//   - seqIndent: Leading space column where every "-" item in this sequence begins.
//   - depth: Current 1-based nesting depth checked against MaxDepth.
//
// # Returns
//
// A KindSeq *Node holding each parsed sequence item, or an error matching
// strictyaml sentinels.
//
// # Example
//
//	seq, err := p.parseBlockSeq(2, 2)
//	_, _ = seq, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/strictyaml/yaml.go:895 (direct call)
//   - internal/strictyaml/yaml.go:1100 (direct call)
//   - internal/strictyaml/yaml.go:1518 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (p *parser) parseBlockSeq(seqIndent, depth int) (*Node, error) {
	if depth > MaxDepth {
		return nil, fmt.Errorf("line %d: sequence depth exceeds %d: %w", p.lines[p.idx].num, MaxDepth, ErrMaxDepth)
	}
	seqNode, err := p.newNode(KindSeq, p.lines[p.idx].num)
	if err != nil {
		return nil, err
	}

	for {
		if err := p.skipBlankAndComments(); err != nil {
			return nil, err
		}
		if p.idx >= len(p.lines) {
			break
		}
		ln := p.lines[p.idx]
		if isDocStartMarker(ln.raw) || isDocEndMarker(ln.raw) {
			break
		}
		if ln.indent < seqIndent {
			break
		}
		if ln.indent > seqIndent {
			return nil, fmt.Errorf("line %d: misaligned sequence indentation (got %d spaces, expected %d): %w", ln.num, ln.indent, seqIndent, ErrInvalidYAML)
		}
		if !isSequenceItemStart(ln.text) {
			// A non-"-" line at seqIndent ends a parent-indented sequence so the
			// enclosing mapping can consume its next sibling key.
			break
		}

		item, err := p.parseSequenceItem(ln.num, p.idx, seqIndent, ln.indent+1, ln.text[1:], depth)
		if err != nil {
			return nil, err
		}
		seqNode.Seq = append(seqNode.Seq, item)
	}

	return seqNode, nil
}

// parseSequenceItem parses the content following a "-" prefix on a sequence line.
//
// # Parameters
//
//   - itemLineNum: 1-based line number of the "-" marker.
//   - lineIdx: Index into p.lines of the "-" line.
//   - seqIndent: Column of the "-" marker.
//   - afterDashCol: Column immediately after "-".
//   - afterDash: Slice of line text immediately after "-".
//   - depth: Current nesting depth of the enclosing sequence.
//
// # Returns
//
// The parsed item *Node, advancing p.idx past all lines consumed by the item.
//
// # Example
//
//	item, err := p.parseSequenceItem(1, 0, 0, 1, " web-01", 1)
//	_, _ = item, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/strictyaml/yaml.go:1165 (direct call)
//   - internal/strictyaml/yaml.go:1239 (direct call)
//   - internal/strictyaml/yaml.go:1262 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (p *parser) parseSequenceItem(itemLineNum, lineIdx, seqIndent, afterDashCol int, afterDash string, depth int) (*Node, error) {
	spaces := 0
	for spaces < len(afterDash) && afterDash[spaces] == ' ' {
		spaces++
	}
	if spaces < len(afterDash) && afterDash[spaces] == '\t' {
		return nil, fmt.Errorf("line %d: tab character after sequence dash is not supported: %w", itemLineNum, ErrUnsupportedYAML)
	}
	rest := afterDash[spaces:]
	itemCol := afterDashCol + spaces

	if strings.TrimSpace(rest) == "" || strings.HasPrefix(rest, "#") {
		p.idx++
		if err := p.skipBlankAndComments(); err != nil {
			return nil, err
		}
		if p.idx >= len(p.lines) {
			return p.newNode(KindNull, itemLineNum)
		}
		next := p.lines[p.idx]
		if isDocStartMarker(next.raw) || isDocEndMarker(next.raw) || next.indent <= seqIndent {
			return p.newNode(KindNull, itemLineNum)
		}
		return p.parseBlockValue(next.indent, seqIndent, depth+1)
	}

	// Support nested inline sequence item ("- - value").
	if isSequenceItemStart(rest) {
		if depth+1 > MaxDepth {
			return nil, fmt.Errorf("line %d: nested sequence depth exceeds %d: %w", itemLineNum, MaxDepth, ErrMaxDepth)
		}
		nestedSeq, err := p.newNode(KindSeq, itemLineNum)
		if err != nil {
			return nil, err
		}
		firstChild, err := p.parseSequenceItem(itemLineNum, lineIdx, itemCol, itemCol+1, rest[1:], depth+1)
		if err != nil {
			return nil, err
		}
		nestedSeq.Seq = append(nestedSeq.Seq, firstChild)

		for {
			if err := p.skipBlankAndComments(); err != nil {
				return nil, err
			}
			if p.idx >= len(p.lines) {
				break
			}
			next := p.lines[p.idx]
			if isDocStartMarker(next.raw) || isDocEndMarker(next.raw) || next.indent < itemCol {
				break
			}
			if next.indent > itemCol {
				return nil, fmt.Errorf("line %d: misaligned nested sequence indentation (got %d, expected %d): %w", next.num, next.indent, itemCol, ErrInvalidYAML)
			}
			if !isSequenceItemStart(next.text) {
				break
			}
			child, err := p.parseSequenceItem(next.num, p.idx, itemCol, next.indent+1, next.text[1:], depth+1)
			if err != nil {
				return nil, err
			}
			nestedSeq.Seq = append(nestedSeq.Seq, child)
		}
		return nestedSeq, nil
	}

	// Detect an inline mapping starting on the sequence item line ("- key: val").
	if strings.HasPrefix(rest, "?") && (len(rest) == 1 || rest[1] == ' ' || rest[1] == '\t') {
		return nil, fmt.Errorf("line %d: explicit complex keys (?) are not supported: %w", itemLineNum, ErrUnsupportedYAML)
	}
	if !strings.HasPrefix(rest, "!") && !strings.HasPrefix(rest, "[") && !strings.HasPrefix(rest, "{") &&
		!strings.HasPrefix(rest, "|") && !strings.HasPrefix(rest, ">") &&
		!strings.HasPrefix(rest, "&") && !strings.HasPrefix(rest, "*") {
		isMap, key, quotedKey, mapRest, err := splitMappingLine(itemLineNum, rest)
		if err != nil {
			return nil, err
		}
		if isMap {
			return p.parseSequenceItemMap(itemLineNum, lineIdx, itemCol, key, quotedKey, mapRest, rest, depth+1)
		}
	}

	return p.parseInlineValue(itemLineNum, lineIdx, itemCol, seqIndent, rest, depth)
}

// parseSequenceItemMap parses a mapping whose first key starts inline after
// "- " (e.g. "- id: docker-01\n  address: ...").
//
// # Parameters
//
//   - itemLineNum: 1-based line number of the first key.
//   - lineIdx: Index into p.lines of the first key line.
//   - mapIndent: Column where the first key begins; subsequent sibling keys
//     in this mapping must align to this exact column.
//   - firstKey: Parsed first key name.
//   - quotedFirstKey: Whether firstKey was quoted.
//   - firstRest: Trimmed remainder after ":" on the first line.
//   - rawRest: Substring starting at firstKey used to compute value column.
//   - depth: Nesting depth of this mapping.
//
// # Returns
//
// A KindMap *Node containing the first key and any aligned sibling keys.
//
// # Example
//
//	m, err := p.parseSequenceItemMap(1, 0, 2, "id", false, "n1", "id: n1", 2)
//	_, _ = m, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/strictyaml/yaml.go:1283 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (p *parser) parseSequenceItemMap(itemLineNum, lineIdx, mapIndent int, firstKey string, quotedFirstKey bool, firstRest, rawRest string, depth int) (*Node, error) {
	if depth > MaxDepth {
		return nil, fmt.Errorf("line %d: mapping depth exceeds %d: %w", itemLineNum, MaxDepth, ErrMaxDepth)
	}
	if !quotedFirstKey && firstKey == "<<" {
		return nil, fmt.Errorf("line %d: YAML merge keys (<<) are not supported: %w", itemLineNum, ErrUnsupportedYAML)
	}
	mapNode, err := p.newNode(KindMap, itemLineNum)
	if err != nil {
		return nil, err
	}
	mapNode.Map = make(map[string]*Node)

	valCol := mapIndent + (len(rawRest) - len(firstRest))
	firstVal, err := p.parseMappingValue(itemLineNum, lineIdx, valCol, mapIndent, firstRest, depth)
	if err != nil {
		return nil, err
	}
	mapNode.MapKeys = append(mapNode.MapKeys, firstKey)
	mapNode.Map[firstKey] = firstVal

	// Parse remaining keys aligned at mapIndent.
	for {
		if err := p.skipBlankAndComments(); err != nil {
			return nil, err
		}
		if p.idx >= len(p.lines) {
			break
		}
		ln := p.lines[p.idx]
		if isDocStartMarker(ln.raw) || isDocEndMarker(ln.raw) {
			break
		}
		if ln.indent < mapIndent {
			break
		}
		if ln.indent > mapIndent {
			return nil, fmt.Errorf("line %d: misaligned mapping indentation (got %d spaces, expected %d): %w", ln.num, ln.indent, mapIndent, ErrInvalidYAML)
		}
		if isSequenceItemStart(ln.text) {
			break
		}
		if strings.HasPrefix(ln.text, "?") && (len(ln.text) == 1 || ln.text[1] == ' ' || ln.text[1] == '\t') {
			return nil, fmt.Errorf("line %d: explicit complex keys (?) are not supported: %w", ln.num, ErrUnsupportedYAML)
		}
		if strings.HasPrefix(ln.text, "&") || strings.HasPrefix(ln.text, "*") {
			return nil, fmt.Errorf("line %d: YAML anchors and aliases are not supported: %w", ln.num, ErrUnsupportedYAML)
		}
		if strings.HasPrefix(ln.text, "!") {
			return nil, fmt.Errorf("line %d: tagged mapping keys are not supported: %w", ln.num, ErrUnsupportedYAML)
		}

		isMap, key, quotedKey, rest, err := splitMappingLine(ln.num, ln.text)
		if err != nil {
			return nil, err
		}
		if !isMap {
			return nil, fmt.Errorf("line %d: expected mapping key: value entry: %w", ln.num, ErrInvalidYAML)
		}
		if !quotedKey && key == "<<" {
			return nil, fmt.Errorf("line %d: YAML merge keys (<<) are not supported: %w", ln.num, ErrUnsupportedYAML)
		}
		if _, exists := mapNode.Map[key]; exists {
			return nil, fmt.Errorf("line %d: duplicate key %q: %w", ln.num, key, ErrDuplicateKey)
		}
		vc := ln.indent + (len(ln.text) - len(rest))
		val, err := p.parseMappingValue(ln.num, p.idx, vc, mapIndent, rest, depth)
		if err != nil {
			return nil, err
		}
		mapNode.MapKeys = append(mapNode.MapKeys, key)
		mapNode.Map[key] = val
	}

	return mapNode, nil
}

// parseInlineValue parses an inline value expression (optional tag, flow
// collection, block scalar, or quoted/unquoted scalar).
//
// # Parameters
//
//   - lineNum: 1-based line number where text begins.
//   - lineIdx: Index into p.lines where text begins.
//   - col: Byte offset of text within p.lines[lineIdx].raw.
//   - parentIndent: Enclosing key/sequence indentation for block scalars.
//   - text: Non-empty trimmed text starting at col.
//   - depth: Current nesting depth.
//
// # Returns
//
// Parsed *Node, advancing p.idx past all lines consumed by this value.
//
// # Example
//
//	n, err := p.parseInlineValue(1, 0, 5, 0, "[a, b]", 1)
//	_, _ = n, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/strictyaml/yaml.go:924 (direct call)
//   - internal/strictyaml/yaml.go:1080 (direct call)
//   - internal/strictyaml/yaml.go:1287 (direct call)
//   - internal/strictyaml/yaml.go:1446 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (p *parser) parseInlineValue(lineNum, lineIdx, col, parentIndent int, text string, depth int) (*Node, error) {
	if strings.HasPrefix(text, "&") || strings.HasPrefix(text, "*") {
		return nil, fmt.Errorf("line %d: YAML anchors and aliases are not supported: %w", lineNum, ErrUnsupportedYAML)
	}
	if strings.HasPrefix(text, "!") {
		tag, rest, err := p.consumeTag(lineNum, text)
		if err != nil {
			return nil, err
		}
		if strings.HasPrefix(rest, "!") {
			return nil, fmt.Errorf("line %d: multiple YAML tags on a single node are not supported: %w", lineNum, ErrUnsupportedYAML)
		}
		if rest == "" {
			p.idx++
			return p.parseNestedAfterTag(tag, lineNum, parentIndent, depth)
		}
		nextCol := col + (len(text) - len(rest))
		node, err := p.parseInlineValue(lineNum, lineIdx, nextCol, parentIndent, rest, depth)
		if err != nil {
			return nil, err
		}
		node.Tag = tag
		return node, nil
	}
	if strings.HasPrefix(text, "|") || strings.HasPrefix(text, ">") {
		p.idx++
		return p.parseBlockScalar(lineNum, text, parentIndent)
	}
	if strings.HasPrefix(text, "[") || strings.HasPrefix(text, "{") {
		return p.parseFlowFromBlock(lineIdx, col, depth+1)
	}
	node, err := p.parseInlineScalar(lineNum, text)
	if err != nil {
		return nil, err
	}
	p.idx++
	return node, nil
}

// parseNestedAfterTag handles a tag at the end of a mapping/sequence line whose
// operand appears on subsequent indented lines (e.g. "Joined: !Join\n  - ...").
//
// # Parameters
//
//   - tag: Validated intrinsic tag (e.g. "!Join").
//   - tagLine: 1-based line number of the tag.
//   - parentIndent: Enclosing key or sequence indentation.
//   - depth: Current nesting depth.
//
// # Returns
//
// Parsed *Node with Tag set (or tagged KindNull if no nested child follows).
//
// # Example
//
//	n, err := p.parseNestedAfterTag("!Join", 1, 0, 1)
//	_, _ = n, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/strictyaml/yaml.go:921 (direct call)
//   - internal/strictyaml/yaml.go:1443 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (p *parser) parseNestedAfterTag(tag string, tagLine, parentIndent, depth int) (*Node, error) {
	if err := p.skipBlankAndComments(); err != nil {
		return nil, err
	}
	if p.idx >= len(p.lines) {
		n, err := p.newNode(KindNull, tagLine)
		if err != nil {
			return nil, err
		}
		n.Tag = tag
		return n, nil
	}
	next := p.lines[p.idx]
	if isDocStartMarker(next.raw) || isDocEndMarker(next.raw) || next.indent < parentIndent {
		n, err := p.newNode(KindNull, tagLine)
		if err != nil {
			return nil, err
		}
		n.Tag = tag
		return n, nil
	}
	if next.indent == parentIndent {
		if isSequenceItemStart(next.text) {
			n, err := p.parseBlockSeq(next.indent, depth+1)
			if err != nil {
				return nil, err
			}
			n.Tag = tag
			return n, nil
		}
		n, err := p.newNode(KindNull, tagLine)
		if err != nil {
			return nil, err
		}
		n.Tag = tag
		return n, nil
	}
	n, err := p.parseBlockValue(next.indent, parentIndent, depth+1)
	if err != nil {
		return nil, err
	}
	n.Tag = tag
	return n, nil
}

// consumeTag extracts and validates a leading YAML tag token against the
// strictyaml tag policy (reject all tags by default, or closed CFN allowlist
// when Options.AllowCFNTags is true).
//
// # Parameters
//
//   - lineNum: 1-based line number for error reporting.
//   - text: Text beginning with '!'.
//
// # Returns
//
// The validated tag token, the trimmed remainder on the line (comment stripped
// if blank after whitespace), or an error wrapping ErrUnsupportedYAML.
//
// # Example
//
//	tag, rest, err := p.consumeTag(1, "!Ref MyVPC")
//	_, _, _ = tag, rest, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/strictyaml/yaml.go:911 (direct call)
//   - internal/strictyaml/yaml.go:1434 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (p *parser) consumeTag(lineNum int, text string) (string, string, error) {
	end := 0
	for end < len(text) && text[end] != ' ' && text[end] != '\t' {
		end++
	}
	tag := text[:end]
	if !p.opts.AllowCFNTags {
		return "", "", fmt.Errorf("line %d: YAML tag %q is not permitted in strict mode: %w", lineNum, tag, ErrUnsupportedYAML)
	}
	if _, ok := cfnTagAllowlist[tag]; !ok {
		return "", "", fmt.Errorf("line %d: YAML tag %q is not in the CloudFormation allowlist: %w", lineNum, tag, ErrUnsupportedYAML)
	}
	rem := strings.TrimLeft(text[end:], " \t")
	if strings.HasPrefix(rem, "#") {
		rem = ""
	}
	return tag, rem, nil
}

// parseInlineScalar parses a single-quoted, double-quoted, or unquoted scalar
// (including null/Null/NULL/~ -> KindNull) on a single line.
//
// # Parameters
//
//   - lineNum: 1-based line number for diagnostics and Node.Line.
//   - text: Non-empty text starting at the scalar token.
//
// # Returns
//
// A KindScalar or KindNull *Node, or an error wrapping ErrInvalidYAML or
// ErrUnsupportedYAML.
//
// # Example
//
//	n, err := p.parseInlineScalar(1, "'hello'")
//	_, _ = n, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/strictyaml/yaml.go:948 (direct call)
//   - internal/strictyaml/yaml.go:1460 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (p *parser) parseInlineScalar(lineNum int, text string) (*Node, error) {
	if strings.HasPrefix(text, "'") {
		val, endIdx, err := parseSingleQuoted(lineNum, text)
		if err != nil {
			return nil, err
		}
		if err := ensureTrailingBlankOrComment(lineNum, text[endIdx:]); err != nil {
			return nil, err
		}
		n, err := p.newNode(KindScalar, lineNum)
		if err != nil {
			return nil, err
		}
		n.Scalar = val
		n.Quoted = true
		return n, nil
	}
	if strings.HasPrefix(text, "\"") {
		val, endIdx, err := parseDoubleQuoted(lineNum, text)
		if err != nil {
			return nil, err
		}
		if err := ensureTrailingBlankOrComment(lineNum, text[endIdx:]); err != nil {
			return nil, err
		}
		n, err := p.newNode(KindScalar, lineNum)
		if err != nil {
			return nil, err
		}
		n.Scalar = val
		n.Quoted = true
		return n, nil
	}

	// Reject reserved leading indicators not valid for unquoted plain scalars.
	if strings.HasPrefix(text, "&") || strings.HasPrefix(text, "*") {
		return nil, fmt.Errorf("line %d: YAML anchors and aliases are not supported: %w", lineNum, ErrUnsupportedYAML)
	}
	if strings.HasPrefix(text, "%") || strings.HasPrefix(text, "@") || strings.HasPrefix(text, "`") {
		return nil, fmt.Errorf("line %d: reserved leading character %q in unquoted scalar: %w", lineNum, text[0], ErrInvalidYAML)
	}

	clean := stripInlineComment(text)
	clean = strings.TrimRight(clean, " \t")
	if isNullLiteral(clean) {
		return p.newNode(KindNull, lineNum)
	}
	n, err := p.newNode(KindScalar, lineNum)
	if err != nil {
		return nil, err
	}
	n.Scalar = clean
	return n, nil
}

// parseBlockScalar parses a literal (|, |-, |+) or folded (>, >-, >+) block
// scalar starting after its header line has been consumed.
//
// # Parameters
//
//   - headerLine: 1-based line number of the "|" or ">" header.
//   - header: Header text starting with "|" or ">".
//   - parentIndent: Indentation of the enclosing key or sequence item (-1 at root).
//
// # Returns
//
// A KindScalar *Node (with Quoted=false) containing the decoded block text, or
// an error wrapping ErrInvalidYAML or ErrTooLarge.
//
// # Example
//
//	n, err := p.parseBlockScalar(1, "|-", 0)
//	_, _ = n, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/strictyaml/yaml.go:935 (direct call)
//   - internal/strictyaml/yaml.go:1455 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (p *parser) parseBlockScalar(headerLine int, header string, parentIndent int) (*Node, error) {
	style := header[0] // '|' or '>'
	chomp := byte(0)   // 0=clip, '-', '+'
	explicitIndent := 0

	// Parse optional chomping ('-'/'+' ) and explicit indent ('1'..'9') in either order.
	i := 1
	for i < len(header) {
		ch := header[i]
		if ch == ' ' || ch == '\t' || ch == '#' {
			break
		}
		if ch == '-' || ch == '+' {
			if chomp != 0 {
				return nil, fmt.Errorf("line %d: duplicate block scalar chomping indicator: %w", headerLine, ErrInvalidYAML)
			}
			chomp = ch
			i++
			continue
		}
		if ch >= '1' && ch <= '9' {
			if explicitIndent != 0 {
				return nil, fmt.Errorf("line %d: duplicate block scalar indent indicator: %w", headerLine, ErrInvalidYAML)
			}
			explicitIndent = int(ch - '0')
			i++
			continue
		}
		return nil, fmt.Errorf("line %d: invalid block scalar header %q: %w", headerLine, header, ErrInvalidYAML)
	}
	if err := ensureTrailingBlankOrComment(headerLine, header[i:]); err != nil {
		return nil, err
	}

	contentIndent := -1
	if explicitIndent > 0 {
		if parentIndent < 0 {
			contentIndent = explicitIndent
		} else {
			contentIndent = parentIndent + explicitIndent
		}
	}

	type rawEntry struct {
		num   int
		raw   string
		blank bool
	}
	var entries []rawEntry
	maxLeadingBlank := 0

	for p.idx < len(p.lines) {
		ln := p.lines[p.idx]
		allSpaces := isAllSpaces(ln.raw)
		if allSpaces {
			if contentIndent < 0 {
				if len(ln.raw) > maxLeadingBlank {
					maxLeadingBlank = len(ln.raw)
				}
				entries = append(entries, rawEntry{num: ln.num, raw: ln.raw, blank: true})
				p.idx++
				continue
			}
			if len(ln.raw) <= contentIndent {
				entries = append(entries, rawEntry{num: ln.num, raw: "", blank: true})
			} else {
				entries = append(entries, rawEntry{num: ln.num, raw: ln.raw[contentIndent:], blank: false})
			}
			p.idx++
			continue
		}

		// Non-empty line: check indentation and root document markers before consuming.
		if parentIndent < 0 && (isDocStartMarker(ln.raw) || isDocEndMarker(ln.raw)) {
			break
		}
		if ln.hasLeadingTab {
			if contentIndent < 0 || ln.indent < contentIndent {
				return nil, fmt.Errorf("line %d: tab character in leading indentation: %w", ln.num, ErrUnsupportedYAML)
			}
		}
		if contentIndent < 0 {
			if ln.indent <= parentIndent {
				// Reached sibling or outer block before any content line: empty scalar.
				break
			}
			if maxLeadingBlank > ln.indent {
				return nil, fmt.Errorf("line %d: leading blank line exceeds block scalar indentation: %w", ln.num, ErrInvalidYAML)
			}
			contentIndent = ln.indent
		} else if ln.indent < contentIndent {
			if ln.indent > parentIndent {
				return nil, fmt.Errorf("line %d: misaligned block scalar line (got %d spaces, expected >= %d): %w", ln.num, ln.indent, contentIndent, ErrInvalidYAML)
			}
			break
		}

		entries = append(entries, rawEntry{num: ln.num, raw: ln.raw[contentIndent:], blank: false})
		p.idx++
	}

	// Count trailing blank lines for chomping semantics.
	nonBlankEnd := len(entries)
	for nonBlankEnd > 0 && entries[nonBlankEnd-1].blank {
		nonBlankEnd--
	}

	var result strings.Builder
	if nonBlankEnd == 0 {
		if chomp == '+' {
			for range entries {
				result.WriteByte('\n')
			}
		}
	} else {
		if style == '|' {
			for idx := 0; idx < nonBlankEnd; idx++ {
				if idx > 0 {
					result.WriteByte('\n')
				}
				result.WriteString(entries[idx].raw)
			}
		} else {
			// Folded style ('>'): join adjacent plain lines with spaces, preserve
			// N newlines for N blank lines between plain lines, and preserve
			// newlines across more-indented lines.
			leading := true
			blankRun := 0
			prevMore := false
			for idx := 0; idx < nonBlankEnd; idx++ {
				e := entries[idx]
				if e.blank {
					if leading {
						result.WriteByte('\n')
					} else {
						blankRun++
					}
					continue
				}
				moreIndented := len(e.raw) > 0 && (e.raw[0] == ' ' || e.raw[0] == '\t')
				if leading {
					leading = false
					result.WriteString(e.raw)
					prevMore = moreIndented
					continue
				}
				if blankRun > 0 {
					newlines := blankRun
					if prevMore || moreIndented {
						newlines++
					}
					for range newlines {
						result.WriteByte('\n')
					}
					blankRun = 0
				} else if prevMore || moreIndented {
					result.WriteByte('\n')
				} else {
					result.WriteByte(' ')
				}
				result.WriteString(e.raw)
				prevMore = moreIndented
			}
		}

		switch chomp {
		case '-':
			// Strip all trailing newlines.
		case '+':
			result.WriteByte('\n')
			for idx := nonBlankEnd; idx < len(entries); idx++ {
				result.WriteByte('\n')
			}
		default:
			// Clip: single trailing newline.
			result.WriteByte('\n')
		}
	}

	n, err := p.newNode(KindScalar, headerLine)
	if err != nil {
		return nil, err
	}
	n.Scalar = result.String()
	return n, nil
}

type flowScanner struct {
	p       *parser
	lineIdx int
	col     int
}

// parseFlowFromBlock parses a top-level flow sequence or flow mapping starting
// at (lineIdx, col), verifies no trailing non-comment text remains on the
// closing line, and advances p.idx past the closing line.
//
// # Parameters
//
//   - lineIdx: Index into p.lines where '[' or '{' begins.
//   - col: Byte offset of '[' or '{' on p.lines[lineIdx].raw.
//   - depth: Current nesting depth checked against MaxDepth.
//
// # Returns
//
// Parsed KindSeq or KindMap *Node, or an error wrapping ErrMaxDepth,
// ErrTooLarge, ErrDuplicateKey, ErrUnsupportedYAML, or ErrInvalidYAML.
//
// # Example
//
//	n, err := p.parseFlowFromBlock(0, 0, 1)
//	_, _ = n, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/strictyaml/yaml.go:906 (direct call)
//   - internal/strictyaml/yaml.go:1458 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (p *parser) parseFlowFromBlock(lineIdx, col, depth int) (*Node, error) {
	fs := &flowScanner{p: p, lineIdx: lineIdx, col: col}
	node, err := fs.parseCollection(depth)
	if err != nil {
		return nil, err
	}
	// Ensure no trailing garbage remains after the closing ']' or '}' on its line.
	closingLine := p.lines[fs.lineIdx]
	if err := ensureTrailingBlankOrComment(closingLine.num, closingLine.raw[fs.col:]); err != nil {
		return nil, err
	}
	p.idx = fs.lineIdx + 1
	return node, nil
}

// currentLine returns the current line number and remaining text from fs.col.
//
// # Parameters
//
// None. Operates on flowScanner cursor.
//
// # Returns
//
// 1-based line number, remaining substring on the current line, and false if EOF.
//
// # Example
//
//	num, rem, ok := fs.currentLine()
//	_, _, _ = num, rem, ok
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/strictyaml/yaml.go:2085 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (fs *flowScanner) currentLine() (int, string, bool) {
	if fs.lineIdx >= len(fs.p.lines) {
		return 0, "", false
	}
	ln := fs.p.lines[fs.lineIdx]
	if fs.col >= len(ln.raw) {
		return ln.num, "", true
	}
	return ln.num, ln.raw[fs.col:], true
}

// skipWS advances fs past whitespace, line breaks, and "#" comments within a
// flow collection while rejecting leading tabs on continuation lines.
//
// # Parameters
//
// None. Operates on flowScanner cursor.
//
// # Returns
//
// An error wrapping ErrUnsupportedYAML if a continuation line starts with a tab.
//
// # Example
//
//	if err := fs.skipWS(); err != nil {
//	    return nil, err
//	}
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/strictyaml/yaml.go:2045 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (fs *flowScanner) skipWS() error {
	for fs.lineIdx < len(fs.p.lines) {
		ln := fs.p.lines[fs.lineIdx]
		if fs.col == 0 && ln.hasLeadingTab {
			return fmt.Errorf("line %d: tab character in leading indentation: %w", ln.num, ErrUnsupportedYAML)
		}
		for fs.col < len(ln.raw) {
			ch := ln.raw[fs.col]
			if ch == ' ' || ch == '\t' {
				fs.col++
				continue
			}
			if ch == '#' && (fs.col == 0 || ln.raw[fs.col-1] == ' ' || ln.raw[fs.col-1] == '\t') {
				fs.col = len(ln.raw)
				break
			}
			return nil
		}
		fs.lineIdx++
		fs.col = 0
	}
	return nil
}

// peekByte returns the next non-whitespace byte without consuming it.
//
// # Parameters
//
// None. Operates on flowScanner cursor.
//
// # Returns
//
// Next byte, 1-based line number, true if present (or 0, line, false at EOF),
// and any tab-indentation error.
//
// # Example
//
//	ch, line, ok, err := fs.peekByte()
//	_, _, _, _ = ch, line, ok, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/strictyaml/yaml.go:2088 (direct call)
//   - internal/strictyaml/yaml.go:2136 (direct call)
//   - internal/strictyaml/yaml.go:2161 (direct call)
//   - internal/strictyaml/yaml.go:2174 (direct call)
//   - internal/strictyaml/yaml.go:2227 (direct call)
//   - internal/strictyaml/yaml.go:2264 (direct call)
//   - internal/strictyaml/yaml.go:2277 (direct call)
//   - internal/strictyaml/yaml.go:2320 (direct call)
//   - internal/strictyaml/yaml.go:2356 (direct call)
//   - internal/strictyaml/yaml.go:2424 (direct call)
//   - internal/strictyaml/yaml.go:2448 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (fs *flowScanner) peekByte() (byte, int, bool, error) {
	if err := fs.skipWS(); err != nil {
		return 0, 0, false, err
	}
	if fs.lineIdx >= len(fs.p.lines) {
		lastLine := 1
		if len(fs.p.lines) > 0 {
			lastLine = fs.p.lines[len(fs.p.lines)-1].num
		}
		return 0, lastLine, false, nil
	}
	ln := fs.p.lines[fs.lineIdx]
	return ln.raw[fs.col], ln.num, true, nil
}

// parseCollection parses either a flow sequence "[...]" or flow mapping "{...}"
// at depth, checking MaxDepth.
//
// # Parameters
//
//   - depth: Nesting depth of the collection being opened.
//
// # Returns
//
// A KindSeq or KindMap *Node, or an error matching strictyaml sentinels.
//
// # Example
//
//	n, err := fs.parseCollection(1)
//	_, _ = n, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/strictyaml/yaml.go:1917 (direct call)
//   - internal/strictyaml/yaml.go:2464 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (fs *flowScanner) parseCollection(depth int) (*Node, error) {
	if depth > MaxDepth {
		num, _, _ := fs.currentLine()
		return nil, fmt.Errorf("line %d: flow nesting depth exceeds %d: %w", num, MaxDepth, ErrMaxDepth)
	}
	ch, lineNum, ok, err := fs.peekByte()
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("line %d: unexpected EOF in flow collection: %w", lineNum, ErrInvalidYAML)
	}
	switch ch {
	case '[':
		return fs.parseFlowSeq(depth)
	case '{':
		return fs.parseFlowMap(depth)
	default:
		return nil, fmt.Errorf("line %d: expected '[' or '{', got %q: %w", lineNum, ch, ErrInvalidYAML)
	}
}

// parseFlowSeq parses a "[" ... "]" flow sequence.
//
// # Parameters
//
//   - depth: Current nesting depth.
//
// # Returns
//
// A KindSeq *Node, or an error matching strictyaml sentinels.
//
// # Example
//
//	seq, err := fs.parseFlowSeq(1)
//	_, _ = seq, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/strictyaml/yaml.go:2097 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (fs *flowScanner) parseFlowSeq(depth int) (*Node, error) {
	openLine := fs.p.lines[fs.lineIdx].num
	fs.col++ // consume '['

	seqNode, err := fs.p.newNode(KindSeq, openLine)
	if err != nil {
		return nil, err
	}

	ch, lineNum, ok, err := fs.peekByte()
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("line %d: unterminated flow sequence '[': %w", openLine, ErrInvalidYAML)
	}
	if ch == ']' {
		fs.col++
		return seqNode, nil
	}
	if ch == '}' {
		return nil, fmt.Errorf("line %d: mismatched '}' inside flow sequence '[': %w", lineNum, ErrInvalidYAML)
	}
	if ch == ',' {
		return nil, fmt.Errorf("line %d: unexpected leading ',' in flow sequence: %w", lineNum, ErrInvalidYAML)
	}

	for {
		elem, err := fs.parseFlowValue(depth, false)
		if err != nil {
			return nil, err
		}
		seqNode.Seq = append(seqNode.Seq, elem)

		next, nLine, ok, err := fs.peekByte()
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, fmt.Errorf("line %d: unterminated flow sequence '[': %w", openLine, ErrInvalidYAML)
		}
		if next == ']' {
			fs.col++
			return seqNode, nil
		}
		if next == ',' {
			fs.col++
			afterComma, cLine, ok, err := fs.peekByte()
			if err != nil {
				return nil, err
			}
			if !ok {
				return nil, fmt.Errorf("line %d: unterminated flow sequence '[': %w", openLine, ErrInvalidYAML)
			}
			if afterComma == ']' {
				fs.col++
				return seqNode, nil
			}
			if afterComma == ',' {
				return nil, fmt.Errorf("line %d: empty item before ',' in flow sequence: %w", cLine, ErrInvalidYAML)
			}
			continue
		}
		return nil, fmt.Errorf("line %d: expected ',' or ']' in flow sequence, got %q: %w", nLine, next, ErrInvalidYAML)
	}
}

// parseFlowMap parses a "{" ... "}" flow mapping.
//
// # Parameters
//
//   - depth: Current nesting depth.
//
// # Returns
//
// A KindMap *Node preserving source key order, or an error wrapping
// ErrDuplicateKey, ErrUnsupportedYAML, or ErrInvalidYAML.
//
// # Example
//
//	m, err := fs.parseFlowMap(1)
//	_, _ = m, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/strictyaml/yaml.go:2099 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (fs *flowScanner) parseFlowMap(depth int) (*Node, error) {
	openLine := fs.p.lines[fs.lineIdx].num
	fs.col++ // consume '{'

	mapNode, err := fs.p.newNode(KindMap, openLine)
	if err != nil {
		return nil, err
	}
	mapNode.Map = make(map[string]*Node)

	ch, lineNum, ok, err := fs.peekByte()
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("line %d: unterminated flow mapping '{': %w", openLine, ErrInvalidYAML)
	}
	if ch == '}' {
		fs.col++
		return mapNode, nil
	}
	if ch == ']' {
		return nil, fmt.Errorf("line %d: mismatched ']' inside flow mapping '{': %w", lineNum, ErrInvalidYAML)
	}
	if ch == ',' {
		return nil, fmt.Errorf("line %d: unexpected leading ',' in flow mapping: %w", lineNum, ErrInvalidYAML)
	}

	for {
		key, quotedKey, kLine, err := fs.parseFlowMapKey()
		if err != nil {
			return nil, err
		}
		if !quotedKey && key == "<<" {
			return nil, fmt.Errorf("line %d: YAML merge keys (<<) are not supported: %w", kLine, ErrUnsupportedYAML)
		}
		if _, exists := mapNode.Map[key]; exists {
			return nil, fmt.Errorf("line %d: duplicate key %q: %w", kLine, key, ErrDuplicateKey)
		}

		val, err := fs.parseFlowValue(depth, true)
		if err != nil {
			return nil, err
		}
		mapNode.MapKeys = append(mapNode.MapKeys, key)
		mapNode.Map[key] = val

		next, nLine, ok, err := fs.peekByte()
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, fmt.Errorf("line %d: unterminated flow mapping '{': %w", openLine, ErrInvalidYAML)
		}
		if next == '}' {
			fs.col++
			return mapNode, nil
		}
		if next == ',' {
			fs.col++
			afterComma, cLine, ok, err := fs.peekByte()
			if err != nil {
				return nil, err
			}
			if !ok {
				return nil, fmt.Errorf("line %d: unterminated flow mapping '{': %w", openLine, ErrInvalidYAML)
			}
			if afterComma == '}' {
				fs.col++
				return mapNode, nil
			}
			if afterComma == ',' {
				return nil, fmt.Errorf("line %d: empty entry before ',' in flow mapping: %w", cLine, ErrInvalidYAML)
			}
			continue
		}
		return nil, fmt.Errorf("line %d: expected ',' or '}' in flow mapping, got %q: %w", nLine, next, ErrInvalidYAML)
	}
}

// parseFlowMapKey consumes a flow mapping key and its following ":" separator.
//
// # Parameters
//
// None. Operates on flowScanner cursor.
//
// # Returns
//
// Key string, whether it was quoted, 1-based line number, and any error.
//
// # Example
//
//	k, quoted, line, err := fs.parseFlowMapKey()
//	_, _, _, _ = k, quoted, line, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/strictyaml/yaml.go:2246 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (fs *flowScanner) parseFlowMapKey() (string, bool, int, error) {
	ch, lineNum, ok, err := fs.peekByte()
	if err != nil {
		return "", false, 0, err
	}
	if !ok {
		return "", false, lineNum, fmt.Errorf("line %d: unexpected EOF expecting flow map key: %w", lineNum, ErrInvalidYAML)
	}
	if ch == '?' {
		return "", false, lineNum, fmt.Errorf("line %d: explicit complex keys (?) are not supported: %w", lineNum, ErrUnsupportedYAML)
	}
	if ch == '&' || ch == '*' {
		return "", false, lineNum, fmt.Errorf("line %d: YAML anchors and aliases are not supported: %w", lineNum, ErrUnsupportedYAML)
	}
	if ch == '!' {
		return "", false, lineNum, fmt.Errorf("line %d: tagged mapping keys are not supported: %w", lineNum, ErrUnsupportedYAML)
	}
	if ch == '[' || ch == '{' || ch == ']' || ch == '}' || ch == ',' {
		return "", false, lineNum, fmt.Errorf("line %d: invalid flow mapping key starting with %q: %w", lineNum, ch, ErrInvalidYAML)
	}

	var key string
	var quoted bool
	if ch == '\'' || ch == '"' {
		rem := fs.p.lines[fs.lineIdx].raw[fs.col:]
		var endIdx int
		if ch == '\'' {
			key, endIdx, err = parseSingleQuoted(lineNum, rem)
		} else {
			key, endIdx, err = parseDoubleQuoted(lineNum, rem)
		}
		if err != nil {
			return "", false, lineNum, err
		}
		fs.col += endIdx
		quoted = true

		sep, sLine, ok, err := fs.peekByte()
		if err != nil {
			return "", false, lineNum, err
		}
		if !ok || sep != ':' {
			return "", false, sLine, fmt.Errorf("line %d: expected ':' after flow map key %q: %w", sLine, key, ErrInvalidYAML)
		}
		fs.col++
		return key, quoted, lineNum, nil
	}

	// Unquoted flow key: read up to ':' followed by space/tab/EOL/flow-sep.
	raw := fs.p.lines[fs.lineIdx].raw
	start := fs.col
	colonPos := -1
	for i := start; i < len(raw); i++ {
		c := raw[i]
		if c == ',' || c == '}' || c == ']' || c == '[' || c == '{' {
			return "", false, lineNum, fmt.Errorf("line %d: missing ':' in flow mapping entry: %w", lineNum, ErrInvalidYAML)
		}
		if c == '#' && i > start && (raw[i-1] == ' ' || raw[i-1] == '\t') {
			return "", false, lineNum, fmt.Errorf("line %d: missing ':' in flow mapping entry: %w", lineNum, ErrInvalidYAML)
		}
		if c == ':' {
			if i+1 >= len(raw) || raw[i+1] == ' ' || raw[i+1] == '\t' || raw[i+1] == ',' || raw[i+1] == '}' {
				colonPos = i
				break
			}
		}
	}
	if colonPos < 0 {
		return "", false, lineNum, fmt.Errorf("line %d: missing ':' in flow mapping entry: %w", lineNum, ErrInvalidYAML)
	}
	key = strings.TrimSpace(raw[start:colonPos])
	if key == "" {
		return "", false, lineNum, fmt.Errorf("line %d: empty unquoted flow mapping key: %w", lineNum, ErrInvalidYAML)
	}
	fs.col = colonPos + 1
	return key, false, lineNum, nil
}

// parseFlowValue parses a single value inside a flow sequence or flow mapping,
// supporting optional tags, nested flow collections, quoted scalars, and plain scalars.
//
// # Parameters
//
//   - depth: Enclosing collection depth.
//   - inMap: True when parsing a flow mapping value (allows empty value before ',' or '}').
//
// # Returns
//
// Parsed *Node, or an error matching strictyaml sentinels.
//
// # Example
//
//	v, err := fs.parseFlowValue(1, false)
//	_, _ = v, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/strictyaml/yaml.go:2155 (direct call)
//   - internal/strictyaml/yaml.go:2257 (direct call)
//   - internal/strictyaml/yaml.go:2455 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (fs *flowScanner) parseFlowValue(depth int, inMap bool) (*Node, error) {
	ch, lineNum, ok, err := fs.peekByte()
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("line %d: unexpected EOF in flow value: %w", lineNum, ErrInvalidYAML)
	}
	if ch == '&' || ch == '*' {
		return nil, fmt.Errorf("line %d: YAML anchors and aliases are not supported: %w", lineNum, ErrUnsupportedYAML)
	}
	if ch == '!' {
		rem := fs.p.lines[fs.lineIdx].raw[fs.col:]
		end := 0
		for end < len(rem) && rem[end] != ' ' && rem[end] != '\t' && rem[end] != ',' && rem[end] != ']' && rem[end] != '}' {
			end++
		}
		tag := rem[:end]
		if !fs.p.opts.AllowCFNTags {
			return nil, fmt.Errorf("line %d: YAML tag %q is not permitted in strict mode: %w", lineNum, tag, ErrUnsupportedYAML)
		}
		if _, allowed := cfnTagAllowlist[tag]; !allowed {
			return nil, fmt.Errorf("line %d: YAML tag %q is not in the CloudFormation allowlist: %w", lineNum, tag, ErrUnsupportedYAML)
		}
		fs.col += end
		nextCh, nextLine, nextOK, err := fs.peekByte()
		if err != nil {
			return nil, err
		}
		if nextOK && nextCh == '!' {
			return nil, fmt.Errorf("line %d: multiple YAML tags on a single node are not supported: %w", nextLine, ErrUnsupportedYAML)
		}
		node, err := fs.parseFlowValue(depth, inMap)
		if err != nil {
			return nil, err
		}
		node.Tag = tag
		return node, nil
	}

	if ch == '[' || ch == '{' {
		return fs.parseCollection(depth + 1)
	}
	if ch == ']' || ch == '}' || ch == ',' {
		if inMap {
			return fs.p.newNode(KindNull, lineNum)
		}
		return nil, fmt.Errorf("line %d: unexpected %q in flow sequence: %w", lineNum, ch, ErrInvalidYAML)
	}
	if ch == '\'' || ch == '"' {
		rem := fs.p.lines[fs.lineIdx].raw[fs.col:]
		var val string
		var endIdx int
		if ch == '\'' {
			val, endIdx, err = parseSingleQuoted(lineNum, rem)
		} else {
			val, endIdx, err = parseDoubleQuoted(lineNum, rem)
		}
		if err != nil {
			return nil, err
		}
		fs.col += endIdx
		n, err := fs.p.newNode(KindScalar, lineNum)
		if err != nil {
			return nil, err
		}
		n.Scalar = val
		n.Quoted = true
		return n, nil
	}

	// Plain unquoted flow scalar up to ',', ']', '}', or inline comment " #".
	raw := fs.p.lines[fs.lineIdx].raw
	start := fs.col
	end := start
	for end < len(raw) {
		c := raw[end]
		if c == ',' || c == ']' || c == '}' {
			break
		}
		if c == '[' || c == '{' {
			return nil, fmt.Errorf("line %d: unquoted flow indicator %q in scalar: %w", lineNum, c, ErrInvalidYAML)
		}
		if c == '#' && end > start && (raw[end-1] == ' ' || raw[end-1] == '\t') {
			break
		}
		if c == ':' && (end+1 >= len(raw) || raw[end+1] == ' ' || raw[end+1] == '\t' || raw[end+1] == ',' || raw[end+1] == ']' || raw[end+1] == '}') {
			if !inMap {
				return nil, fmt.Errorf("line %d: unquoted mapping ':' inside flow sequence is not supported: %w", lineNum, ErrUnsupportedYAML)
			}
			return nil, fmt.Errorf("line %d: unquoted ':' inside flow mapping value is not permitted: %w", lineNum, ErrInvalidYAML)
		}
		end++
	}
	fs.col = end
	s := strings.TrimSpace(raw[start:end])
	if strings.HasPrefix(s, "&") || strings.HasPrefix(s, "*") {
		return nil, fmt.Errorf("line %d: YAML anchors and aliases are not supported: %w", lineNum, ErrUnsupportedYAML)
	}
	if isNullLiteral(s) {
		return fs.p.newNode(KindNull, lineNum)
	}
	n, err := fs.p.newNode(KindScalar, lineNum)
	if err != nil {
		return nil, err
	}
	n.Scalar = s
	return n, nil
}

// splitMappingLine inspects line text to determine whether it represents a
// mapping entry ("key: val" or "key:") rather than a plain scalar.
//
// # Parameters
//
//   - lineNum: 1-based line number for error context.
//   - text: Non-empty line text beginning at the token column.
//
// # Returns
//
// isMap true if a mapping separator was matched, parsed key string, whether
// the key was quoted, trimmed remainder after ':', and any syntax error.
//
// # Example
//
//	isMap, k, quoted, rest, err := splitMappingLine(1, "port: 22")
//	_, _, _, _, _ = isMap, k, quoted, rest, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/strictyaml/yaml.go:939 (direct call)
//   - internal/strictyaml/yaml.go:1023 (direct call)
//   - internal/strictyaml/yaml.go:1278 (direct call)
//   - internal/strictyaml/yaml.go:1373 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func splitMappingLine(lineNum int, text string) (bool, string, bool, string, error) {
	if strings.HasPrefix(text, "'") || strings.HasPrefix(text, "\"") {
		var key string
		var endIdx int
		var err error
		if text[0] == '\'' {
			key, endIdx, err = parseSingleQuoted(lineNum, text)
		} else {
			key, endIdx, err = parseDoubleQuoted(lineNum, text)
		}
		if err != nil {
			return false, "", false, "", err
		}
		after := strings.TrimLeft(text[endIdx:], " \t")
		if strings.HasPrefix(after, ":") && (len(after) == 1 || after[1] == ' ' || after[1] == '\t') {
			rest := strings.TrimLeft(after[1:], " \t")
			if strings.HasPrefix(rest, "#") {
				rest = ""
			}
			return true, key, true, rest, nil
		}
		return false, "", false, "", nil
	}

	// Unquoted key: scan for ':' followed by space, tab, or EOL, stopping if a
	// whitespace-preceded '#' comment starts first.
	for i := 0; i < len(text); i++ {
		ch := text[i]
		if ch == '#' && i > 0 && (text[i-1] == ' ' || text[i-1] == '\t') {
			return false, "", false, "", nil
		}
		if ch == ':' && (i+1 == len(text) || text[i+1] == ' ' || text[i+1] == '\t') {
			rawKey := strings.TrimRight(text[:i], " \t")
			if rawKey == "" {
				return false, "", false, "", fmt.Errorf("line %d: empty unquoted mapping key: %w", lineNum, ErrInvalidYAML)
			}
			rest := strings.TrimLeft(text[i+1:], " \t")
			if strings.HasPrefix(rest, "#") {
				rest = ""
			}
			return true, rawKey, false, rest, nil
		}
	}
	return false, "", false, "", nil
}

// parseSingleQuoted decodes a single-quoted YAML scalar ('...' with ” escapes)
// starting at text[0] == '\”.
//
// # Parameters
//
//   - lineNum: 1-based line number for error reporting.
//   - text: Substring beginning with '\”.
//
// # Returns
//
// Decoded scalar string, index immediately after the closing quote, or an error
// wrapping ErrInvalidYAML if unterminated.
//
// # Example
//
//	val, next, err := parseSingleQuoted(1, "'it''s ok'")
//	_, _, _ = val, next, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/strictyaml/yaml.go:1614 (direct call)
//   - internal/strictyaml/yaml.go:2346 (direct call)
//   - internal/strictyaml/yaml.go:2477 (direct call)
//   - internal/strictyaml/yaml.go:2567 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func parseSingleQuoted(lineNum int, text string) (string, int, error) {
	var b strings.Builder
	for i := 1; i < len(text); i++ {
		if text[i] == '\'' {
			if i+1 < len(text) && text[i+1] == '\'' {
				b.WriteByte('\'')
				i++
				continue
			}
			return b.String(), i + 1, nil
		}
		b.WriteByte(text[i])
	}
	return "", 0, fmt.Errorf("line %d: unterminated single-quoted string: %w", lineNum, ErrInvalidYAML)
}

// parseDoubleQuoted decodes a double-quoted YAML scalar ("...") supporting
// \", \\, \n, \t, \r, \/, and \uXXXX (including UTF-16 surrogate pairs).
//
// # Parameters
//
//   - lineNum: 1-based line number for error reporting.
//   - text: Substring beginning with '"'.
//
// # Returns
//
// Decoded scalar string, index immediately after the closing quote, or an error
// wrapping ErrInvalidYAML on unterminated quotes, unknown escapes, or NUL bytes.
//
// # Example
//
//	val, next, err := parseDoubleQuoted(1, `"a\nb"`)
//	_, _, _ = val, next, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/strictyaml/yaml.go:1630 (direct call)
//   - internal/strictyaml/yaml.go:2348 (direct call)
//   - internal/strictyaml/yaml.go:2479 (direct call)
//   - internal/strictyaml/yaml.go:2569 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func parseDoubleQuoted(lineNum int, text string) (string, int, error) {
	var b strings.Builder
	for i := 1; i < len(text); i++ {
		ch := text[i]
		if ch == '"' {
			return b.String(), i + 1, nil
		}
		if ch != '\\' {
			b.WriteByte(ch)
			continue
		}
		i++
		if i >= len(text) {
			return "", 0, fmt.Errorf("line %d: trailing backslash in double-quoted string: %w", lineNum, ErrInvalidYAML)
		}
		switch text[i] {
		case '"':
			b.WriteByte('"')
		case '\\':
			b.WriteByte('\\')
		case '/':
			b.WriteByte('/')
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case 'u':
			if i+4 >= len(text) {
				return "", 0, fmt.Errorf("line %d: truncated \\uXXXX escape: %w", lineNum, ErrInvalidYAML)
			}
			v, err := strconv.ParseUint(text[i+1:i+5], 16, 16)
			if err != nil {
				return "", 0, fmt.Errorf("line %d: invalid \\uXXXX escape %q: %w", lineNum, text[i+1:i+5], ErrInvalidYAML)
			}
			if v == 0 {
				return "", 0, fmt.Errorf("line %d: \\u0000 NUL escape is not permitted: %w", lineNum, ErrInvalidYAML)
			}
			r1 := rune(v)
			i += 4
			if utf16.IsSurrogate(r1) {
				if !utf16.IsSurrogate(r1) || r1 < 0xD800 || r1 > 0xDBFF {
					return "", 0, fmt.Errorf("line %d: unpaired low surrogate \\u%04x: %w", lineNum, v, ErrInvalidYAML)
				}
				if i+6 >= len(text) || text[i+1] != '\\' || text[i+2] != 'u' {
					return "", 0, fmt.Errorf("line %d: unpaired high surrogate \\u%04x: %w", lineNum, v, ErrInvalidYAML)
				}
				v2, err := strconv.ParseUint(text[i+3:i+7], 16, 16)
				if err != nil || v2 < 0xDC00 || v2 > 0xDFFF {
					return "", 0, fmt.Errorf("line %d: invalid low surrogate in \\uXXXX pair: %w", lineNum, ErrInvalidYAML)
				}
				r := utf16.DecodeRune(r1, rune(v2))
				b.WriteRune(r)
				i += 6
				continue
			}
			b.WriteRune(r1)
		default:
			return "", 0, fmt.Errorf("line %d: unsupported escape sequence \\%c: %w", lineNum, text[i], ErrInvalidYAML)
		}
	}
	return "", 0, fmt.Errorf("line %d: unterminated double-quoted string: %w", lineNum, ErrInvalidYAML)
}

// ensureTrailingBlankOrComment verifies that rem contains only spaces, tabs,
// or an optional comment starting with '#'.
//
// # Parameters
//
//   - lineNum: 1-based line number for error reporting.
//   - rem: Remainder of a line after a quoted scalar, flow closing brace, or header.
//
// # Returns
//
// nil if rem is blank or starts with a valid comment; otherwise ErrInvalidYAML.
//
// # Example
//
//	if err := ensureTrailingBlankOrComment(1, " # ok"); err != nil {
//	    return err
//	}
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/strictyaml/yaml.go:1618 (direct call)
//   - internal/strictyaml/yaml.go:1634 (direct call)
//   - internal/strictyaml/yaml.go:1724 (direct call)
//   - internal/strictyaml/yaml.go:1923 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func ensureTrailingBlankOrComment(lineNum int, rem string) error {
	trimmed := strings.TrimLeft(rem, " \t")
	if trimmed == "" {
		return nil
	}
	// If non-empty after trimming, '#' requires either leading whitespace or
	// being directly after a delimiter; inside ensureTrailingBlankOrComment,
	// callers pass slices immediately after closing quotes/brackets/headers.
	if strings.HasPrefix(trimmed, "#") && len(trimmed) < len(rem) {
		return nil
	}
	return fmt.Errorf("line %d: unexpected trailing content %q: %w", lineNum, trimmed, ErrInvalidYAML)
}

// stripInlineComment removes a "#" comment preceded by whitespace from an
// unquoted scalar string.
//
// # Parameters
//
//   - s: Unquoted scalar text.
//
// # Returns
//
// Substring of s preceding any whitespace-delimited "#".
//
// # Example
//
//	fmt.Println(stripInlineComment("prod # env")) // "prod "
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/strictyaml/yaml.go:1654 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func stripInlineComment(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
			return s[:i]
		}
	}
	return s
}

// isNullLiteral reports whether s is a recognized unquoted YAML null token.
//
// # Parameters
//
//   - s: Trimmed unquoted scalar string.
//
// # Returns
//
// true for "", "null", "Null", "NULL", or "~"; false otherwise.
//
// # Example
//
//	fmt.Println(isNullLiteral("~")) // true
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/strictyaml/yaml.go:1656 (direct call)
//   - internal/strictyaml/yaml.go:2522 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func isNullLiteral(s string) bool {
	switch s {
	case "", "null", "Null", "NULL", "~":
		return true
	default:
		return false
	}
}

// isSequenceItemStart reports whether text begins with a YAML sequence dash
// ("-" at EOL or followed by space or tab).
//
// # Parameters
//
//   - text: Line text starting at the candidate indentation column.
//
// # Returns
//
// true when text begins a block sequence item.
//
// # Example
//
//	fmt.Println(isSequenceItemStart("- host1")) // true
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/strictyaml/yaml.go:894 (direct call)
//   - internal/strictyaml/yaml.go:1009 (direct call)
//   - internal/strictyaml/yaml.go:1099 (direct call)
//   - internal/strictyaml/yaml.go:1159 (direct call)
//   - internal/strictyaml/yaml.go:1231 (direct call)
//   - internal/strictyaml/yaml.go:1259 (direct call)
//   - internal/strictyaml/yaml.go:1360 (direct call)
//   - internal/strictyaml/yaml.go:1517 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func isSequenceItemStart(text string) bool {
	if len(text) == 0 || text[0] != '-' {
		return false
	}
	return len(text) == 1 || text[1] == ' ' || text[1] == '\t'
}

// isDocStartMarker reports whether raw is a top-level "---" YAML document
// start marker (with optional trailing whitespace and "#" comment).
//
// # Parameters
//
//   - raw: Full line text without trailing newline.
//
// # Returns
//
// true if raw represents "---".
//
// # Example
//
//	fmt.Println(isDocStartMarker("--- # start")) // true
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/strictyaml/yaml.go:767 (direct call)
//   - internal/strictyaml/yaml.go:785 (direct call)
//   - internal/strictyaml/yaml.go:799 (direct call)
//   - internal/strictyaml/yaml.go:846 (direct call)
//   - internal/strictyaml/yaml.go:999 (direct call)
//   - internal/strictyaml/yaml.go:1091 (direct call)
//   - internal/strictyaml/yaml.go:1150 (direct call)
//   - internal/strictyaml/yaml.go:1224 (direct call)
//   - internal/strictyaml/yaml.go:1253 (direct call)
//   - internal/strictyaml/yaml.go:1351 (direct call)
//   - internal/strictyaml/yaml.go:1508 (direct call)
//   - internal/strictyaml/yaml.go:1767 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func isDocStartMarker(raw string) bool {
	if !strings.HasPrefix(raw, "---") {
		return false
	}
	if len(raw) == 3 {
		return true
	}
	if raw[3] != ' ' && raw[3] != '\t' {
		return false
	}
	rem := strings.TrimLeft(raw[3:], " \t")
	return rem == "" || strings.HasPrefix(rem, "#")
}

// isDocEndMarker reports whether raw is a top-level "..." YAML document
// end marker (with optional trailing whitespace and "#" comment).
//
// # Parameters
//
//   - raw: Full line text without trailing newline.
//
// # Returns
//
// true if raw represents "...".
//
// # Example
//
//	fmt.Println(isDocEndMarker("...")) // true
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/strictyaml/yaml.go:778 (direct call)
//   - internal/strictyaml/yaml.go:802 (direct call)
//   - internal/strictyaml/yaml.go:999 (direct call)
//   - internal/strictyaml/yaml.go:1091 (direct call)
//   - internal/strictyaml/yaml.go:1150 (direct call)
//   - internal/strictyaml/yaml.go:1224 (direct call)
//   - internal/strictyaml/yaml.go:1253 (direct call)
//   - internal/strictyaml/yaml.go:1351 (direct call)
//   - internal/strictyaml/yaml.go:1508 (direct call)
//   - internal/strictyaml/yaml.go:1767 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func isDocEndMarker(raw string) bool {
	if !strings.HasPrefix(raw, "...") {
		return false
	}
	if len(raw) == 3 {
		return true
	}
	if raw[3] != ' ' && raw[3] != '\t' {
		return false
	}
	rem := strings.TrimLeft(raw[3:], " \t")
	return rem == "" || strings.HasPrefix(rem, "#")
}

// isAllSpaces reports whether s consists exclusively of ASCII space bytes.
//
// # Parameters
//
//   - s: Line string to inspect.
//
// # Returns
//
// true when s is empty or contains only ' ' characters.
//
// # Example
//
//	fmt.Println(isAllSpaces("   ")) // true
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/strictyaml/yaml.go:1747 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func isAllSpaces(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != ' ' {
			return false
		}
	}
	return true
}
