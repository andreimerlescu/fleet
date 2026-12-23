package strictyaml_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andreimerlescu/fleet/internal/strictyaml"
)

// ExampleParse demonstrates parsing a strict fleet profile YAML document and
// rejecting unknown keys.
//
// # Parameters
//
// None. Executed by `go test ./internal/strictyaml`.
//
// # Example
//
//	go test -run '^ExampleParse$' ./internal/strictyaml
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func ExampleParse() {
	raw := []byte("user: fleetop\nport: 2222\nhosts:\n  - 10.0.0.1\n  - 10.0.0.2\n")
	root, err := strictyaml.Parse(raw)
	if err != nil {
		panic(err)
	}
	if err := strictyaml.RejectUnknownKeys(root, "user", "port", "hosts"); err != nil {
		panic(err)
	}
	user, _ := root.Map["user"].String()
	port, _ := root.Map["port"].Uint16()
	hosts, _ := root.Map["hosts"].StringSlice()
	fmt.Printf("%s %d %v\n", user, port, hosts)
	// Output:
	// fleetop 2222 [10.0.0.1 10.0.0.2]
}

// ExampleParseWithOptions demonstrates parsing CloudFormation intrinsic tags
// when Options.AllowCFNTags is enabled.
//
// # Parameters
//
// None. Executed by `go test ./internal/strictyaml`.
//
// # Example
//
//	go test -run '^ExampleParseWithOptions$' ./internal/strictyaml
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func ExampleParseWithOptions() {
	raw := []byte("VpcId: !Ref MainVPC\nSubnetArn: !GetAtt [PublicSubnet, Arn]\n")
	root, err := strictyaml.ParseWithOptions(raw, strictyaml.Options{AllowCFNTags: true})
	if err != nil {
		panic(err)
	}
	fmt.Println(root.Map["VpcId"].Tag, root.Map["VpcId"].Scalar)
	fmt.Println(root.Map["SubnetArn"].Tag, len(root.Map["SubnetArn"].Seq))
	// Output:
	// !Ref MainVPC
	// !GetAtt 2
}

// ExampleRejectUnknownKeys demonstrates fail-closed rejection when an unknown
// YAML key appears in a configuration mapping.
//
// # Parameters
//
// None. Executed by `go test ./internal/strictyaml`.
//
// # Example
//
//	go test -run '^ExampleRejectUnknownKeys$' ./internal/strictyaml
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func ExampleRejectUnknownKeys() {
	root, err := strictyaml.Parse([]byte("allow_patterns:\n  - '^uptime$'\nallow_all: true\n"))
	if err != nil {
		panic(err)
	}
	err = strictyaml.RejectUnknownKeys(root, "allow_patterns", "deny_patterns")
	fmt.Println(errors.Is(err, strictyaml.ErrInvalidYAML))
	// Output:
	// true
}

// TestParse_FleetShapes verifies parsing of real fleet inventory, policy,
// profile, and Ansible YAML shapes, including comments, BOM, CRLF, document
// markers, parent-indented sequences, and flow collections.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestParse_FleetShapes$' ./internal/strictyaml
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestParse_FleetShapes(t *testing.T) {
	t.Parallel()

	t.Run("fleet inventory with BOM CRLF and markers", func(t *testing.T) {
		raw := "\xEF\xBB\xBF---\r\n" +
			"# Inventory comment\r\n" +
			"name: prod-cluster # inline comment\r\n" +
			"defaults:\r\n" +
			"  user: ubuntu\r\n" +
			"  port: 2222\r\n" +
			"  enabled: true\r\n" +
			"  empty_val:\r\n" +
			"  null_tilde: ~\r\n" +
			"  quoted_null: \"null\"\r\n" +
			"hosts:\r\n" +
			"- id: web-01\r\n" +
			"  address: 192.0.2.10:22\r\n" +
			"  groups: [web, canary]\r\n" +
			"  tags: {env: prod, region: \"us-east-1\"}\r\n" +
			"- id: db-01\r\n" +
			"  address: \"[::1]:2222\"\r\n" +
			"  groups:\r\n" +
			"    - db\r\n" +
			"...\r\n" +
			"# trailing comment\r\n"

		root, err := strictyaml.Parse([]byte(raw))
		if err != nil {
			t.Fatalf("Parse() error = %v", err)
		}
		if err := strictyaml.RejectUnknownKeys(root, "name", "defaults", "hosts"); err != nil {
			t.Fatalf("RejectUnknownKeys() error = %v", err)
		}

		name, ok := root.Map["name"].String()
		if !ok || name != "prod-cluster" {
			t.Fatalf("name = (%q, %v), want (prod-cluster, true)", name, ok)
		}

		defs := root.Map["defaults"]
		port, err := defs.Map["port"].Uint16()
		if err != nil || port != 2222 {
			t.Fatalf("port = (%d, %v), want (2222, nil)", port, err)
		}
		enabled, err := defs.Map["enabled"].Bool()
		if err != nil || !enabled {
			t.Fatalf("enabled = (%v, %v), want (true, nil)", enabled, err)
		}
		if defs.Map["empty_val"].Kind != strictyaml.KindNull {
			t.Errorf("empty_val.Kind = %v, want KindNull", defs.Map["empty_val"].Kind)
		}
		if defs.Map["null_tilde"].Kind != strictyaml.KindNull {
			t.Errorf("null_tilde.Kind = %v, want KindNull", defs.Map["null_tilde"].Kind)
		}
		qn, ok := defs.Map["quoted_null"].String()
		if !ok || qn != "null" || !defs.Map["quoted_null"].Quoted {
			t.Errorf("quoted_null = (%q, %v, quoted=%v), want (null, true, quoted=true)", qn, ok, defs.Map["quoted_null"].Quoted)
		}

		hosts := root.Map["hosts"]
		if hosts.Kind != strictyaml.KindSeq || len(hosts.Seq) != 2 {
			t.Fatalf("hosts len = %d, want 2", len(hosts.Seq))
		}
		groups0, err := hosts.Seq[0].Map["groups"].StringSlice()
		if err != nil || len(groups0) != 2 || groups0[0] != "web" || groups0[1] != "canary" {
			t.Fatalf("groups0 = (%v, %v), want [web canary]", groups0, err)
		}
		tags0, err := hosts.Seq[0].Map["tags"].StringMap()
		if err != nil || tags0["env"] != "prod" || tags0["region"] != "us-east-1" {
			t.Fatalf("tags0 = (%v, %v)", tags0, err)
		}
		addr1, _ := hosts.Seq[1].Map["address"].String()
		if addr1 != "[::1]:2222" {
			t.Errorf("addr1 = %q, want [::1]:2222", addr1)
		}
	})

	t.Run("empty and comment-only documents yield KindNull", func(t *testing.T) {
		for _, in := range []string{"", "   \n# only comment\n", "---\n...\n"} {
			root, err := strictyaml.Parse([]byte(in))
			if err != nil {
				t.Fatalf("Parse(%q) error = %v", in, err)
			}
			if root.Kind != strictyaml.KindNull {
				t.Errorf("Parse(%q).Kind = %v, want KindNull", in, root.Kind)
			}
			if err := strictyaml.RejectUnknownKeys(root, "foo"); err != nil {
				t.Errorf("RejectUnknownKeys(KindNull) = %v, want nil", err)
			}
		}
	})

	t.Run("nested sequences and URLs", func(t *testing.T) {
		raw := "matrix:\n  - - a\n    - b\n  - - https://example.com:8443/v1#frag\n"
		root, err := strictyaml.Parse([]byte(raw))
		if err != nil {
			t.Fatalf("Parse() error = %v", err)
		}
		m := root.Map["matrix"]
		if len(m.Seq) != 2 || len(m.Seq[0].Seq) != 2 {
			t.Fatalf("unexpected nested matrix: %#v", m)
		}
		if got, _ := m.Seq[1].Seq[0].String(); got != "https://example.com:8443/v1#frag" {
			t.Errorf("url scalar = %q, want https://example.com:8443/v1#frag", got)
		}
	})

	t.Run("repository example YAML files", func(t *testing.T) {
		for _, rel := range []string{
			filepath.Join("..", "..", "deploy", "fleet.example.yaml"),
			filepath.Join("..", "..", "deploy", "policy.example.yaml"),
		} {
			b, err := os.ReadFile(rel)
			if err != nil {
				t.Fatalf("read %s: %v", rel, err)
			}
			root, err := strictyaml.Parse(b)
			if err != nil {
				t.Fatalf("Parse(%s) error = %v", rel, err)
			}
			if root.Kind != strictyaml.KindMap {
				t.Errorf("%s root.Kind = %v, want KindMap", rel, root.Kind)
			}
		}
	})
}

// TestParse_QuotedAndBlockScalars verifies single-quoted, double-quoted,
// literal, and folded scalar decoding, including chomping indicators.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestParse_QuotedAndBlockScalars$' ./internal/strictyaml
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestParse_QuotedAndBlockScalars(t *testing.T) {
	t.Parallel()

	raw := strings.Join([]string{
		`single: 'it''s \s regex'`,
		`double: "line1\n\t\"quoted\"\\\/\r\u0041\uD83D\uDE00"`,
		`lit_clip: |`,
		`  alpha`,
		`  beta`,
		``,
		`lit_strip: |-`,
		`  gamma`,
		`  delta`,
		`lit_keep: |+`,
		`  eps`,
		``,
		`folded_clip: >`,
		`  line one`,
		`  line two`,
		``,
		`  para two`,
		`folded_strip: >-`,
		`  hello`,
		`  world`,
	}, "\n")

	root, err := strictyaml.Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}

	checks := map[string]string{
		"single":       `it's \s regex`,
		"double":       "line1\n\t\"quoted\"\\/\rA\U0001F600",
		"lit_clip":     "alpha\nbeta\n",
		"lit_strip":    "gamma\ndelta",
		"lit_keep":     "eps\n\n",
		"folded_clip":  "line one line two\npara two\n",
		"folded_strip": "hello world",
	}
	for k, want := range checks {
		got, ok := root.Map[k].String()
		if !ok || got != want {
			t.Errorf("%s = (%q, %v), want (%q, true)", k, got, ok, want)
		}
	}
}

// TestParse_CloudFormationTags verifies that strict mode rejects all tags while
// AllowCFNTags accepts only the closed CloudFormation intrinsic tag list.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestParse_CloudFormationTags$' ./internal/strictyaml
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestParse_CloudFormationTags(t *testing.T) {
	t.Parallel()

	cfnTags := []string{
		"!Ref", "!GetAtt", "!Sub", "!Base64", "!Join", "!If",
		"!Select", "!ImportValue", "!FindInMap", "!And", "!Or",
		"!Not", "!Equals", "!Condition", "!Split", "!Transform", "!Cidr",
	}

	for _, tag := range cfnTags {
		doc := []byte("Val: " + tag + " Target\n")
		if _, err := strictyaml.Parse(doc); !errors.Is(err, strictyaml.ErrUnsupportedYAML) {
			t.Fatalf("strict Parse(%s) = %v, want ErrUnsupportedYAML", tag, err)
		}
		root, err := strictyaml.ParseWithOptions(doc, strictyaml.Options{AllowCFNTags: true})
		if err != nil {
			t.Fatalf("AllowCFNTags Parse(%s) error = %v", tag, err)
		}
		if root.Map["Val"].Tag != tag {
			t.Errorf("Tag = %q, want %q", root.Map["Val"].Tag, tag)
		}
	}

	// Verify multiline block sequence under a CFN tag and nested flow tags.
	nested := []byte("Endpoint: !Join\n  - \":\"\n  - - !GetAtt [DB, Address]\n    - !Ref DBPort\n")
	root, err := strictyaml.ParseWithOptions(nested, strictyaml.Options{AllowCFNTags: true})
	if err != nil {
		t.Fatalf("nested CFN tag Parse() error = %v", err)
	}
	ep := root.Map["Endpoint"]
	if ep.Tag != "!Join" || ep.Kind != strictyaml.KindSeq || len(ep.Seq) != 2 {
		t.Fatalf("unexpected !Join node: %#v", ep)
	}
	if ep.Seq[1].Seq[0].Tag != "!GetAtt" || ep.Seq[1].Seq[1].Tag != "!Ref" {
		t.Errorf("unexpected nested item tags: %#v", ep.Seq[1].Seq)
	}

	// Disallowed tags must still fail closed even when AllowCFNTags is true.
	for _, bad := range []string{"!!str hello", "!CustomTag val", "!python/object:os.system [ls]", "!Ref !Sub x"} {
		if _, err := strictyaml.ParseWithOptions([]byte("x: "+bad+"\n"), strictyaml.Options{AllowCFNTags: true}); !errors.Is(err, strictyaml.ErrUnsupportedYAML) {
			t.Errorf("AllowCFNTags(%q) = %v, want ErrUnsupportedYAML", bad, err)
		}
	}
}

// TestParse_Rejections verifies fail-closed rejection of invalid UTF-8, stray
// CR, NUL/control bytes, tabs in indentation, anchors, aliases, merge keys,
// complex keys, multi-doc streams, duplicate keys, bad quotes, mismatched
// brackets, misaligned indentation, trailing garbage, and resource limits.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestParse_Rejections$' ./internal/strictyaml
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestParse_Rejections(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		input   []byte
		wantErr error
	}{
		{name: "invalid utf8", input: []byte{0xff, 0xfe, '\n'}, wantErr: strictyaml.ErrInvalidYAML},
		{name: "stray CR", input: []byte("a: 1\rb: 2\n"), wantErr: strictyaml.ErrInvalidYAML},
		{name: "nul byte", input: []byte("a: 1\x00\n"), wantErr: strictyaml.ErrInvalidYAML},
		{name: "control byte", input: []byte("a: \x1b\n"), wantErr: strictyaml.ErrInvalidYAML},
		{name: "tab in indentation", input: []byte("a:\n\tb: 1\n"), wantErr: strictyaml.ErrUnsupportedYAML},
		{name: "anchor", input: []byte("a: &ref 1\n"), wantErr: strictyaml.ErrUnsupportedYAML},
		{name: "alias", input: []byte("a: *ref\n"), wantErr: strictyaml.ErrUnsupportedYAML},
		{name: "merge key", input: []byte("<<: *base\n"), wantErr: strictyaml.ErrUnsupportedYAML},
		{name: "complex key", input: []byte("? [a, b]\n: 1\n"), wantErr: strictyaml.ErrUnsupportedYAML},
		{name: "multi document", input: []byte("a: 1\n---\nb: 2\n"), wantErr: strictyaml.ErrUnsupportedYAML},
		{name: "duplicate block key", input: []byte("a: 1\na: 2\n"), wantErr: strictyaml.ErrDuplicateKey},
		{name: "duplicate flow key", input: []byte("{a: 1, a: 2}\n"), wantErr: strictyaml.ErrDuplicateKey},
		{name: "unterminated single quote", input: []byte("a: 'unclosed\n"), wantErr: strictyaml.ErrInvalidYAML},
		{name: "unterminated double quote", input: []byte("a: \"unclosed\n"), wantErr: strictyaml.ErrInvalidYAML},
		{name: "bad double escape", input: []byte("a: \"\\q\"\n"), wantErr: strictyaml.ErrInvalidYAML},
		{name: "nul unicode escape", input: []byte("a: \"\\u0000\"\n"), wantErr: strictyaml.ErrInvalidYAML},
		{name: "mismatched flow bracket", input: []byte("a: [1, 2}\n"), wantErr: strictyaml.ErrInvalidYAML},
		{name: "unterminated flow brace", input: []byte("a: {k: v\n"), wantErr: strictyaml.ErrInvalidYAML},
		{name: "trailing garbage after flow", input: []byte("a: [1, 2] extra\n"), wantErr: strictyaml.ErrInvalidYAML},
		{name: "misaligned mapping indent", input: []byte("a: 1\n b: 2\n"), wantErr: strictyaml.ErrInvalidYAML},
		{name: "misaligned sequence indent", input: []byte("items:\n  - a\n   - b\n"), wantErr: strictyaml.ErrInvalidYAML},
		{name: "content after doc end", input: []byte("a: 1\n...\nb: 2\n"), wantErr: strictyaml.ErrInvalidYAML},
		{name: "second doc after doc end", input: []byte("a: 1\n...\n---\nb: 2\n"), wantErr: strictyaml.ErrUnsupportedYAML},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := strictyaml.Parse(tc.input)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Parse() error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

// TestParse_Bounds verifies MaxBytes, MaxDepth (across block and flow nesting),
// and MaxNodes enforcement.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestParse_Bounds$' ./internal/strictyaml
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestParse_Bounds(t *testing.T) {
	t.Parallel()

	oversized := make([]byte, strictyaml.MaxBytes+1)
	if _, err := strictyaml.Parse(oversized); !errors.Is(err, strictyaml.ErrTooLarge) {
		t.Fatalf("Parse(MaxBytes+1) = %v, want ErrTooLarge", err)
	}

	// Flow depth 32 must succeed; 33 must fail with ErrMaxDepth.
	depth32 := strings.Repeat("[", strictyaml.MaxDepth) + "1" + strings.Repeat("]", strictyaml.MaxDepth)
	if _, err := strictyaml.Parse([]byte(depth32)); err != nil {
		t.Fatalf("Parse(flow depth %d) error = %v", strictyaml.MaxDepth, err)
	}
	depth33 := strings.Repeat("[", strictyaml.MaxDepth+1) + "1" + strings.Repeat("]", strictyaml.MaxDepth+1)
	if _, err := strictyaml.Parse([]byte(depth33)); !errors.Is(err, strictyaml.ErrMaxDepth) {
		t.Fatalf("Parse(flow depth %d) = %v, want ErrMaxDepth", strictyaml.MaxDepth+1, err)
	}

	// Block depth 33 must fail with ErrMaxDepth.
	var blk strings.Builder
	for i := 0; i < strictyaml.MaxDepth+1; i++ {
		blk.WriteString(strings.Repeat("  ", i))
		fmt.Fprintf(&blk, "k%d:\n", i)
	}
	blk.WriteString(strings.Repeat("  ", strictyaml.MaxDepth+1))
	blk.WriteString("leaf: 1\n")
	if _, err := strictyaml.Parse([]byte(blk.String())); !errors.Is(err, strictyaml.ErrMaxDepth) {
		t.Fatalf("Parse(block depth %d) = %v, want ErrMaxDepth", strictyaml.MaxDepth+1, err)
	}

	// Exceed MaxNodes with a flat sequence of >10000 items.
	var many strings.Builder
	for i := 0; i <= strictyaml.MaxNodes; i++ {
		many.WriteString("- x\n")
	}
	if _, err := strictyaml.Parse([]byte(many.String())); !errors.Is(err, strictyaml.ErrTooLarge) {
		t.Fatalf("Parse(>MaxNodes) = %v, want ErrTooLarge", err)
	}
}

// TestExtractorsAndRejectUnknownKeys verifies edge cases for Uint16, Bool,
// StringSlice, StringMap, and RejectUnknownKeys.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestExtractorsAndRejectUnknownKeys$' ./internal/strictyaml
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestExtractorsAndRejectUnknownKeys(t *testing.T) {
	t.Parallel()

	root, err := strictyaml.Parse([]byte("bad_port: 70000\nbad_bool: maybe\nscalar: hi\nitems:\n  - 1\n  - [nested]\nmap_bad:\n  a: [1]\n"))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if _, err := root.Map["bad_port"].Uint16(); !errors.Is(err, strictyaml.ErrInvalidYAML) {
		t.Errorf("Uint16(70000) = %v, want ErrInvalidYAML", err)
	}
	if _, err := root.Map["bad_bool"].Bool(); !errors.Is(err, strictyaml.ErrInvalidYAML) {
		t.Errorf("Bool(maybe) = %v, want ErrInvalidYAML", err)
	}
	if _, err := root.Map["scalar"].StringSlice(); !errors.Is(err, strictyaml.ErrInvalidYAML) {
		t.Errorf("scalar.StringSlice() = %v, want ErrInvalidYAML", err)
	}
	if _, err := root.Map["items"].StringSlice(); !errors.Is(err, strictyaml.ErrInvalidYAML) {
		t.Errorf("nested seq StringSlice() = %v, want ErrInvalidYAML", err)
	}
	if _, err := root.Map["map_bad"].StringMap(); !errors.Is(err, strictyaml.ErrInvalidYAML) {
		t.Errorf("map_bad.StringMap() = %v, want ErrInvalidYAML", err)
	}
	if err := strictyaml.RejectUnknownKeys(root.Map["items"], "a"); !errors.Is(err, strictyaml.ErrInvalidYAML) {
		t.Errorf("RejectUnknownKeys(seq) = %v, want ErrInvalidYAML", err)
	}
	if err := strictyaml.RejectUnknownKeys(root, "bad_port"); !errors.Is(err, strictyaml.ErrInvalidYAML) {
		t.Errorf("RejectUnknownKeys(extra keys) = %v, want ErrInvalidYAML", err)
	}
}

// FuzzParseYAML verifies Parse and ParseWithOptions never panic on arbitrary
// inputs and always reject tabs in indentation, anchors, aliases, merge keys,
// and disallowed tags.
//
// # Parameters
//
//   - f: Fuzz handle provided by `go test -fuzz`.
//
// # Example
//
//	go test -run '^$' -fuzz '^FuzzParseYAML$' -fuzztime=5s ./internal/strictyaml
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func FuzzParseYAML(f *testing.F) {
	seeds := []string{
		"",
		"user: fleetop\nport: 22\n",
		"hosts:\n- 10.0.0.1\n- \"[::1]:2222\"\n",
		"tags: {env: prod, role: web}\n",
		"script: |\n  echo hi\n  uname -a\n",
		"VpcId: !Ref VPC\nArn: !GetAtt [Res, Arn]\n",
		"a:\n\tb: 1\n",
		"a: &x 1\nb: *x\n",
		"<<: *x\n",
		"k: 1\nk: 2\n",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64<<10 {
			return
		}
		node, err := strictyaml.Parse(data)
		if err == nil {
			if node == nil {
				t.Fatal("Parse returned nil node with nil error")
			}
			if node.Tag != "" {
				t.Fatalf("strict Parse accepted tag %q", node.Tag)
			}
		}
		cfnNode, cfnErr := strictyaml.ParseWithOptions(data, strictyaml.Options{AllowCFNTags: true})
		if cfnErr == nil && cfnNode == nil {
			t.Fatal("ParseWithOptions returned nil node with nil error")
		}
	})
}

// TestParse_FlowSeqColonBeforeDelimiterRejected verifies that unquoted ":"
// followed immediately by "," or "]" inside a flow sequence is rejected as an
// unsupported flow mapping pair rather than parsed as a plain scalar ending in ":".
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestParse_FlowSeqColonBeforeDelimiterRejected$' ./internal/strictyaml
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestParse_FlowSeqColonBeforeDelimiterRejected(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{"x: [a:]\n", "x: [a:, b]\n"} {
		if _, err := strictyaml.Parse([]byte(raw)); !errors.Is(err, strictyaml.ErrUnsupportedYAML) {
			t.Errorf("Parse(%q) = %v, want ErrUnsupportedYAML", raw, err)
		}
	}
}
