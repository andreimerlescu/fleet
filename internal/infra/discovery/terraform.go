package discovery

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/andreimerlescu/fleet/internal/security"
)

var terraformComputeTypes = map[string]bool{
	"aws_instance":                  true,
	"google_compute_instance":       true,
	"azurerm_linux_virtual_machine": true,
	"digitalocean_droplet":          true,
	"hcloud_server":                 true,
	"docker_container":              true,
	"null_resource":                 true,
}

type tfDeclaredResource struct {
	resType    string
	name       string
	sourceFile string
	dir        string
	user       string
	port       uint16
	keyFile    string
	address    string
	tags       map[string]string
}

type tfDeclaredOutput struct {
	name       string
	valueExpr  string
	sourceFile string
	dir        string
}

type tfStateDocument struct {
	Version   int                      `json:"version"`
	Outputs   map[string]tfStateOutput `json:"outputs"`
	Resources []tfStateResource        `json:"resources"`
}

type tfStateOutput struct {
	Value     json.RawMessage `json:"value"`
	Sensitive bool            `json:"sensitive"`
}

type tfStateResource struct {
	Mode      string            `json:"mode"`
	Type      string            `json:"type"`
	Name      string            `json:"name"`
	Instances []tfStateInstance `json:"instances"`
}

type tfStateInstance struct {
	IndexKey   any            `json:"index_key"`
	Attributes map[string]any `json:"attributes"`
}

// scanTerraform inspects *.tf files, terraform.tfstate /
// .terraform/terraform.tfstate, and optional `terraform -chdir=<dir> output -json`
// (--live) across the workspace.
//
// # Parameters
//
//   - ctx: Controls cancellation and subprocess timeouts.
//   - absRoot: Absolute workspace root directory.
//   - files: Sorted workspace-relative file paths from walkWorkspace.
//   - opts: Normalized DiscoverOptions (SSH fallbacks, Live, TerraformBin).
//
// # Returns
//
// providerScanResult containing discovered Terraform hosts and non-fatal
// warnings, or an error wrapping security.ErrMissingBinary or
// ErrLiveCommandFailed when opts.Live is true and terraform fails.
//
// # Example
//
//	res, err := scanTerraform(context.Background(), "/tmp/ws", []string{"main.tf"}, DiscoverOptions{})
//	_, _ = res, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/discover.go:213 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func scanTerraform(ctx context.Context, absRoot string, files []string, opts DiscoverOptions) (providerScanResult, error) {
	var res providerScanResult
	tfDirsSet := make(map[string]bool)
	var tfFiles []string
	var stateFiles []string

	for _, rel := range files {
		base := path.Base(rel)
		dir := path.Dir(rel)
		switch {
		case strings.HasSuffix(base, ".tf"):
			tfFiles = append(tfFiles, rel)
			tfDirsSet[dir] = true
			res.detected = true
		case base == "terraform.tfstate" || rel == ".terraform/terraform.tfstate" || strings.HasSuffix(rel, "/.terraform/terraform.tfstate"):
			stateFiles = append(stateFiles, rel)
			if strings.HasSuffix(rel, "/.terraform/terraform.tfstate") || rel == ".terraform/terraform.tfstate" {
				parentDir := path.Dir(path.Dir(rel))
				if parentDir == "" {
					parentDir = "."
				}
				tfDirsSet[parentDir] = true
			} else {
				tfDirsSet[dir] = true
			}
			res.detected = true
		}
	}

	if !res.detected && !(opts.Live && opts.Provider == "terraform") {
		return res, nil
	}

	declaredByKey := make(map[string]tfDeclaredResource)
	var declaredOrder []string
	declaredOutputs := make(map[string]tfDeclaredOutput)

	for _, rel := range tfFiles {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		data, tooLarge, err := readBoundedFile(absRoot, rel)
		if err != nil {
			res.warnings = append(res.warnings, fmt.Sprintf("terraform read %q: %v", rel, err))
			continue
		}
		if tooLarge {
			res.warnings = append(res.warnings, fmt.Sprintf("terraform skipped %q: exceeds %d bytes", rel, maxFileBytes))
			continue
		}

		resources, outputs, parseErr := parseTerraformHCL(rel, string(data))
		if parseErr != nil {
			res.warnings = append(res.warnings, fmt.Sprintf("terraform parse %q: %v", rel, parseErr))
			continue
		}
		for _, r := range resources {
			if r.keyFile != "" {
				if expanded, expErr := security.ExpandHomePath(r.keyFile); expErr == nil {
					r.keyFile = expanded
				}
			}
			k := r.dir + "|" + r.resType + "." + r.name
			if _, exists := declaredByKey[k]; !exists {
				declaredOrder = append(declaredOrder, k)
			}
			declaredByKey[k] = r
		}
		for _, out := range outputs {
			declaredOutputs[out.dir+"|"+out.name] = out
		}
	}

	// Track provisioned addresses and which declared keys were satisfied by state.
	satisfiedDeclared := make(map[string]bool)
	seenAddrs := make(map[string]bool)

	for _, rel := range stateFiles {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		data, tooLarge, err := readBoundedFile(absRoot, rel)
		if err != nil {
			res.warnings = append(res.warnings, fmt.Sprintf("terraform state read %q: %v", rel, err))
			continue
		}
		if tooLarge {
			res.warnings = append(res.warnings, fmt.Sprintf("terraform state skipped %q: exceeds %d bytes", rel, maxFileBytes))
			continue
		}

		stateHosts, satisfied, stateWarnings := parseTerraformState(rel, data, declaredByKey, opts)
		res.warnings = append(res.warnings, stateWarnings...)
		for k := range satisfied {
			satisfiedDeclared[k] = true
		}
		for _, h := range stateHosts {
			if h.Address != "" {
				seenAddrs[h.Address] = true
			}
			res.hosts = append(res.hosts, h)
		}
	}

	// Run optional --live `terraform -chdir=<dir> output -json` after offline
	// state parsing so live outputs enrich or supplement offline discovery.
	if opts.Live {
		bin, err := resolveBinary(opts.TerraformBin, "terraform")
		if err != nil {
			return res, err
		}
		tfDirs := sortedMapKeys(tfDirsSet)
		if len(tfDirs) == 0 && opts.Provider == "terraform" {
			tfDirs = []string{"."}
		}
		for _, relDir := range tfDirs {
			if err := ctx.Err(); err != nil {
				return res, err
			}
			targetDir := absRoot
			if relDir != "." {
				targetDir = filepath.Join(absRoot, filepath.FromSlash(relDir))
			}
			outBytes, err := runLiveCommand(ctx, absRoot, bin, []string{"TF_IN_AUTOMATION=1"}, "-chdir="+targetDir, "output", "-json")
			if err != nil {
				return res, err
			}
			res.detected = true
			liveHosts, liveWarnings := parseTerraformLiveOutputs(relDir, outBytes, opts, seenAddrs)
			res.warnings = append(res.warnings, liveWarnings...)
			res.hosts = append(res.hosts, liveHosts...)
			if len(liveHosts) > 0 {
				// Mark declared outputs / compute resources in this dir if live outputs produced endpoints.
				for k, decl := range declaredByKey {
					if decl.dir == relDir {
						satisfiedDeclared[k] = true
					}
				}
			}
		}
	}

	// Emit remaining declared compute resources that had no instances in state/live outputs.
	for _, k := range declaredOrder {
		if satisfiedDeclared[k] {
			continue
		}
		decl := declaredByKey[k]
		user := firstNonEmpty(decl.user, opts.DefaultUser)
		port := decl.port
		if port == 0 {
			port = opts.DefaultPort
		}
		keyFile := firstNonEmpty(decl.keyFile, opts.KeyFile)
		readiness := ReadinessDeclared
		nextAction := "run terraform apply, then run fleet trust"
		if decl.address != "" {
			readiness, nextAction = classifyHostReadiness(decl.address, user, keyFile, opts.KnownHostsFile)
		}
		tags := cloneTags(decl.tags)
		if tags == nil {
			tags = make(map[string]string, 1)
		}
		tags["resource_type"] = decl.resType

		res.hosts = append(res.hosts, DiscoveredHost{
			Name:       decl.resType + "." + decl.name,
			Address:    decl.address,
			Port:       port,
			User:       user,
			KeyFile:    keyFile,
			JumpHost:   opts.JumpHost,
			Tags:       tags,
			Provider:   "terraform",
			SourceFile: decl.sourceFile,
			Readiness:  readiness,
			NextAction: nextAction,
		})
	}

	// Suppress unused declaredOutputs warning while keeping parsed output names
	// available for diagnostics if needed.
	_ = declaredOutputs
	return res, nil
}

// parseTerraformHCL scans a single *.tf file for supported compute resource
// blocks and output blocks without external HCL dependencies.
//
// # Parameters
//
//   - relPath: Workspace-relative slash path to the .tf file.
//   - src: UTF-8 file content bounded by maxFileBytes.
//
// # Returns
//
// Extracted declared resources, declared outputs, and any syntax error for
// unbalanced braces, unclosed strings, or unclosed heredocs.
//
// # Example
//
//	resources, outputs, err := parseTerraformHCL("main.tf", `resource "aws_instance" "web" {}`)
//	_, _, _ = resources, outputs, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/terraform.go:149 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func parseTerraformHCL(relPath, src string) ([]tfDeclaredResource, []tfDeclaredOutput, error) {
	tokens, err := tokenizeHCL(src)
	if err != nil {
		return nil, nil, err
	}

	dir := path.Dir(relPath)
	var resources []tfDeclaredResource
	var outputs []tfDeclaredOutput

	i := 0
	for i < len(tokens) {
		tok := tokens[i]
		if tok.kind == hclTokIdent && tok.val == "resource" {
			// Expect: resource "<type>" "<name>" { ... }
			if i+3 < len(tokens) && tokens[i+1].kind == hclTokString && tokens[i+2].kind == hclTokString && tokens[i+3].kind == hclTokLBrace {
				resType := tokens[i+1].val
				resName := tokens[i+2].val
				bodyStart := i + 4
				bodyEnd, err := findMatchingBrace(tokens, i+3)
				if err != nil {
					return nil, nil, err
				}
				if terraformComputeTypes[resType] {
					decl := extractTerraformResource(relPath, dir, resType, resName, tokens[bodyStart:bodyEnd])
					resources = append(resources, decl)
				}
				i = bodyEnd + 1
				continue
			}
		}
		if tok.kind == hclTokIdent && tok.val == "output" {
			if i+2 < len(tokens) && tokens[i+1].kind == hclTokString && tokens[i+2].kind == hclTokLBrace {
				outName := tokens[i+1].val
				bodyStart := i + 3
				bodyEnd, err := findMatchingBrace(tokens, i+2)
				if err != nil {
					return nil, nil, err
				}
				outputs = append(outputs, tfDeclaredOutput{
					name:       outName,
					valueExpr:  extractHCLAttrString(tokens[bodyStart:bodyEnd], "value"),
					sourceFile: relPath,
					dir:        dir,
				})
				i = bodyEnd + 1
				continue
			}
		}
		if tok.kind == hclTokLBrace {
			end, err := findMatchingBrace(tokens, i)
			if err != nil {
				return nil, nil, err
			}
			i = end + 1
			continue
		}
		if tok.kind == hclTokRBrace {
			return nil, nil, fmt.Errorf("unexpected closing brace")
		}
		i++
	}
	return resources, outputs, nil
}

type hclTokKind uint8

const (
	hclTokIdent hclTokKind = iota
	hclTokString
	hclTokNumber
	hclTokLBrace
	hclTokRBrace
	hclTokEquals
	hclTokOther
)

type hclToken struct {
	kind hclTokKind
	val  string
}

// tokenizeHCL performs lexical scanning of HCL text, handling #, //, /* */
// comments, double-quoted strings with ${} awareness, and <<EOF / <<-EOF
// heredocs so brace matching cannot be confused by embedded scripts.
//
// # Parameters
//
//   - src: Raw .tf source string.
//
// # Returns
//
// Slice of hclToken items, or an error on unclosed quotes, block comments, or
// heredoc blocks.
//
// # Example
//
//	toks, err := tokenizeHCL(`resource "aws_instance" "web" {}`)
//	_, _ = toks, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/terraform.go:310 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func tokenizeHCL(src string) ([]hclToken, error) {
	var tokens []hclToken
	n := len(src)
	i := 0
	for i < n {
		c := src[i]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			i++
			continue
		}
		if c == '#' {
			for i < n && src[i] != '\n' {
				i++
			}
			continue
		}
		if c == '/' && i+1 < n {
			if src[i+1] == '/' {
				i += 2
				for i < n && src[i] != '\n' {
					i++
				}
				continue
			}
			if src[i+1] == '*' {
				i += 2
				closed := false
				for i+1 < n {
					if src[i] == '*' && src[i+1] == '/' {
						i += 2
						closed = true
						break
					}
					i++
				}
				if !closed {
					return nil, fmt.Errorf("unterminated block comment")
				}
				continue
			}
		}
		if c == '<' && i+1 < n && src[i+1] == '<' {
			// Parse <<DELIM or <<-DELIM heredoc until a line matching DELIM.
			i += 2
			if i < n && src[i] == '-' {
				i++
			}
			delimStart := i
			for i < n && src[i] != '\n' && src[i] != '\r' && src[i] != ' ' && src[i] != '\t' {
				i++
			}
			delim := src[delimStart:i]
			if delim == "" {
				return nil, fmt.Errorf("empty heredoc delimiter")
			}
			for i < n && src[i] != '\n' {
				i++
			}
			if i < n && src[i] == '\n' {
				i++
			}
			var body strings.Builder
			foundEnd := false
			for i < n {
				lineStart := i
				for i < n && src[i] != '\n' {
					i++
				}
				line := strings.TrimRight(src[lineStart:i], "\r")
				if i < n && src[i] == '\n' {
					i++
				}
				if strings.TrimSpace(line) == delim {
					foundEnd = true
					break
				}
				body.WriteString(line)
				body.WriteByte('\n')
			}
			if !foundEnd {
				return nil, fmt.Errorf("unterminated heredoc %q", delim)
			}
			tokens = append(tokens, hclToken{kind: hclTokString, val: body.String()})
			continue
		}
		if c == '"' {
			i++
			var sb strings.Builder
			interpDepth := 0
			closed := false
			for i < n {
				ch := src[i]
				if ch == '\\' && i+1 < n && interpDepth == 0 {
					i++
					switch src[i] {
					case 'n':
						sb.WriteByte('\n')
					case 't':
						sb.WriteByte('\t')
					case 'r':
						sb.WriteByte('\r')
					case '"', '\\':
						sb.WriteByte(src[i])
					default:
						sb.WriteByte(src[i])
					}
					i++
					continue
				}
				if ch == '$' && i+1 < n && src[i+1] == '{' {
					interpDepth++
					sb.WriteString("${")
					i += 2
					continue
				}
				if interpDepth > 0 {
					if ch == '{' {
						interpDepth++
					} else if ch == '}' {
						interpDepth--
					}
					sb.WriteByte(ch)
					i++
					continue
				}
				if ch == '"' {
					i++
					closed = true
					break
				}
				sb.WriteByte(ch)
				i++
			}
			if !closed {
				return nil, fmt.Errorf("unterminated string literal")
			}
			tokens = append(tokens, hclToken{kind: hclTokString, val: sb.String()})
			continue
		}
		if c == '{' {
			tokens = append(tokens, hclToken{kind: hclTokLBrace, val: "{"})
			i++
			continue
		}
		if c == '}' {
			tokens = append(tokens, hclToken{kind: hclTokRBrace, val: "}"})
			i++
			continue
		}
		if c == '=' {
			if i+1 < n && src[i+1] == '=' {
				tokens = append(tokens, hclToken{kind: hclTokOther, val: "=="})
				i += 2
			} else {
				tokens = append(tokens, hclToken{kind: hclTokEquals, val: "="})
				i++
			}
			continue
		}
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' {
			start := i
			i++
			for i < n && ((src[i] >= 'a' && src[i] <= 'z') || (src[i] >= 'A' && src[i] <= 'Z') || (src[i] >= '0' && src[i] <= '9') || src[i] == '_' || src[i] == '-') {
				i++
			}
			tokens = append(tokens, hclToken{kind: hclTokIdent, val: src[start:i]})
			continue
		}
		if c >= '0' && c <= '9' {
			start := i
			i++
			for i < n && ((src[i] >= '0' && src[i] <= '9') || src[i] == '.') {
				i++
			}
			tokens = append(tokens, hclToken{kind: hclTokNumber, val: src[start:i]})
			continue
		}
		tokens = append(tokens, hclToken{kind: hclTokOther, val: string(c)})
		i++
	}
	return tokens, nil
}

// findMatchingBrace locates the closing '}' index matching the '{' at openIdx.
//
// # Parameters
//
//   - tokens: Tokenized HCL stream.
//   - openIdx: Index of the opening hclTokLBrace token.
//
// # Returns
//
// Index of the matching hclTokRBrace token, or an error if braces are unbalanced.
//
// # Example
//
//	end, err := findMatchingBrace(tokens, 3)
//	_, _ = end, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/terraform.go:328 (direct call)
//   - internal/infra/discovery/terraform.go:344 (direct call)
//   - internal/infra/discovery/terraform.go:359 (direct call)
//   - internal/infra/discovery/terraform.go:684 (direct call)
//   - internal/infra/discovery/terraform.go:711 (direct call)
//   - internal/infra/discovery/terraform.go:753 (direct call)
//   - internal/infra/discovery/terraform.go:795 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func findMatchingBrace(tokens []hclToken, openIdx int) (int, error) {
	depth := 0
	for i := openIdx; i < len(tokens); i++ {
		switch tokens[i].kind {
		case hclTokLBrace:
			depth++
		case hclTokRBrace:
			depth--
			if depth == 0 {
				return i, nil
			}
		}
	}
	return 0, fmt.Errorf("unbalanced '{' in Terraform block")
}

// extractTerraformResource inspects top-level attributes and nested
// connection/tags/labels/triggers blocks inside a compute resource body.
//
// # Parameters
//
//   - relPath: Workspace-relative .tf path.
//   - dir: Workspace-relative parent directory.
//   - resType: Terraform resource type (e.g. "aws_instance").
//   - resName: Terraform resource logical name.
//   - body: Token slice strictly inside the resource block braces.
//
// # Returns
//
// Populated tfDeclaredResource record.
//
// # Example
//
//	decl := extractTerraformResource("main.tf", ".", "aws_instance", "web", body)
//	_ = decl
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/terraform.go:333 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func extractTerraformResource(relPath, dir, resType, resName string, body []hclToken) tfDeclaredResource {
	decl := tfDeclaredResource{
		resType:    resType,
		name:       resName,
		sourceFile: relPath,
		dir:        dir,
	}

	i := 0
	for i < len(body) {
		tok := body[i]
		if tok.kind == hclTokIdent && i+1 < len(body) && body[i+1].kind == hclTokLBrace {
			blockName := tok.val
			end, err := findMatchingBrace(body, i+1)
			if err != nil {
				break
			}
			inner := body[i+2 : end]
			if blockName == "connection" {
				if u := extractHCLAttrString(inner, "user"); u != "" {
					decl.user = u
				}
				if h := extractHCLAttrString(inner, "host"); isLiteralHostOrIP(h) {
					decl.address = h
				}
				if p := extractHCLAttrUint16(inner, "port"); p > 0 {
					decl.port = p
				}
				if k := extractHCLAttrString(inner, "private_key"); k != "" && !strings.Contains(k, "${") {
					decl.keyFile = k
				}
			}
			i = end + 1
			continue
		}

		if tok.kind == hclTokIdent && i+2 < len(body) && body[i+1].kind == hclTokEquals {
			attr := tok.val
			valTok := body[i+2]
			if (attr == "tags" || attr == "labels" || attr == "triggers") && valTok.kind == hclTokLBrace {
				end, err := findMatchingBrace(body, i+2)
				if err != nil {
					break
				}
				kv := extractHCLMapStrings(body[i+3 : end])
				if attr == "triggers" {
					for _, key := range []string{"public_ip", "ip", "host", "address"} {
						if isLiteralHostOrIP(kv[key]) {
							decl.address = kv[key]
							break
						}
					}
					if u := kv["user"]; u != "" && decl.user == "" {
						decl.user = u
					}
				} else if len(kv) > 0 {
					if decl.tags == nil {
						decl.tags = make(map[string]string, len(kv))
					}
					for k, v := range kv {
						decl.tags[k] = v
					}
				}
				i = end + 1
				continue
			}

			if valTok.kind == hclTokString && !strings.Contains(valTok.val, "${") {
				switch attr {
				case "admin_username":
					decl.user = valTok.val
				case "public_ip", "ipv4_address", "private_ip":
					if isLiteralHostOrIP(valTok.val) && decl.address == "" {
						decl.address = valTok.val
					}
				}
			}
			i += 3
			continue
		}

		if tok.kind == hclTokLBrace {
			end, err := findMatchingBrace(body, i)
			if err != nil {
				break
			}
			i = end + 1
			continue
		}
		i++
	}
	return decl
}

// extractHCLAttrString returns the literal string value for attr = "..." within
// a block token slice, ignoring interpolated expressions containing "${".
//
// # Parameters
//
//   - body: Token slice within a single block level.
//   - attr: Attribute identifier to match.
//
// # Returns
//
// Literal string value or empty string if absent or non-literal.
//
// # Example
//
//	user := extractHCLAttrString(tokens, "user")
//	_ = user
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/terraform.go:350 (direct call)
//   - internal/infra/discovery/terraform.go:690 (direct call)
//   - internal/infra/discovery/terraform.go:693 (direct call)
//   - internal/infra/discovery/terraform.go:699 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func extractHCLAttrString(body []hclToken, attr string) string {
	for i := 0; i+2 < len(body); i++ {
		if body[i].kind == hclTokLBrace {
			end, err := findMatchingBrace(body, i)
			if err != nil {
				return ""
			}
			i = end
			continue
		}
		if body[i].kind == hclTokIdent && body[i].val == attr && body[i+1].kind == hclTokEquals && body[i+2].kind == hclTokString {
			if !strings.Contains(body[i+2].val, "${") {
				return body[i+2].val
			}
		}
	}
	return ""
}

// extractHCLAttrUint16 extracts a numeric port literal (1..65535) for attr = N.
//
// # Parameters
//
//   - body: Token slice within a single block level.
//   - attr: Numeric attribute name (such as "port").
//
// # Returns
//
// Validated port in 1..65535, or 0 if absent or invalid.
//
// # Example
//
//	port := extractHCLAttrUint16(tokens, "port")
//	_ = port
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/terraform.go:696 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func extractHCLAttrUint16(body []hclToken, attr string) uint16 {
	for i := 0; i+2 < len(body); i++ {
		if body[i].kind == hclTokIdent && body[i].val == attr && body[i+1].kind == hclTokEquals && body[i+2].kind == hclTokNumber {
			n, err := strconv.ParseUint(body[i+2].val, 10, 16)
			if err == nil && n >= 1 && n <= 65535 {
				return uint16(n)
			}
		}
	}
	return 0
}

// extractHCLMapStrings extracts literal string key-value pairs inside a
// `tags = { ... }` or `labels = { ... }` block.
//
// # Parameters
//
//   - body: Token slice strictly inside the map literal braces.
//
// # Returns
//
// Map of extracted literal key-value pairs.
//
// # Example
//
//	tags := extractHCLMapStrings(tokens)
//	_ = tags
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/terraform.go:715 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func extractHCLMapStrings(body []hclToken) map[string]string {
	out := make(map[string]string)
	for i := 0; i+2 < len(body); i++ {
		kTok := body[i]
		if (kTok.kind == hclTokIdent || kTok.kind == hclTokString) && body[i+1].kind == hclTokEquals && body[i+2].kind == hclTokString {
			if !strings.Contains(body[i+2].val, "${") {
				out[kTok.val] = body[i+2].val
			}
			i += 2
		}
	}
	return out
}

// parseTerraformState decodes a terraform.tfstate JSON document and maps
// managed compute instances and non-sensitive IP outputs to DiscoveredHosts.
//
// # Parameters
//
//   - relPath: Workspace-relative path to the state file.
//   - raw: State JSON bytes bounded by maxFileBytes.
//   - declared: Previously parsed .tf compute declarations keyed by dir|type.name.
//   - opts: Normalized DiscoverOptions.
//
// # Returns
//
// Discovered hosts, set of satisfied declared resource keys, and any warnings.
//
// # Example
//
//	hosts, satisfied, warnings := parseTerraformState("terraform.tfstate", data, nil, DiscoverOptions{})
//	_, _, _ = hosts, satisfied, warnings
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/terraform.go:189 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func parseTerraformState(relPath string, raw []byte, declared map[string]tfDeclaredResource, opts DiscoverOptions) ([]DiscoveredHost, map[string]bool, []string) {
	var state tfStateDocument
	if err := json.Unmarshal(raw, &state); err != nil {
		return nil, nil, []string{fmt.Sprintf("terraform state %q: %v", relPath, err)}
	}

	stateDir := path.Dir(relPath)
	if relPath == ".terraform/terraform.tfstate" {
		stateDir = "."
	} else if strings.HasSuffix(relPath, "/.terraform/terraform.tfstate") {
		stateDir = path.Dir(path.Dir(relPath))
	}

	satisfied := make(map[string]bool)
	seenAddrs := make(map[string]bool)
	var hosts []DiscoveredHost

	for _, res := range state.Resources {
		if res.Mode != "" && res.Mode != "managed" {
			continue
		}
		if !terraformComputeTypes[res.Type] {
			continue
		}
		declKey := stateDir + "|" + res.Type + "." + res.Name
		decl, hasDecl := declared[declKey]
		if len(res.Instances) > 0 && hasDecl {
			satisfied[declKey] = true
		}

		for idx, inst := range res.Instances {
			addr := extractTFStateAddress(res.Type, inst.Attributes)
			if addr == "" && hasDecl {
				addr = decl.address
			}
			user := firstNonEmpty(stringAttr(inst.Attributes, "admin_username"), decl.user, opts.DefaultUser)
			port := decl.port
			if port == 0 {
				port = opts.DefaultPort
			}
			keyFile := firstNonEmpty(decl.keyFile, opts.KeyFile)

			tags := cloneTags(decl.tags)
			if tags == nil {
				tags = make(map[string]string)
			}
			for k, v := range extractStateTags(inst.Attributes) {
				tags[k] = v
			}
			tags["resource_type"] = res.Type

			name := res.Type + "." + res.Name
			if inst.IndexKey != nil {
				name = fmt.Sprintf("%s[%v]", name, inst.IndexKey)
			} else if len(res.Instances) > 1 {
				name = fmt.Sprintf("%s[%d]", name, idx)
			}

			readiness, nextAction := classifyHostReadiness(addr, user, keyFile, opts.KnownHostsFile)
			if addr == "" {
				readiness = ReadinessDeclared
				nextAction = "run terraform apply to allocate an IP, then run fleet trust"
			} else {
				seenAddrs[addr] = true
			}

			hosts = append(hosts, DiscoveredHost{
				Name:       name,
				Address:    addr,
				Port:       port,
				User:       user,
				KeyFile:    keyFile,
				JumpHost:   opts.JumpHost,
				Tags:       tags,
				Provider:   "terraform",
				SourceFile: relPath,
				Readiness:  readiness,
				NextAction: nextAction,
			})
		}
	}

	// Also extract non-sensitive state outputs containing IP/host addresses that
	// were not already emitted by a managed compute resource.
	for _, outName := range sortedMapKeys(state.Outputs) {
		out := state.Outputs[outName]
		if out.Sensitive {
			continue
		}
		vals := extractTFOutputHosts(outName, out.Value)
		for i, addr := range vals {
			if seenAddrs[addr] {
				continue
			}
			seenAddrs[addr] = true
			name := outName
			if len(vals) > 1 {
				name = fmt.Sprintf("%s-%d", outName, i+1)
			}
			readiness, nextAction := classifyHostReadiness(addr, opts.DefaultUser, opts.KeyFile, opts.KnownHostsFile)
			hosts = append(hosts, DiscoveredHost{
				Name:       name,
				Address:    addr,
				Port:       opts.DefaultPort,
				User:       opts.DefaultUser,
				KeyFile:    opts.KeyFile,
				JumpHost:   opts.JumpHost,
				Tags:       map[string]string{"terraform_output": outName},
				Provider:   "terraform",
				SourceFile: relPath,
				Readiness:  readiness,
				NextAction: nextAction,
			})
		}
	}

	return hosts, satisfied, nil
}

// parseTerraformLiveOutputs decodes JSON from `terraform -chdir=<dir> output -json`
// while skipping any output marked `"sensitive": true`.
//
// # Parameters
//
//   - relDir: Workspace-relative Terraform directory ("." for root).
//   - raw: Stdout bytes produced by `terraform output -json`.
//   - opts: Normalized DiscoverOptions.
//   - seenAddrs: Set of addresses already discovered from state; updated in place.
//
// # Returns
//
// Newly discovered live hosts and any non-fatal decode warnings.
//
// # Example
//
//	hosts, warnings := parseTerraformLiveOutputs(".", []byte(`{"public_ips":{"value":["10.0.0.1"]}}`), DiscoverOptions{}, map[string]bool{})
//	_, _ = hosts, warnings
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/terraform.go:226 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func parseTerraformLiveOutputs(relDir string, raw []byte, opts DiscoverOptions, seenAddrs map[string]bool) ([]DiscoveredHost, []string) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "{}" {
		return nil, nil
	}
	var outputs map[string]tfStateOutput
	if err := json.Unmarshal([]byte(trimmed), &outputs); err != nil {
		return nil, []string{fmt.Sprintf("terraform output -json (%s): %v", relDir, err)}
	}

	srcLabel := path.Join(relDir, "terraform output -json")
	if relDir == "." {
		srcLabel = "terraform output -json"
	}

	var hosts []DiscoveredHost
	for _, outName := range sortedMapKeys(outputs) {
		out := outputs[outName]
		if out.Sensitive {
			continue
		}
		vals := extractTFOutputHosts(outName, out.Value)
		for i, addr := range vals {
			if seenAddrs[addr] {
				continue
			}
			seenAddrs[addr] = true
			name := outName
			if len(vals) > 1 {
				name = fmt.Sprintf("%s-%d", outName, i+1)
			}
			readiness, nextAction := classifyHostReadiness(addr, opts.DefaultUser, opts.KeyFile, opts.KnownHostsFile)
			hosts = append(hosts, DiscoveredHost{
				Name:       name,
				Address:    addr,
				Port:       opts.DefaultPort,
				User:       opts.DefaultUser,
				KeyFile:    opts.KeyFile,
				JumpHost:   opts.JumpHost,
				Tags:       map[string]string{"terraform_output": outName},
				Provider:   "terraform",
				SourceFile: srcLabel,
				Readiness:  readiness,
				NextAction: nextAction,
			})
		}
	}
	return hosts, nil
}

// extractTFStateAddress resolves the best reachable IP or hostname from a
// Terraform state instance attribute map.
//
// # Parameters
//
//   - resType: Terraform resource type.
//   - attrs: Decoded state instance attributes map.
//
// # Returns
//
// Extracted IP/hostname string, or "" if none is present.
//
// # Example
//
//	addr := extractTFStateAddress("aws_instance", map[string]any{"public_ip": "1.2.3.4"})
//	_ = addr
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/terraform.go:940 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func extractTFStateAddress(resType string, attrs map[string]any) string {
	if len(attrs) == 0 {
		return ""
	}
	for _, k := range []string{
		"public_ip",
		"public_ip_address",
		"ipv4_address",
		"private_ip",
		"private_ip_address",
		"ipv4_address_private",
		"ip_address",
		"public_dns",
	} {
		if v := stringAttr(attrs, k); isLiteralHostOrIP(v) {
			return v
		}
	}

	if resType == "google_compute_instance" {
		if nis, ok := attrs["network_interface"].([]any); ok && len(nis) > 0 {
			if ni, ok := nis[0].(map[string]any); ok {
				if acs, ok := ni["access_config"].([]any); ok && len(acs) > 0 {
					if ac, ok := acs[0].(map[string]any); ok {
						if nat := stringAttr(ac, "nat_ip"); isLiteralHostOrIP(nat) {
							return nat
						}
					}
				}
				if nip := stringAttr(ni, "network_ip"); isLiteralHostOrIP(nip) {
					return nip
				}
			}
		}
	}

	if resType == "docker_container" {
		if nds, ok := attrs["network_data"].([]any); ok && len(nds) > 0 {
			if nd, ok := nds[0].(map[string]any); ok {
				if ip := stringAttr(nd, "ip_address"); isLiteralHostOrIP(ip) {
					return ip
				}
			}
		}
	}

	if resType == "null_resource" {
		if trigs, ok := attrs["triggers"].(map[string]any); ok {
			for _, k := range []string{"public_ip", "ip", "host", "address"} {
				if v := stringAttr(trigs, k); isLiteralHostOrIP(v) {
					return v
				}
			}
		}
	}
	return ""
}

// extractStateTags collects string tag/label pairs from Terraform state attributes.
//
// # Parameters
//
//   - attrs: Decoded state instance attributes map.
//
// # Returns
//
// Map of string tags or nil when none are present.
//
// # Example
//
//	tags := extractStateTags(map[string]any{"tags": map[string]any{"env": "prod"}})
//	_ = tags
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/terraform.go:955 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func extractStateTags(attrs map[string]any) map[string]string {
	var out map[string]string
	for _, field := range []string{"tags", "labels"} {
		if m, ok := attrs[field].(map[string]any); ok {
			for k, rawV := range m {
				if s, ok := rawV.(string); ok {
					if out == nil {
						out = make(map[string]string)
					}
					out[k] = s
				}
			}
		}
	}
	return out
}

// extractTFOutputHosts extracts valid IP literals (or hostnames when outName
// indicates host/ip endpoints) from a Terraform JSON output value.
//
// # Parameters
//
//   - outName: Terraform output variable name.
//   - rawValue: Raw JSON payload of the output's "value" field.
//
// # Returns
//
// Slice of extracted host or IP strings.
//
// # Example
//
//	addrs := extractTFOutputHosts("public_ips", json.RawMessage(`["10.0.0.1"]`))
//	_ = addrs
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/terraform.go:998 (direct call)
//   - internal/infra/discovery/terraform.go:1075 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func extractTFOutputHosts(outName string, rawValue json.RawMessage) []string {
	if len(rawValue) == 0 {
		return nil
	}
	lowerName := strings.ToLower(outName)
	hostHint := strings.Contains(lowerName, "ip") ||
		strings.Contains(lowerName, "host") ||
		strings.Contains(lowerName, "addr") ||
		strings.Contains(lowerName, "endpoint")

	var single string
	if err := json.Unmarshal(rawValue, &single); err == nil {
		if isValidOutputTarget(single, hostHint) {
			return []string{strings.TrimSpace(single)}
		}
		return nil
	}

	var list []string
	if err := json.Unmarshal(rawValue, &list); err == nil {
		var out []string
		for _, item := range list {
			if isValidOutputTarget(item, hostHint) {
				out = append(out, strings.TrimSpace(item))
			}
		}
		return out
	}
	return nil
}

// isValidOutputTarget determines whether val is an IP literal or (when
// hostHint is true) a safe hostname/endpoint candidate.
//
// # Parameters
//
//   - val: Candidate output string.
//   - hostHint: True when the output variable name suggests host/IP endpoints.
//
// # Returns
//
// true if val should be treated as a discovered target address.
//
// # Example
//
//	_ = isValidOutputTarget("10.0.0.1", false)
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/cloudformation.go:347 (direct call)
//   - internal/infra/discovery/terraform.go:1262 (direct call)
//   - internal/infra/discovery/terraform.go:1272 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func isValidOutputTarget(val string, hostHint bool) bool {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" || strings.ContainsAny(trimmed, " \t\r\n") {
		return false
	}
	if _, err := netip.ParseAddr(trimmed); err == nil {
		return true
	}
	if !hostHint {
		return false
	}
	return isLiteralHostOrIP(trimmed)
}

// isLiteralHostOrIP checks whether s is a plausible IP address or DNS hostname
// free of Terraform interpolation tokens or whitespace.
//
// # Parameters
//
//   - s: Candidate host or IP string.
//
// # Returns
//
// true when s is non-empty, interpolation-free, and looks like an IP or host.
//
// # Example
//
//	_ = isLiteralHostOrIP("10.0.0.5")
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/chef.go:563 (direct call)
//   - internal/infra/discovery/chef.go:566 (direct call)
//   - internal/infra/discovery/cloudformation.go:293 (direct call)
//   - internal/infra/discovery/cloudformation.go:648 (direct call)
//   - internal/infra/discovery/terraform.go:693 (direct call)
//   - internal/infra/discovery/terraform.go:718 (direct call)
//   - internal/infra/discovery/terraform.go:743 (direct call)
//   - internal/infra/discovery/terraform.go:1142 (direct call)
//   - internal/infra/discovery/terraform.go:1152 (direct call)
//   - internal/infra/discovery/terraform.go:1157 (direct call)
//   - internal/infra/discovery/terraform.go:1167 (direct call)
//   - internal/infra/discovery/terraform.go:1177 (direct call)
//   - internal/infra/discovery/terraform.go:1317 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func isLiteralHostOrIP(s string) bool {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" || strings.Contains(trimmed, "${") || strings.ContainsAny(trimmed, " \t\r\n/") {
		return false
	}
	if _, err := netip.ParseAddr(trimmed); err == nil {
		return true
	}
	if strings.HasPrefix(trimmed, "-") || strings.Contains(trimmed, "..") {
		return false
	}
	return strings.Contains(trimmed, ".") || strings.Contains(trimmed, ":")
}

// stringAttr reads a string entry from a decoded JSON attribute map.
//
// # Parameters
//
//   - m: Decoded JSON object map.
//   - key: Attribute key to retrieve.
//
// # Returns
//
// Trimmed string value if present and typed as string, otherwise "".
//
// # Example
//
//	v := stringAttr(map[string]any{"public_ip": "1.2.3.4"}, "public_ip")
//	_ = v
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/chef.go:563 (direct call)
//   - internal/infra/discovery/chef.go:566 (direct call)
//   - internal/infra/discovery/chef.go:571 (direct call)
//   - internal/infra/discovery/chef.go:604 (direct call)
//   - internal/infra/discovery/terraform.go:944 (direct call)
//   - internal/infra/discovery/terraform.go:1142 (direct call)
//   - internal/infra/discovery/terraform.go:1152 (direct call)
//   - internal/infra/discovery/terraform.go:1157 (direct call)
//   - internal/infra/discovery/terraform.go:1167 (direct call)
//   - internal/infra/discovery/terraform.go:1177 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func stringAttr(m map[string]any, key string) string {
	if len(m) == 0 {
		return ""
	}
	if v, ok := m[key].(string); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

// sortedMapKeys returns the keys of m in ascending lexicographical order.
//
// # Parameters
//
//   - m: Generic map with string keys.
//
// # Returns
//
// Sorted slice of keys.
//
// # Example
//
//	keys := sortedMapKeys(map[string]int{"b": 2, "a": 1})
//	_ = keys
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/cloudformation.go:286 (direct call)
//   - internal/infra/discovery/cloudformation.go:329 (direct call)
//   - internal/infra/discovery/cloudformation.go:592 (direct call)
//   - internal/infra/discovery/terraform.go:209 (direct call)
//   - internal/infra/discovery/terraform.go:993 (direct call)
//   - internal/infra/discovery/terraform.go:1070 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func sortedMapKeys[V any](m map[string]V) []string {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
