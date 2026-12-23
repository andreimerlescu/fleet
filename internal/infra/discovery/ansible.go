package discovery

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/andreimerlescu/fleet/internal/inventory"
	"github.com/andreimerlescu/fleet/internal/security"
	"github.com/andreimerlescu/fleet/internal/strictyaml"
)

type ansibleHostRecord struct {
	alias      string
	groups     map[string]bool
	vars       map[string]string
	sourceFile string
}

type ansibleInventoryDoc struct {
	hosts         map[string]*ansibleHostRecord
	hostOrder     []string
	groupVars     map[string]map[string]string
	groupChildren map[string][]string
}

type ansibleConfigDefaults struct {
	remoteUser     string
	privateKeyFile string
	remotePort     uint16
	inventoryPath  string
	jumpHost       string
}

// scanAnsible inspects ansible.cfg, INI/YAML inventories, group_vars/*, and
// host_vars/* in the workspace and extracts SSH hosts, credentials paths,
// groups, and ProxyJump bastion settings.
//
// # Parameters
//
//   - ctx: Context checked for cancellation during file reads.
//   - absRoot: Absolute workspace root directory.
//   - files: Sorted workspace-relative file paths from walkWorkspace.
//   - opts: Normalized DiscoverOptions.
//
// # Returns
//
// providerScanResult containing discovered Ansible hosts and any warnings.
//
// # Example
//
//	res := scanAnsible(context.Background(), "/tmp/ans", []string{"hosts.ini"}, DiscoverOptions{})
//	_ = res
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/discover.go:237 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func scanAnsible(ctx context.Context, absRoot string, files []string, opts DiscoverOptions) providerScanResult {
	var res providerScanResult
	var cfgFiles []string
	var iniFiles []string
	var yamlFiles []string
	var groupVarFiles []string
	var hostVarFiles []string

	fileSet := make(map[string]bool, len(files))
	for _, rel := range files {
		fileSet[rel] = true
		base := path.Base(rel)
		switch {
		case base == "ansible.cfg":
			cfgFiles = append(cfgFiles, rel)
			res.detected = true
		case isAnsibleGroupOrHostVars(rel, "group_vars"):
			groupVarFiles = append(groupVarFiles, rel)
			res.detected = true
		case isAnsibleGroupOrHostVars(rel, "host_vars"):
			hostVarFiles = append(hostVarFiles, rel)
			res.detected = true
		case isAnsibleINIPath(rel):
			iniFiles = append(iniFiles, rel)
			res.detected = true
		case isAnsibleYAMLPath(rel):
			yamlFiles = append(yamlFiles, rel)
			res.detected = true
		}
	}

	var cfgDefaults ansibleConfigDefaults
	for _, rel := range cfgFiles {
		if ctx.Err() != nil {
			break
		}
		data, tooLarge, err := readBoundedFile(absRoot, rel)
		if err != nil {
			res.warnings = append(res.warnings, fmt.Sprintf("ansible read %q: %v", rel, err))
			continue
		}
		if tooLarge {
			res.warnings = append(res.warnings, fmt.Sprintf("ansible skipped %q: exceeds %d bytes", rel, maxFileBytes))
			continue
		}
		parsedCfg := parseAnsibleCfg(string(data))
		if parsedCfg.remoteUser != "" {
			cfgDefaults.remoteUser = parsedCfg.remoteUser
		}
		if parsedCfg.privateKeyFile != "" {
			cfgDefaults.privateKeyFile = parsedCfg.privateKeyFile
		}
		if parsedCfg.remotePort > 0 {
			cfgDefaults.remotePort = parsedCfg.remotePort
		}
		if parsedCfg.jumpHost != "" {
			cfgDefaults.jumpHost = parsedCfg.jumpHost
		}
		if parsedCfg.inventoryPath != "" {
			invRel := path.Clean(path.Join(path.Dir(rel), parsedCfg.inventoryPath))
			if fileSet[invRel] && !slices.Contains(iniFiles, invRel) && !slices.Contains(yamlFiles, invRel) {
				if strings.HasSuffix(invRel, ".yml") || strings.HasSuffix(invRel, ".yaml") {
					yamlFiles = append(yamlFiles, invRel)
				} else {
					iniFiles = append(iniFiles, invRel)
				}
			}
		}
	}

	if !res.detected {
		return res
	}

	merged := newAnsibleInventoryDoc()

	for _, rel := range iniFiles {
		if ctx.Err() != nil {
			break
		}
		data, tooLarge, err := readBoundedFile(absRoot, rel)
		if err != nil {
			res.warnings = append(res.warnings, fmt.Sprintf("ansible read %q: %v", rel, err))
			continue
		}
		if tooLarge {
			res.warnings = append(res.warnings, fmt.Sprintf("ansible skipped %q: exceeds %d bytes", rel, maxFileBytes))
			continue
		}
		doc, err := parseAnsibleINI(rel, data)
		if err != nil {
			res.warnings = append(res.warnings, fmt.Sprintf("ansible parse %q: %v", rel, err))
			continue
		}
		mergeAnsibleDocs(merged, doc)
	}

	for _, rel := range yamlFiles {
		if ctx.Err() != nil {
			break
		}
		data, tooLarge, err := readBoundedFile(absRoot, rel)
		if err != nil {
			res.warnings = append(res.warnings, fmt.Sprintf("ansible read %q: %v", rel, err))
			continue
		}
		if tooLarge {
			res.warnings = append(res.warnings, fmt.Sprintf("ansible skipped %q: exceeds %d bytes", rel, maxFileBytes))
			continue
		}
		doc, err := parseAnsibleYAML(rel, data)
		if err != nil {
			res.warnings = append(res.warnings, fmt.Sprintf("ansible parse %q: %v", rel, err))
			continue
		}
		mergeAnsibleDocs(merged, doc)
	}

	// Load group_vars/* and host_vars/* files so group/host overrides apply
	// uniformly to both INI and YAML inventories.
	externalGroupVars := make(map[string]map[string]string)
	for _, rel := range groupVarFiles {
		if ctx.Err() != nil {
			break
		}
		groupName, vars, warn := loadAnsibleVarsFile(absRoot, rel, "group_vars")
		if warn != "" {
			res.warnings = append(res.warnings, warn)
			continue
		}
		if groupName != "" && len(vars) > 0 {
			if externalGroupVars[groupName] == nil {
				externalGroupVars[groupName] = make(map[string]string)
			}
			for k, v := range vars {
				externalGroupVars[groupName][k] = v
			}
		}
	}

	externalHostVars := make(map[string]map[string]string)
	for _, rel := range hostVarFiles {
		if ctx.Err() != nil {
			break
		}
		hostName, vars, warn := loadAnsibleVarsFile(absRoot, rel, "host_vars")
		if warn != "" {
			res.warnings = append(res.warnings, warn)
			continue
		}
		if hostName != "" && len(vars) > 0 {
			if externalHostVars[hostName] == nil {
				externalHostVars[hostName] = make(map[string]string)
			}
			for k, v := range vars {
				externalHostVars[hostName][k] = v
			}
		}
	}

	// Propagate [group:children] / YAML children memberships before resolving vars.
	propagateAnsibleChildren(merged)

	for _, alias := range merged.hostOrder {
		rec := merged.hosts[alias]
		effectiveVars := resolveAnsibleHostVars(rec, merged.groupVars, externalGroupVars, externalHostVars)

		addr, inferredPort := resolveAnsibleAddress(alias, effectiveVars["ansible_host"])
		port := opts.DefaultPort
		if cfgDefaults.remotePort > 0 {
			port = cfgDefaults.remotePort
		}
		if inferredPort > 0 {
			port = inferredPort
		}
		if rawPort := firstNonEmpty(effectiveVars["ansible_port"], effectiveVars["ansible_ssh_port"]); rawPort != "" {
			parsedPort, err := strconv.ParseUint(rawPort, 10, 16)
			if err != nil || parsedPort == 0 || parsedPort > 65535 {
				res.warnings = append(res.warnings, fmt.Sprintf("ansible host %q (%s): invalid ansible_port %q", alias, rec.sourceFile, rawPort))
				continue
			}
			port = uint16(parsedPort)
		}

		user := firstNonEmpty(
			effectiveVars["ansible_user"],
			effectiveVars["ansible_ssh_user"],
			cfgDefaults.remoteUser,
			opts.DefaultUser,
		)

		rawKey := firstNonEmpty(
			effectiveVars["ansible_ssh_private_key_file"],
			cfgDefaults.privateKeyFile,
			opts.KeyFile,
		)
		keyFile, err := security.ExpandHomePath(rawKey)
		if err != nil {
			res.warnings = append(res.warnings, fmt.Sprintf("ansible host %q (%s): invalid key path %q: %v", alias, rec.sourceFile, rawKey, err))
			keyFile = ""
		}

		jumpHost := firstNonEmpty(
			extractProxyJumpFromArgs(effectiveVars["ansible_ssh_common_args"]),
			extractProxyJumpFromArgs(effectiveVars["ansible_ssh_extra_args"]),
			cfgDefaults.jumpHost,
			opts.JumpHost,
		)

		var groups []string
		for g := range rec.groups {
			if g != "" && g != "all" {
				groups = append(groups, g)
			}
		}
		slices.Sort(groups)

		tags := make(map[string]string)
		for k, v := range effectiveVars {
			if strings.HasPrefix(k, "ansible_") || k == "" || v == "" {
				continue
			}
			tags[k] = v
		}
		if len(tags) == 0 {
			tags = nil
		}

		var readiness Readiness
		var nextAction string
		if strings.EqualFold(effectiveVars["ansible_connection"], "local") {
			readiness = ReadinessDeclared
			nextAction = "local Ansible target (ansible_connection=local); not an SSH host"
		} else {
			readiness, nextAction = classifyHostReadiness(addr, user, keyFile, opts.KnownHostsFile)
		}

		res.hosts = append(res.hosts, DiscoveredHost{
			Name:       alias,
			Address:    addr,
			Port:       port,
			User:       user,
			KeyFile:    keyFile,
			JumpHost:   jumpHost,
			Groups:     groups,
			Tags:       tags,
			Provider:   "ansible",
			SourceFile: rec.sourceFile,
			Readiness:  readiness,
			NextAction: nextAction,
		})
	}

	return res
}

// isAnsibleINIPath reports whether rel matches recognized Ansible INI inventory
// filenames (inventory, inventory.ini, hosts, hosts.ini, inventory/*.ini).
//
// # Parameters
//
//   - rel: Workspace-relative slash path.
//
// # Returns
//
// true if rel should be parsed as an Ansible INI inventory.
//
// # Example
//
//	_ = isAnsibleINIPath("inventory/prod.ini") // true
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/ansible.go:89 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func isAnsibleINIPath(rel string) bool {
	base := path.Base(rel)
	dirBase := path.Base(path.Dir(rel))
	switch base {
	case "inventory", "inventory.ini", "hosts", "hosts.ini":
		return true
	}
	return (dirBase == "inventory" || dirBase == "inventories") && strings.HasSuffix(base, ".ini")
}

// isAnsibleYAMLPath reports whether rel matches recognized Ansible YAML
// inventory filenames (hosts.yml, hosts.yaml, inventory.yml, inventory.yaml,
// inventory/*.{yml,yaml}).
//
// # Parameters
//
//   - rel: Workspace-relative slash path.
//
// # Returns
//
// true if rel should be parsed as an Ansible YAML inventory.
//
// # Example
//
//	_ = isAnsibleYAMLPath("hosts.yml") // true
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/ansible.go:92 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func isAnsibleYAMLPath(rel string) bool {
	base := path.Base(rel)
	dirBase := path.Base(path.Dir(rel))
	switch base {
	case "hosts.yml", "hosts.yaml", "inventory.yml", "inventory.yaml":
		return true
	}
	return (dirBase == "inventory" || dirBase == "inventories") && (strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml"))
}

// isAnsibleGroupOrHostVars reports whether rel resides under a group_vars or
// host_vars directory.
//
// # Parameters
//
//   - rel: Workspace-relative slash path.
//   - kind: Either "group_vars" or "host_vars".
//
// # Returns
//
// true if rel is inside a matching vars directory.
//
// # Example
//
//	_ = isAnsibleGroupOrHostVars("group_vars/web.yml", "group_vars") // true
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/ansible.go:83 (direct call)
//   - internal/infra/discovery/ansible.go:86 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func isAnsibleGroupOrHostVars(rel, kind string) bool {
	parts := strings.Split(rel, "/")
	for i := 0; i+1 < len(parts); i++ {
		if parts[i] == kind {
			return true
		}
	}
	return false
}

// parseAnsibleCfg extracts [defaults] and [ssh_connection] settings from an
// ansible.cfg INI file.
//
// # Parameters
//
//   - src: UTF-8 contents of ansible.cfg.
//
// # Returns
//
// Extracted ansibleConfigDefaults.
//
// # Example
//
//	cfg := parseAnsibleCfg("[defaults]\nremote_user = deploy\n")
//	_ = cfg
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/ansible.go:112 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func parseAnsibleCfg(src string) ansibleConfigDefaults {
	var out ansibleConfigDefaults
	section := ""
	for _, rawLine := range strings.Split(src, "\n") {
		line := strings.TrimSpace(stripINIComment(rawLine))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := unquoteAnsibleScalar(strings.TrimSpace(v))
		switch section {
		case "defaults":
			switch key {
			case "remote_user":
				out.remoteUser = val
			case "private_key_file":
				out.privateKeyFile = val
			case "inventory":
				out.inventoryPath = val
			case "remote_port":
				if p, err := strconv.ParseUint(val, 10, 16); err == nil && p > 0 && p <= 65535 {
					out.remotePort = uint16(p)
				}
			}
		case "ssh_connection":
			if key == "ssh_args" {
				if j := extractProxyJumpFromArgs(val); j != "" {
					out.jumpHost = j
				}
			}
		}
	}
	return out
}

// parseAnsibleINI parses an Ansible INI inventory payload (supporting
// [group], [group:vars], [group:children], quoted host/group variables, and
// comments) into an internal inventory document.
//
// # Parameters
//
//   - sourceFile: Logical source path label stored on parsed hosts.
//   - data: Raw INI inventory bytes (must not exceed maxFileBytes).
//
// # Returns
//
// Parsed *ansibleInventoryDoc, or an error on malformed sections, unclosed
// quotes, or invalid variable assignments.
//
// # Example
//
//	doc, err := parseAnsibleINI("hosts.ini", []byte("[web]\nweb-01 ansible_host=10.0.0.1\n"))
//	_, _ = doc, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/ansible.go:156 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func parseAnsibleINI(sourceFile string, data []byte) (*ansibleInventoryDoc, error) {
	if int64(len(data)) > maxFileBytes {
		return nil, fmt.Errorf("ansible INI %q exceeds %d bytes", sourceFile, maxFileBytes)
	}
	if strings.ContainsRune(string(data), '\x00') {
		return nil, fmt.Errorf("ansible INI %q contains NUL byte", sourceFile)
	}

	doc := newAnsibleInventoryDoc()
	currentGroup := "ungrouped"
	sectionMode := "hosts" // "hosts", "vars", "children"

	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	for lineIdx, rawLine := range lines {
		lineNum := lineIdx + 1
		clean := strings.TrimSpace(stripINIComment(rawLine))
		if clean == "" {
			continue
		}

		if strings.HasPrefix(clean, "[") {
			if !strings.HasSuffix(clean, "]") {
				return nil, fmt.Errorf("line %d: unclosed INI section header", lineNum)
			}
			inner := strings.TrimSpace(clean[1 : len(clean)-1])
			if inner == "" {
				return nil, fmt.Errorf("line %d: empty INI section header", lineNum)
			}
			if strings.Contains(inner, ":") {
				groupName, suffix, _ := strings.Cut(inner, ":")
				groupName = strings.TrimSpace(groupName)
				suffix = strings.ToLower(strings.TrimSpace(suffix))
				if groupName == "" {
					return nil, fmt.Errorf("line %d: missing group name in section %q", lineNum, clean)
				}
				switch suffix {
				case "vars":
					currentGroup = groupName
					sectionMode = "vars"
				case "children":
					currentGroup = groupName
					sectionMode = "children"
				default:
					return nil, fmt.Errorf("line %d: unsupported INI section modifier %q", lineNum, suffix)
				}
			} else {
				currentGroup = inner
				sectionMode = "hosts"
			}
			continue
		}

		switch sectionMode {
		case "vars":
			k, v, ok := strings.Cut(clean, "=")
			if !ok {
				return nil, fmt.Errorf("line %d: expected key=value in [%s:vars]", lineNum, currentGroup)
			}
			key := strings.TrimSpace(k)
			if key == "" {
				return nil, fmt.Errorf("line %d: empty variable name in [%s:vars]", lineNum, currentGroup)
			}
			val, err := parseQuotedValue(strings.TrimSpace(v))
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", lineNum, err)
			}
			if doc.groupVars[currentGroup] == nil {
				doc.groupVars[currentGroup] = make(map[string]string)
			}
			doc.groupVars[currentGroup][key] = val

		case "children":
			child := strings.Fields(clean)
			for _, c := range child {
				doc.groupChildren[currentGroup] = append(doc.groupChildren[currentGroup], c)
			}

		case "hosts":
			tokens, err := splitShellTokens(clean)
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", lineNum, err)
			}
			if len(tokens) == 0 {
				continue
			}
			alias := strings.TrimSpace(tokens[0])
			if alias == "" {
				return nil, fmt.Errorf("line %d: empty host name", lineNum)
			}
			if strings.Contains(alias, "=") {
				return nil, fmt.Errorf("line %d: missing host name before variable %q", lineNum, alias)
			}
			rec := doc.ensureHost(alias, sourceFile)
			rec.groups[currentGroup] = true
			for _, tok := range tokens[1:] {
				k, v, ok := strings.Cut(tok, "=")
				if !ok || strings.TrimSpace(k) == "" {
					return nil, fmt.Errorf("line %d: invalid host variable token %q", lineNum, tok)
				}
				rec.vars[strings.TrimSpace(k)] = v
			}
		}
	}

	return doc, nil
}

// parseAnsibleYAML parses an Ansible YAML inventory via strictyaml.Parse into an
// internal inventory document.
//
// # Parameters
//
//   - sourceFile: Logical source path label stored on parsed hosts.
//   - data: Raw YAML bytes.
//
// # Returns
//
// Parsed *ansibleInventoryDoc or an error wrapping strictyaml parse failures.
//
// # Example
//
//	doc, err := parseAnsibleYAML("hosts.yml", []byte("all:\n  hosts:\n    web-01:\n      ansible_host: 10.0.0.1\n"))
//	_, _ = doc, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/ansible.go:177 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func parseAnsibleYAML(sourceFile string, data []byte) (*ansibleInventoryDoc, error) {
	root, err := strictyaml.Parse(data)
	if err != nil {
		return nil, err
	}
	if root == nil || root.Kind == strictyaml.KindNull {
		return newAnsibleInventoryDoc(), nil
	}
	if root.Kind != strictyaml.KindMap {
		return nil, fmt.Errorf("expected top-level YAML mapping for Ansible inventory, got %s", root.Kind)
	}

	doc := newAnsibleInventoryDoc()
	for _, groupName := range root.MapKeys {
		node := root.Map[groupName]
		if err := parseAnsibleYAMLGroup(doc, groupName, node, sourceFile, 0); err != nil {
			return nil, err
		}
	}
	return doc, nil
}

// parseAnsibleYAMLGroup recursively extracts hosts, vars, and children groups
// from a strictyaml Ansible group mapping node.
//
// # Parameters
//
//   - doc: Target ansibleInventoryDoc accumulator.
//   - groupName: Current group name.
//   - node: strictyaml AST node for the group body.
//   - sourceFile: Workspace-relative source file path.
//   - depth: Current recursion depth bounded against strictyaml.MaxDepth.
//
// # Returns
//
// nil on success, or an error on invalid types or excessive group depth.
//
// # Example
//
//	err := parseAnsibleYAMLGroup(doc, "all", node, "hosts.yml", 0)
//	_ = err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/ansible.go:660 (direct call)
//   - internal/infra/discovery/ansible.go:750 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func parseAnsibleYAMLGroup(doc *ansibleInventoryDoc, groupName string, node *strictyaml.Node, sourceFile string, depth int) error {
	if depth > strictyaml.MaxDepth {
		return fmt.Errorf("ansible YAML group nesting exceeds %d", strictyaml.MaxDepth)
	}
	if node == nil || node.Kind == strictyaml.KindNull {
		return nil
	}
	if node.Kind != strictyaml.KindMap {
		return fmt.Errorf("group %q expected mapping, got %s", groupName, node.Kind)
	}

	if varsNode := node.Map["vars"]; varsNode != nil && varsNode.Kind != strictyaml.KindNull {
		if varsNode.Kind != strictyaml.KindMap {
			return fmt.Errorf("group %q vars expected mapping, got %s", groupName, varsNode.Kind)
		}
		if doc.groupVars[groupName] == nil {
			doc.groupVars[groupName] = make(map[string]string)
		}
		for _, k := range varsNode.MapKeys {
			if s, ok := yamlNodeAsString(varsNode.Map[k]); ok {
				doc.groupVars[groupName][k] = s
			}
		}
	}

	if hostsNode := node.Map["hosts"]; hostsNode != nil && hostsNode.Kind != strictyaml.KindNull {
		if hostsNode.Kind != strictyaml.KindMap {
			return fmt.Errorf("group %q hosts expected mapping, got %s", groupName, hostsNode.Kind)
		}
		for _, rawAlias := range hostsNode.MapKeys {
			alias := strings.TrimSpace(rawAlias)
			if alias == "" {
				return fmt.Errorf("group %q contains empty host name", groupName)
			}
			rec := doc.ensureHost(alias, sourceFile)
			rec.groups[groupName] = true
			hNode := hostsNode.Map[rawAlias]
			if hNode != nil && hNode.Kind == strictyaml.KindMap {
				for _, k := range hNode.MapKeys {
					if s, ok := yamlNodeAsString(hNode.Map[k]); ok {
						rec.vars[k] = s
					}
				}
			} else if hNode != nil && hNode.Kind != strictyaml.KindNull {
				return fmt.Errorf("host %q expected mapping or null, got %s", alias, hNode.Kind)
			}
		}
	}

	if childrenNode := node.Map["children"]; childrenNode != nil && childrenNode.Kind != strictyaml.KindNull {
		if childrenNode.Kind != strictyaml.KindMap {
			return fmt.Errorf("group %q children expected mapping, got %s", groupName, childrenNode.Kind)
		}
		for _, childName := range childrenNode.MapKeys {
			doc.groupChildren[groupName] = append(doc.groupChildren[groupName], childName)
			if err := parseAnsibleYAMLGroup(doc, childName, childrenNode.Map[childName], sourceFile, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// loadAnsibleVarsFile loads a group_vars/* or host_vars/* YAML or JSON file
// using bounded reads and strictyaml / encoding/json.
//
// # Parameters
//
//   - absRoot: Absolute workspace root directory.
//   - rel: Workspace-relative path under group_vars/ or host_vars/.
//   - kind: Either "group_vars" or "host_vars".
//
// # Returns
//
// Resolved target group/host name, flat string variable map, and any non-fatal
// warning string.
//
// # Example
//
//	name, vars, warn := loadAnsibleVarsFile("/tmp/ws", "group_vars/web.yml", "group_vars")
//	_, _, _ = name, vars, warn
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/ansible.go:192 (direct call)
//   - internal/infra/discovery/ansible.go:212 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func loadAnsibleVarsFile(absRoot, rel, kind string) (string, map[string]string, string) {
	data, tooLarge, err := readBoundedFile(absRoot, rel)
	if err != nil {
		return "", nil, fmt.Sprintf("ansible read %q: %v", rel, err)
	}
	if tooLarge {
		return "", nil, fmt.Sprintf("ansible skipped %q: exceeds %d bytes", rel, maxFileBytes)
	}

	targetName := extractVarsTargetName(rel, kind)
	if targetName == "" {
		return "", nil, ""
	}

	if strings.HasSuffix(rel, ".json") {
		var rawMap map[string]any
		if err := json.Unmarshal(data, &rawMap); err != nil {
			return "", nil, fmt.Sprintf("ansible parse %q: %v", rel, err)
		}
		out := make(map[string]string, len(rawMap))
		for k, v := range rawMap {
			if s, ok := anyAsString(v); ok {
				out[k] = s
			}
		}
		return targetName, out, ""
	}

	node, err := strictyaml.Parse(data)
	if err != nil {
		return "", nil, fmt.Sprintf("ansible parse %q: %v", rel, err)
	}
	if node == nil || node.Kind == strictyaml.KindNull {
		return targetName, nil, ""
	}
	if node.Kind != strictyaml.KindMap {
		return "", nil, fmt.Sprintf("ansible %q: expected mapping, got %s", rel, node.Kind)
	}
	out := make(map[string]string, len(node.MapKeys))
	for _, k := range node.MapKeys {
		if s, ok := yamlNodeAsString(node.Map[k]); ok {
			out[k] = s
		}
	}
	return targetName, out, ""
}

// extractVarsTargetName extracts the group or host name from a path like
// "group_vars/web.yml" or "group_vars/web/main.yml".
//
// # Parameters
//
//   - rel: Workspace-relative slash path.
//   - kind: Either "group_vars" or "host_vars".
//
// # Returns
//
// Target group or host name without extension, or "" if invalid.
//
// # Example
//
//	_ = extractVarsTargetName("host_vars/db-01.yaml", "host_vars") // "db-01"
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/ansible.go:794 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func extractVarsTargetName(rel, kind string) string {
	parts := strings.Split(rel, "/")
	for i := 0; i+1 < len(parts); i++ {
		if parts[i] == kind {
			name := parts[i+1]
			if i+2 == len(parts) {
				for _, ext := range []string{".yaml", ".yml", ".json"} {
					name = strings.TrimSuffix(name, ext)
				}
			}
			return name
		}
	}
	return ""
}

// newAnsibleInventoryDoc initializes an empty ansibleInventoryDoc.
//
// # Parameters
//
// None.
//
// # Returns
//
// Pointer to an initialized ansibleInventoryDoc.
//
// # Example
//
//	doc := newAnsibleInventoryDoc()
//	_ = doc
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/ansible.go:141 (direct call)
//   - internal/infra/discovery/ansible.go:522 (direct call)
//   - internal/infra/discovery/ansible.go:651 (direct call)
//   - internal/infra/discovery/ansible.go:657 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func newAnsibleInventoryDoc() *ansibleInventoryDoc {
	return &ansibleInventoryDoc{
		hosts:         make(map[string]*ansibleHostRecord),
		groupVars:     make(map[string]map[string]string),
		groupChildren: make(map[string][]string),
	}
}

// ensureHost returns an existing host record by alias or creates a new one in
// deterministic insertion order.
//
// # Parameters
//
//   - alias: Ansible inventory host alias.
//   - sourceFile: Relative path of the inventory file where alias appeared.
//
// # Returns
//
// Mutable *ansibleHostRecord owned by the receiver ansibleInventoryDoc.
//
// # Example
//
//	rec := doc.ensureHost("web-01", "hosts.ini")
//	_ = rec
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/ansible.go:606 (direct call)
//   - internal/infra/discovery/ansible.go:729 (direct call)
//   - internal/infra/discovery/ansible.go:974 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (d *ansibleInventoryDoc) ensureHost(alias, sourceFile string) *ansibleHostRecord {
	if rec, ok := d.hosts[alias]; ok {
		return rec
	}
	rec := &ansibleHostRecord{
		alias:      alias,
		groups:     make(map[string]bool),
		vars:       make(map[string]string),
		sourceFile: sourceFile,
	}
	d.hosts[alias] = rec
	d.hostOrder = append(d.hostOrder, alias)
	return rec
}

// mergeAnsibleDocs merges src into dst while preserving deterministic host order.
//
// # Parameters
//
//   - dst: Accumulator document mutated in place.
//   - src: Parsed per-file document to merge.
//
// # Returns
//
// None. Mutates dst.
//
// # Example
//
//	mergeAnsibleDocs(dst, src)
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/ansible.go:161 (direct call)
//   - internal/infra/discovery/ansible.go:182 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func mergeAnsibleDocs(dst, src *ansibleInventoryDoc) {
	if src == nil {
		return
	}
	for _, alias := range src.hostOrder {
		sRec := src.hosts[alias]
		dRec := dst.ensureHost(alias, sRec.sourceFile)
		for g := range sRec.groups {
			dRec.groups[g] = true
		}
		for k, v := range sRec.vars {
			dRec.vars[k] = v
		}
	}
	for g, vars := range src.groupVars {
		if dst.groupVars[g] == nil {
			dst.groupVars[g] = make(map[string]string, len(vars))
		}
		for k, v := range vars {
			dst.groupVars[g][k] = v
		}
	}
	for parent, children := range src.groupChildren {
		dst.groupChildren[parent] = append(dst.groupChildren[parent], children...)
	}
}

// propagateAnsibleChildren expands parent-child group relationships so hosts
// inside child groups inherit parent group membership with cycle protection.
//
// # Parameters
//
//   - doc: Merged ansibleInventoryDoc mutated in place.
//
// # Returns
//
// None. Mutates host group sets in doc.
//
// # Example
//
//	propagateAnsibleChildren(doc)
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/ansible.go:228 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func propagateAnsibleChildren(doc *ansibleInventoryDoc) {
	if len(doc.groupChildren) == 0 {
		return
	}
	// Build child -> parents adjacency to walk ancestors with cycle guarding.
	parentsOf := make(map[string][]string)
	for parent, children := range doc.groupChildren {
		for _, child := range children {
			parentsOf[child] = append(parentsOf[child], parent)
		}
	}

	for _, rec := range doc.hosts {
		queue := make([]string, 0, len(rec.groups))
		for g := range rec.groups {
			queue = append(queue, g)
		}
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			for _, parent := range parentsOf[cur] {
				if !rec.groups[parent] {
					rec.groups[parent] = true
					queue = append(queue, parent)
				}
			}
		}
	}
}

// resolveAnsibleHostVars combines inventory group vars, external group_vars/*,
// inline host vars, and external host_vars/* according to Ansible precedence.
//
// # Parameters
//
//   - rec: Host record from the merged inventory.
//   - invGroupVars: Inline [group:vars] / YAML group vars.
//   - extGroupVars: Variables loaded from group_vars/*.
//   - extHostVars: Variables loaded from host_vars/*.
//
// # Returns
//
// Combined variable map for the host.
//
// # Example
//
//	vars := resolveAnsibleHostVars(rec, nil, nil, nil)
//	_ = vars
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/ansible.go:232 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func resolveAnsibleHostVars(rec *ansibleHostRecord, invGroupVars, extGroupVars, extHostVars map[string]map[string]string) map[string]string {
	out := make(map[string]string)
	apply := func(src map[string]string) {
		for k, v := range src {
			out[k] = v
		}
	}
	apply(invGroupVars["all"])
	apply(extGroupVars["all"])

	groups := make([]string, 0, len(rec.groups))
	for g := range rec.groups {
		if g != "all" {
			groups = append(groups, g)
		}
	}
	slices.Sort(groups)
	for _, g := range groups {
		apply(invGroupVars[g])
		apply(extGroupVars[g])
	}
	apply(rec.vars)
	apply(extHostVars[rec.alias])
	return out
}

// resolveAnsibleAddress determines the host address and optional inline port
// from ansible_host or the host alias itself.
//
// # Parameters
//
//   - alias: Inventory host name/alias.
//   - ansibleHost: Optional ansible_host variable value.
//
// # Returns
//
// Host/IP string and optional parsed port (0 if none embedded).
//
// # Example
//
//	addr, port := resolveAnsibleAddress("web-01", "10.0.1.10:2222")
//	_, _ = addr, port
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/ansible.go:234 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func resolveAnsibleAddress(alias, ansibleHost string) (string, uint16) {
	raw := strings.TrimSpace(ansibleHost)
	if raw == "" {
		raw = strings.TrimSpace(alias)
	}
	if raw == "" {
		return "", 0
	}
	if _, err := netip.ParseAddr(raw); err == nil {
		return raw, 0
	}
	if ep, err := inventory.ParseEndpoint(raw, inventory.DefaultSSHPort); err == nil {
		if strings.Contains(raw, ":") && (!strings.HasPrefix(raw, "[") || strings.Contains(raw, "]:")) {
			return ep.Host(), ep.Port()
		}
		return ep.Host(), 0
	}
	return raw, 0
}

// extractProxyJumpFromArgs extracts a ProxyJump specification from SSH CLI
// arguments such as `-J bastion:22`, `-Jbastion`, `-o ProxyJump=bastion`, or
// `ProxyJump=user@bastion:2222`.
//
// # Parameters
//
//   - rawArgs: Raw ansible_ssh_common_args, ansible_ssh_extra_args, or ssh_args string.
//
// # Returns
//
// Extracted jump host specification, or "" if no ProxyJump option is present.
//
// # Example
//
//	jump := extractProxyJumpFromArgs("-o ProxyJump=bastion@10.0.0.1:22 -o StrictHostKeyChecking=yes")
//	_ = jump
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/ansible.go:270 (direct call)
//   - internal/infra/discovery/ansible.go:271 (direct call)
//   - internal/infra/discovery/ansible.go:479 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func extractProxyJumpFromArgs(rawArgs string) string {
	trimmed := strings.TrimSpace(rawArgs)
	if trimmed == "" {
		return ""
	}
	tokens, err := splitShellTokens(trimmed)
	if err != nil {
		tokens = strings.Fields(trimmed)
	}
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if tok == "-J" && i+1 < len(tokens) {
			return strings.TrimSpace(tokens[i+1])
		}
		if strings.HasPrefix(tok, "-J") && len(tok) > 2 {
			return strings.TrimSpace(tok[2:])
		}
		if tok == "-o" && i+1 < len(tokens) {
			next := tokens[i+1]
			if val, ok := cutProxyJumpOption(next); ok {
				return val
			}
			i++
			continue
		}
		if strings.HasPrefix(tok, "-o") && len(tok) > 2 {
			if val, ok := cutProxyJumpOption(tok[2:]); ok {
				return val
			}
		}
		if val, ok := cutProxyJumpOption(tok); ok {
			return val
		}
	}
	return ""
}

// cutProxyJumpOption parses a "ProxyJump=<spec>" token case-insensitively.
//
// # Parameters
//
//   - tok: Candidate option token (for example "ProxyJump=bastion:22").
//
// # Returns
//
// Extracted jump target and true if matched, else "", false.
//
// # Example
//
//	val, ok := cutProxyJumpOption("ProxyJump=ops@jump:2222")
//	_, _ = val, ok
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/ansible.go:1188 (direct call)
//   - internal/infra/discovery/ansible.go:1195 (direct call)
//   - internal/infra/discovery/ansible.go:1199 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func cutProxyJumpOption(tok string) (string, bool) {
	k, v, ok := strings.Cut(tok, "=")
	if !ok {
		return "", false
	}
	if strings.EqualFold(strings.TrimSpace(k), "ProxyJump") {
		val := strings.TrimSpace(v)
		if val != "" && !strings.EqualFold(val, "none") {
			return val, true
		}
	}
	return "", false
}

// stripINIComment removes unquoted trailing "#" or ";" comments from an INI line.
//
// # Parameters
//
//   - line: Single raw line from an INI file.
//
// # Returns
//
// Line prefix prior to any unquoted comment marker.
//
// # Example
//
//	clean := stripINIComment("web-01 ansible_host=10.0.0.1 # prod")
//	_ = clean
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/ansible.go:449 (direct call)
//   - internal/infra/discovery/ansible.go:529 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func stripINIComment(line string) string {
	var quote byte
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && quote == '"' {
			escaped = true
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if (c == '#' || c == ';') && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			return line[:i]
		}
	}
	return line
}

// splitShellTokens splits an Ansible INI host line or SSH args string on
// whitespace while honoring single and double quotes.
//
// # Parameters
//
//   - s: Input string without trailing comments.
//
// # Returns
//
// Slice of unquoted tokens, or an error on unterminated quotes.
//
// # Example
//
//	toks, err := splitShellTokens(`web-01 ansible_ssh_common_args='-J bastion'`)
//	_, _ = toks, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/ansible.go:592 (direct call)
//   - internal/infra/discovery/ansible.go:1174 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func splitShellTokens(s string) ([]string, error) {
	var tokens []string
	var cur strings.Builder
	inToken := false
	var quote byte
	escaped := false

	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			inToken = true
			continue
		}
		if c == '\\' && quote != '\'' {
			escaped = true
			inToken = true
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			} else {
				cur.WriteByte(c)
			}
			inToken = true
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			inToken = true
			continue
		}
		if c == ' ' || c == '\t' {
			if inToken {
				tokens = append(tokens, cur.String())
				cur.Reset()
				inToken = false
			}
			continue
		}
		cur.WriteByte(c)
		inToken = true
	}
	if quote != 0 {
		return nil, fmt.Errorf("unterminated quote in %q", s)
	}
	if escaped {
		cur.WriteByte('\\')
	}
	if inToken {
		tokens = append(tokens, cur.String())
	}
	return tokens, nil
}

// parseQuotedValue unquotes a single- or double-quoted INI variable value or
// validates that unquoted values contain no unbalanced outer quotes.
//
// # Parameters
//
//   - raw: Trimmed right-hand side of a `key = value` INI line.
//
// # Returns
//
// Unquoted scalar string, or an error on unterminated outer quotes.
//
// # Example
//
//	v, err := parseQuotedValue(`"-J bastion@10.0.0.1"`)
//	_, _ = v, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/ansible.go:576 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func parseQuotedValue(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	if (raw[0] == '\'' || raw[0] == '"') && (len(raw) < 2 || raw[len(raw)-1] != raw[0]) {
		return "", fmt.Errorf("unterminated quote in variable value %q", raw)
	}
	return unquoteAnsibleScalar(raw), nil
}

// unquoteAnsibleScalar strips matching surrounding single or double quotes.
//
// # Parameters
//
//   - s: Trimmed scalar string.
//
// # Returns
//
// Unquoted string.
//
// # Example
//
//	_ = unquoteAnsibleScalar(`"deploy"`) // "deploy"
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/ansible.go:462 (direct call)
//   - internal/infra/discovery/ansible.go:1408 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func unquoteAnsibleScalar(s string) string {
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}

// yamlNodeAsString converts a strictyaml scalar node into its string value.
//
// # Parameters
//
//   - n: strictyaml AST node.
//
// # Returns
//
// Scalar string and true if n is KindScalar; otherwise "", false.
//
// # Example
//
//	s, ok := yamlNodeAsString(node)
//	_, _ = s, ok
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/ansible.go:714 (direct call)
//   - internal/infra/discovery/ansible.go:734 (direct call)
//   - internal/infra/discovery/ansible.go:825 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func yamlNodeAsString(n *strictyaml.Node) (string, bool) {
	if n == nil || n.Kind != strictyaml.KindScalar {
		return "", false
	}
	return n.Scalar, true
}

// anyAsString converts a JSON primitive value (string, float64, bool) into a
// string for Ansible vars extraction.
//
// # Parameters
//
//   - v: JSON-decoded value.
//
// # Returns
//
// Formatted string and true for scalar primitives; otherwise "", false.
//
// # Example
//
//	s, ok := anyAsString(float64(2222))
//	_, _ = s, ok
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/ansible.go:806 (direct call)
//   - internal/infra/discovery/cloudformation.go:949 (direct call)
//   - internal/infra/discovery/cloudformation.go:1018 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func anyAsString(v any) (string, bool) {
	switch val := v.(type) {
	case string:
		return val, true
	case float64:
		return strconv.FormatFloat(val, 'f', -1, 64), true
	case bool:
		return strconv.FormatBool(val), true
	default:
		return "", false
	}
}
