package discovery

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	chefSSHRecipePattern = regexp.MustCompile(`(?i)\b(?:recipe|cookbook|depends)\s*[\[\('"]+\s*(openssh|sshd|ssh_hardening|ssh)(?:::[^\]'"]*)?\s*[\]\)'"]`)
	chefRubyNamePattern  = regexp.MustCompile(`(?m)^\s*name\s+['"]([^'"]+)['"]`)
	chefSSHDCodePattern  = regexp.MustCompile(`(?i)\b(openssh-server|openssh|sshd)\b`)
)

type chefNodeDoc struct {
	Name            string         `json:"name"`
	ChefEnvironment string         `json:"chef_environment"`
	RunList         []string       `json:"run_list"`
	Automatic       map[string]any `json:"automatic"`
	Normal          map[string]any `json:"normal"`
	Default         map[string]any `json:"default"`
	Override        map[string]any `json:"override"`
	IPAddress       string         `json:"ipaddress"`
	IP              string         `json:"ip"`
	FQDN            string         `json:"fqdn"`
}

type chefRoleOrEnvDoc struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	RunList     []string       `json:"run_list"`
	DefaultAttr map[string]any `json:"default_attributes"`
	Override    map[string]any `json:"override_attributes"`
}

type chefLiveStatusEntry struct {
	Name            string   `json:"name"`
	FQDN            string   `json:"fqdn"`
	IP              string   `json:"ip"`
	IPAddress       string   `json:"ipaddress"`
	PublicIP        string   `json:"public_ip"`
	ChefEnvironment string   `json:"chef_environment"`
	RunList         []string `json:"run_list"`
}

// scanChef inspects Chef workspace artifacts (Policyfile.rb, Berksfile,
// metadata.rb, knife.rb, nodes/*.json, roles/*.json, environments/*.json,
// cookbooks/*/recipes/*.rb) and optionally executes `knife status --format json`.
//
// # Parameters
//
//   - ctx: Controls cancellation and --live subprocess timeouts.
//   - absRoot: Absolute workspace root directory.
//   - files: Sorted workspace-relative file paths from walkWorkspace.
//   - opts: Normalized DiscoverOptions.
//
// # Returns
//
// providerScanResult with Chef hosts and warnings, or an error wrapping
// security.ErrMissingBinary or ErrLiveCommandFailed when opts.Live is true.
//
// # Example
//
//	res, err := scanChef(context.Background(), "/tmp/chef-repo", []string{"Policyfile.rb"}, DiscoverOptions{})
//	_, _ = res, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/discover.go:225 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func scanChef(ctx context.Context, absRoot string, files []string, opts DiscoverOptions) (providerScanResult, error) {
	var res providerScanResult
	var policyFiles, berksFiles, metaFiles, knifeFiles []string
	var nodeFiles, roleFiles, envFiles, recipeFiles []string

	for _, rel := range files {
		base := path.Base(rel)
		switch {
		case base == "Policyfile.rb":
			policyFiles = append(policyFiles, rel)
			res.detected = true
		case base == "Berksfile":
			berksFiles = append(berksFiles, rel)
			res.detected = true
		case base == "metadata.rb":
			metaFiles = append(metaFiles, rel)
			res.detected = true
		case base == "knife.rb":
			knifeFiles = append(knifeFiles, rel)
			res.detected = true
		case isChefDirJSON(rel, "nodes"):
			nodeFiles = append(nodeFiles, rel)
			res.detected = true
		case isChefDirJSON(rel, "roles"):
			roleFiles = append(roleFiles, rel)
			res.detected = true
		case isChefDirJSON(rel, "environments"):
			envFiles = append(envFiles, rel)
			res.detected = true
		case isChefCookbookRecipe(rel):
			recipeFiles = append(recipeFiles, rel)
			res.detected = true
		}
	}

	if !res.detected && !(opts.Live && opts.Provider == "chef") {
		return res, nil
	}

	repoHasSSHRecipe := false
	hasChefDeclaration := false
	var primaryName string
	var primarySource string
	var declaredRoles []string
	var envNames []string

	inspectRuby := func(rel string, checkName bool, countsAsDeclaration bool) {
		data, tooLarge, err := readBoundedFile(absRoot, rel)
		if err != nil {
			res.warnings = append(res.warnings, fmt.Sprintf("chef read %q: %v", rel, err))
			return
		}
		if tooLarge {
			res.warnings = append(res.warnings, fmt.Sprintf("chef skipped %q: exceeds %d bytes", rel, maxFileBytes))
			return
		}
		text := string(data)
		if countsAsDeclaration && strings.TrimSpace(text) != "" {
			hasChefDeclaration = true
		}
		if chefSSHRecipePattern.MatchString(text) || chefSSHDCodePattern.MatchString(text) {
			repoHasSSHRecipe = true
		}
		if checkName && primaryName == "" {
			if m := chefRubyNamePattern.FindStringSubmatch(text); len(m) == 2 {
				primaryName = strings.TrimSpace(m[1])
				primarySource = rel
			}
		}
		if primarySource == "" && countsAsDeclaration {
			primarySource = rel
		}
	}

	for _, rel := range policyFiles {
		inspectRuby(rel, true, true)
	}
	for _, rel := range berksFiles {
		inspectRuby(rel, false, true)
	}
	for _, rel := range metaFiles {
		inspectRuby(rel, true, true)
	}
	for _, rel := range knifeFiles {
		inspectRuby(rel, false, false)
	}
	for _, rel := range recipeFiles {
		if strings.Contains(strings.ToLower(rel), "openssh") || strings.Contains(strings.ToLower(rel), "/ssh/") {
			repoHasSSHRecipe = true
		}
		inspectRuby(rel, false, true)
	}

	for _, rel := range roleFiles {
		data, tooLarge, err := readBoundedFile(absRoot, rel)
		if err != nil {
			res.warnings = append(res.warnings, fmt.Sprintf("chef role read %q: %v", rel, err))
			continue
		}
		if tooLarge {
			res.warnings = append(res.warnings, fmt.Sprintf("chef role skipped %q: exceeds %d bytes", rel, maxFileBytes))
			continue
		}
		var role chefRoleOrEnvDoc
		if err := json.Unmarshal(data, &role); err != nil {
			res.warnings = append(res.warnings, fmt.Sprintf("chef role parse %q: %v", rel, err))
			continue
		}
		if runListHasSSH(role.RunList) {
			repoHasSSHRecipe = true
		}
		hasChefDeclaration = true
		roleName := firstNonEmpty(role.Name, strings.TrimSuffix(path.Base(rel), ".json"))
		declaredRoles = append(declaredRoles, roleName)
		if primarySource == "" {
			primarySource = rel
		}
	}

	for _, rel := range envFiles {
		data, tooLarge, err := readBoundedFile(absRoot, rel)
		if err != nil {
			res.warnings = append(res.warnings, fmt.Sprintf("chef environment read %q: %v", rel, err))
			continue
		}
		if tooLarge {
			res.warnings = append(res.warnings, fmt.Sprintf("chef environment skipped %q: exceeds %d bytes", rel, maxFileBytes))
			continue
		}
		var envDoc chefRoleOrEnvDoc
		if err := json.Unmarshal(data, &envDoc); err != nil {
			res.warnings = append(res.warnings, fmt.Sprintf("chef environment parse %q: %v", rel, err))
			continue
		}
		envName := firstNonEmpty(envDoc.Name, strings.TrimSuffix(path.Base(rel), ".json"))
		if envName != "" {
			envNames = append(envNames, envName)
		}
	}

	hostByName := make(map[string]int)
	for _, rel := range nodeFiles {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		data, tooLarge, err := readBoundedFile(absRoot, rel)
		if err != nil {
			res.warnings = append(res.warnings, fmt.Sprintf("chef node read %q: %v", rel, err))
			continue
		}
		if tooLarge {
			res.warnings = append(res.warnings, fmt.Sprintf("chef node skipped %q: exceeds %d bytes", rel, maxFileBytes))
			continue
		}
		var node chefNodeDoc
		if err := json.Unmarshal(data, &node); err != nil {
			res.warnings = append(res.warnings, fmt.Sprintf("chef node parse %q: %v", rel, err))
			continue
		}

		name := firstNonEmpty(node.Name, strings.TrimSuffix(path.Base(rel), ".json"))
		addr := extractChefNodeAddress(node)
		user := firstNonEmpty(extractChefNodeUser(node), opts.DefaultUser)
		port := extractChefNodePort(node)
		if port == 0 {
			port = opts.DefaultPort
		}
		hasSSH := repoHasSSHRecipe || runListHasSSH(node.RunList)

		readiness, nextAction := classifyChefReadiness(addr, user, opts.KeyFile, opts.KnownHostsFile, hasSSH)
		var groups []string
		if node.ChefEnvironment != "" {
			groups = append(groups, node.ChefEnvironment)
		}
		tags := map[string]string{}
		if node.ChefEnvironment != "" {
			tags["chef_environment"] = node.ChefEnvironment
		}
		if len(node.RunList) > 0 {
			tags["run_list"] = strings.Join(node.RunList, ",")
		}
		if len(tags) == 0 {
			tags = nil
		}

		hostByName[name] = len(res.hosts)
		res.hosts = append(res.hosts, DiscoveredHost{
			Name:       name,
			Address:    addr,
			Port:       port,
			User:       user,
			KeyFile:    opts.KeyFile,
			JumpHost:   opts.JumpHost,
			Groups:     groups,
			Tags:       tags,
			Provider:   "chef",
			SourceFile: rel,
			Readiness:  readiness,
			NextAction: nextAction,
		})
	}

	if opts.Live {
		bin, err := resolveBinary(opts.KnifeBin, "knife")
		if err != nil {
			return res, err
		}
		workDir := absRoot
		if len(knifeFiles) > 0 {
			knifeDir := path.Dir(knifeFiles[0])
			if path.Base(knifeDir) == ".chef" {
				knifeDir = path.Dir(knifeDir)
			}
			if knifeDir != "" && knifeDir != "." {
				workDir = filepath.Join(absRoot, filepath.FromSlash(knifeDir))
			}
		}
		outBytes, err := runLiveCommand(ctx, workDir, bin, nil, "status", "--format", "json")
		if err != nil {
			return res, err
		}
		res.detected = true
		liveEntries, liveWarnings := parseKnifeStatusJSON(outBytes)
		res.warnings = append(res.warnings, liveWarnings...)
		for _, entry := range liveEntries {
			name := firstNonEmpty(entry.Name, entry.FQDN, entry.IPAddress, entry.IP)
			if name == "" {
				continue
			}
			addr := firstNonEmpty(entry.PublicIP, entry.IPAddress, entry.IP, entry.FQDN)
			hasSSH := repoHasSSHRecipe || runListHasSSH(entry.RunList)
			readiness, nextAction := classifyChefReadiness(addr, opts.DefaultUser, opts.KeyFile, opts.KnownHostsFile, hasSSH)
			var groups []string
			if entry.ChefEnvironment != "" {
				groups = append(groups, entry.ChefEnvironment)
			}
			tags := map[string]string{}
			if entry.ChefEnvironment != "" {
				tags["chef_environment"] = entry.ChefEnvironment
			}
			if len(entry.RunList) > 0 {
				tags["run_list"] = strings.Join(entry.RunList, ",")
			}
			if len(tags) == 0 {
				tags = nil
			}
			dh := DiscoveredHost{
				Name:       name,
				Address:    addr,
				Port:       opts.DefaultPort,
				User:       opts.DefaultUser,
				KeyFile:    opts.KeyFile,
				JumpHost:   opts.JumpHost,
				Groups:     groups,
				Tags:       tags,
				Provider:   "chef",
				SourceFile: "knife status --format json",
				Readiness:  readiness,
				NextAction: nextAction,
			}
			if idx, exists := hostByName[name]; exists {
				res.hosts[idx] = dh
			} else {
				hostByName[name] = len(res.hosts)
				res.hosts = append(res.hosts, dh)
			}
		}
	}

	// When Chef policy/roles/cookbooks declare SSH configuration without any
	// concrete node JSON or live knife status entries yet, surface bootstrap targets.
	if len(res.hosts) == 0 && len(nodeFiles) == 0 && hasChefDeclaration {
		readiness := ReadinessDeclared
		nextAction := "bootstrap Chef node and converge, then run fleet trust"
		if repoHasSSHRecipe {
			readiness = ReadinessBootstrapRequired
			nextAction = "converge Chef to install/configure sshd, then run fleet trust"
		}
		targetName := firstNonEmpty(primaryName, strings.Join(declaredRoles, ","), "chef-workspace")
		if len(declaredRoles) > 0 {
			for _, roleName := range declaredRoles {
				res.hosts = append(res.hosts, DiscoveredHost{
					Name:       roleName,
					Port:       opts.DefaultPort,
					User:       opts.DefaultUser,
					KeyFile:    opts.KeyFile,
					JumpHost:   opts.JumpHost,
					Groups:     slices.Clone(envNames),
					Tags:       map[string]string{"chef_role": roleName},
					Provider:   "chef",
					SourceFile: firstNonEmpty(primarySource, "Policyfile.rb"),
					Readiness:  readiness,
					NextAction: nextAction,
				})
			}
		} else {
			res.hosts = append(res.hosts, DiscoveredHost{
				Name:       targetName,
				Port:       opts.DefaultPort,
				User:       opts.DefaultUser,
				KeyFile:    opts.KeyFile,
				JumpHost:   opts.JumpHost,
				Groups:     slices.Clone(envNames),
				Provider:   "chef",
				SourceFile: firstNonEmpty(primarySource, "knife.rb"),
				Readiness:  readiness,
				NextAction: nextAction,
			})
		}
	}

	return res, nil
}

// isChefDirJSON reports whether rel is a JSON file directly inside a Chef
// directory named dirName (e.g. "nodes/web.json" or "chef/nodes/web.json").
//
// # Parameters
//
//   - rel: Workspace-relative slash path.
//   - dirName: Expected parent directory name ("nodes", "roles", "environments").
//
// # Returns
//
// true when rel resides immediately under dirName and ends with ".json".
//
// # Example
//
//	_ = isChefDirJSON("nodes/web-01.json", "nodes") // true
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/chef.go:100 (direct call)
//   - internal/infra/discovery/chef.go:103 (direct call)
//   - internal/infra/discovery/chef.go:106 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func isChefDirJSON(rel, dirName string) bool {
	if !strings.HasSuffix(rel, ".json") {
		return false
	}
	parent := path.Base(path.Dir(rel))
	return parent == dirName
}

// isChefCookbookRecipe reports whether rel matches cookbooks/<name>/recipes/*.rb.
//
// # Parameters
//
//   - rel: Workspace-relative slash path.
//
// # Returns
//
// true if rel is a Ruby recipe file under a cookbooks/*/recipes/ hierarchy.
//
// # Example
//
//	_ = isChefCookbookRecipe("cookbooks/openssh/recipes/default.rb") // true
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/chef.go:109 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func isChefCookbookRecipe(rel string) bool {
	if !strings.HasSuffix(rel, ".rb") {
		return false
	}
	parts := strings.Split(rel, "/")
	for i := 0; i+3 < len(parts); i++ {
		if parts[i] == "cookbooks" && parts[i+2] == "recipes" {
			return true
		}
	}
	return false
}

// runListHasSSH reports whether any Chef run_list item references an SSH
// cookbook or recipe (openssh, ssh, sshd, ssh_hardening).
//
// # Parameters
//
//   - runList: Slice of Chef run_list entries (e.g. "recipe[openssh::default]").
//
// # Returns
//
// true if any entry matches a known SSH cookbook or recipe.
//
// # Example
//
//	_ = runListHasSSH([]string{"recipe[openssh::default]"}) // true
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/chef.go:188 (direct call)
//   - internal/infra/discovery/chef.go:247 (direct call)
//   - internal/infra/discovery/chef.go:310 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func runListHasSSH(runList []string) bool {
	for _, item := range runList {
		lower := strings.ToLower(item)
		if strings.Contains(lower, "openssh") ||
			strings.Contains(lower, "ssh_hardening") ||
			strings.Contains(lower, "[sshd") ||
			strings.Contains(lower, "[ssh]") ||
			strings.Contains(lower, "[ssh::") {
			return true
		}
	}
	return false
}

// classifyChefReadiness determines Chef node Readiness and NextAction, marking
// hosts with an SSH cookbook/recipe and no endpoint as ReadinessBootstrapRequired.
//
// # Parameters
//
//   - addr: Resolved IP or FQDN from node JSON or knife status.
//   - user: Resolved SSH username.
//   - keyFile: Configured SSH private key path.
//   - knownHostsFile: Configured known_hosts path.
//   - hasSSHRecipe: True if an SSH/openssh cookbook or recipe is declared.
//
// # Returns
//
// Readiness and actionable NextAction string.
//
// # Example
//
//	r, next := classifyChefReadiness("", "chef", "", "", true)
//	_, _ = r, next
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/chef.go:249 (direct call)
//   - internal/infra/discovery/chef.go:311 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func classifyChefReadiness(addr, user, keyFile, knownHostsFile string, hasSSHRecipe bool) (Readiness, string) {
	if strings.TrimSpace(addr) == "" {
		if hasSSHRecipe {
			return ReadinessBootstrapRequired, "converge Chef to install/configure sshd, then run fleet trust"
		}
		return ReadinessDeclared, "bootstrap Chef node and converge, then run fleet trust"
	}
	return classifyHostReadiness(addr, user, keyFile, knownHostsFile)
}

// extractChefNodeAddress extracts the preferred IP address or FQDN from a
// decoded Chef node JSON document.
//
// # Parameters
//
//   - node: Decoded chefNodeDoc.
//
// # Returns
//
// First valid non-empty IP or FQDN found, or "".
//
// # Example
//
//	addr := extractChefNodeAddress(chefNodeDoc{IPAddress: "10.0.2.5"})
//	_ = addr
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/chef.go:241 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func extractChefNodeAddress(node chefNodeDoc) string {
	if node.Automatic != nil {
		if cloud, ok := node.Automatic["cloud"].(map[string]any); ok {
			if pub := stringAttr(cloud, "public_ipv4"); isLiteralHostOrIP(pub) {
				return pub
			}
			if priv := stringAttr(cloud, "local_ipv4"); isLiteralHostOrIP(priv) {
				return priv
			}
		}
		for _, k := range []string{"ipaddress", "fqdn", "hostname"} {
			if v := stringAttr(node.Automatic, k); v != "" {
				return v
			}
		}
	}
	return firstNonEmpty(node.IPAddress, node.IP, node.FQDN)
}

// extractChefNodeUser checks Chef node attribute layers for an explicit SSH user.
//
// # Parameters
//
//   - node: Decoded chefNodeDoc.
//
// # Returns
//
// Configured SSH username, or "" if none is specified.
//
// # Example
//
//	u := extractChefNodeUser(chefNodeDoc{Normal: map[string]any{"ssh_user": "ubuntu"}})
//	_ = u
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/chef.go:242 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func extractChefNodeUser(node chefNodeDoc) string {
	for _, attrs := range []map[string]any{node.Override, node.Normal, node.Default, node.Automatic} {
		for _, k := range []string{"ssh_user", "ansible_user", "user"} {
			if v := stringAttr(attrs, k); v != "" {
				return v
			}
		}
	}
	return ""
}

// extractChefNodePort checks Chef node attribute layers for an explicit SSH port.
//
// # Parameters
//
//   - node: Decoded chefNodeDoc.
//
// # Returns
//
// Validated TCP port in 1..65535, or 0 if unset/invalid.
//
// # Example
//
//	p := extractChefNodePort(chefNodeDoc{Normal: map[string]any{"ssh_port": float64(2222)}})
//	_ = p
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/chef.go:243 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func extractChefNodePort(node chefNodeDoc) uint16 {
	for _, attrs := range []map[string]any{node.Override, node.Normal, node.Default, node.Automatic} {
		if len(attrs) == 0 {
			continue
		}
		for _, k := range []string{"ssh_port", "port"} {
			if p := parseAnyPort(attrs[k]); p > 0 {
				return p
			}
		}
		if openssh, ok := attrs["openssh"].(map[string]any); ok {
			if srv, ok := openssh["server"].(map[string]any); ok {
				if p := parseAnyPort(srv["port"]); p > 0 {
					return p
				}
			}
		}
	}
	return 0
}

// parseKnifeStatusJSON decodes the JSON array output from `knife status --format json`.
//
// # Parameters
//
//   - raw: Stdout bytes from knife status --format json.
//
// # Returns
//
// Slice of decoded entries and any non-fatal JSON parse warning.
//
// # Example
//
//	entries, warnings := parseKnifeStatusJSON([]byte(`[{"name":"web-1","ip":"10.0.0.5"}]`))
//	_, _ = entries, warnings
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/chef.go:302 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func parseKnifeStatusJSON(raw []byte) ([]chefLiveStatusEntry, []string) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "[]" {
		return nil, nil
	}
	var entries []chefLiveStatusEntry
	if err := json.Unmarshal([]byte(trimmed), &entries); err != nil {
		return nil, []string{fmt.Sprintf("knife status --format json: %v", err)}
	}
	return entries, nil
}

// parseAnyPort converts a JSON-decoded number or string into a TCP port in 1..65535.
//
// # Parameters
//
//   - v: Arbitrary decoded value (float64, int, or string).
//
// # Returns
//
// Validated uint16 port, or 0 if v cannot be parsed as 1..65535.
//
// # Example
//
//	_ = parseAnyPort("2222") // 2222
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/chef.go:640 (direct call)
//   - internal/infra/discovery/chef.go:646 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func parseAnyPort(v any) uint16 {
	switch val := v.(type) {
	case float64:
		if val >= 1 && val <= 65535 && val == float64(uint16(val)) {
			return uint16(val)
		}
	case int:
		if val >= 1 && val <= 65535 {
			return uint16(val)
		}
	case string:
		n, err := strconv.ParseUint(strings.TrimSpace(val), 10, 16)
		if err == nil && n >= 1 && n <= 65535 {
			return uint16(n)
		}
	}
	return 0
}
