package discovery

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/andreimerlescu/fleet/internal/strictyaml"
)

type cfnKind uint8

const (
	cfnKindNull cfnKind = iota
	cfnKindScalar
	cfnKindMap
	cfnKindSeq
)

type cfnNode struct {
	kind    cfnKind
	tag     string
	scalar  string
	mapKeys []string
	mapVal  map[string]*cfnNode
	seqVal  []*cfnNode
}

type cfnInstanceRecord struct {
	logicalID  string
	resType    string
	name       string
	address    string
	tags       map[string]string
	sourceFile string
}

type cfnDescribeStacksResp struct {
	Stacks []cfnLiveStack `json:"Stacks"`
}

type cfnLiveStack struct {
	StackName string          `json:"StackName"`
	Outputs   []cfnLiveOutput `json:"Outputs"`
	Tags      []cfnLiveTag    `json:"Tags"`
}

type cfnLiveOutput struct {
	OutputKey   string `json:"OutputKey"`
	OutputValue string `json:"OutputValue"`
	ExportName  string `json:"ExportName"`
}

type cfnLiveTag struct {
	Key   string `json:"Key"`
	Value string `json:"Value"`
}

// scanCloudFormation discovers CloudFormation YAML/JSON templates, optional
// parameters.json / stack-outputs.json sidecars, and optional
// `aws cloudformation describe-stacks --output json` (--live) stack outputs.
//
// # Parameters
//
//   - ctx: Controls cancellation and subprocess timeouts.
//   - absRoot: Absolute workspace root directory.
//   - files: Sorted workspace-relative file paths from walkWorkspace.
//   - opts: Normalized DiscoverOptions.
//
// # Returns
//
// providerScanResult containing discovered CloudFormation hosts and warnings,
// or an error wrapping security.ErrMissingBinary or ErrLiveCommandFailed when
// opts.Live is true.
//
// # Example
//
//	res, err := scanCloudFormation(context.Background(), "/tmp/cfn", []string{"template.yaml"}, DiscoverOptions{})
//	_, _ = res, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/discover.go:246 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func scanCloudFormation(ctx context.Context, absRoot string, files []string, opts DiscoverOptions) (providerScanResult, error) {
	var res providerScanResult
	var templateFiles []string
	var paramFiles []string
	var outputFiles []string

	for _, rel := range files {
		base := path.Base(rel)
		switch {
		case base == "parameters.json":
			paramFiles = append(paramFiles, rel)
		case base == "stack-outputs.json":
			outputFiles = append(outputFiles, rel)
		case isCloudFormationCandidate(rel):
			templateFiles = append(templateFiles, rel)
		}
	}

	if len(templateFiles) == 0 && len(outputFiles) == 0 && !(opts.Live && opts.Provider == "cloudformation") {
		return res, nil
	}

	params := make(map[string]string)
	for _, rel := range paramFiles {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		data, tooLarge, err := readBoundedFile(absRoot, rel)
		if err != nil {
			res.warnings = append(res.warnings, fmt.Sprintf("cloudformation read %q: %v", rel, err))
			continue
		}
		if tooLarge {
			res.warnings = append(res.warnings, fmt.Sprintf("cloudformation skipped %q: exceeds %d bytes", rel, maxFileBytes))
			continue
		}
		parsed, err := parseCFNParametersJSON(data)
		if err != nil {
			res.warnings = append(res.warnings, fmt.Sprintf("cloudformation parse %q: %v", rel, err))
			continue
		}
		for k, v := range parsed {
			params[k] = v
		}
	}

	// Collect stack outputs from local stack-outputs.json sidecars first.
	stackOutputs := make(map[string]string)
	outputSources := make(map[string]string)
	for _, rel := range outputFiles {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		data, tooLarge, err := readBoundedFile(absRoot, rel)
		if err != nil {
			res.warnings = append(res.warnings, fmt.Sprintf("cloudformation read %q: %v", rel, err))
			continue
		}
		if tooLarge {
			res.warnings = append(res.warnings, fmt.Sprintf("cloudformation skipped %q: exceeds %d bytes", rel, maxFileBytes))
			continue
		}
		parsed, err := parseCFNStackOutputsJSON(data)
		if err != nil {
			res.warnings = append(res.warnings, fmt.Sprintf("cloudformation parse %q: %v", rel, err))
			continue
		}
		res.detected = true
		for k, v := range parsed {
			stackOutputs[k] = v
			outputSources[k] = rel
		}
	}

	var records []cfnInstanceRecord
	outputToInstance := make(map[string]string) // OutputKey -> logicalID

	for _, rel := range templateFiles {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		data, tooLarge, err := readBoundedFile(absRoot, rel)
		if err != nil {
			res.warnings = append(res.warnings, fmt.Sprintf("cloudformation read %q: %v", rel, err))
			continue
		}
		if tooLarge {
			res.warnings = append(res.warnings, fmt.Sprintf("cloudformation skipped %q: exceeds %d bytes", rel, maxFileBytes))
			continue
		}

		root, isJSON, err := parseCloudFormationDocument(rel, data)
		if err != nil {
			res.warnings = append(res.warnings, fmt.Sprintf("cloudformation parse %q: %v", rel, err))
			continue
		}
		if root == nil || root.kind != cfnKindMap {
			continue
		}
		_, hasVersion := root.mapVal["AWSTemplateFormatVersion"]
		resNode, hasResources := root.mapVal["Resources"]
		if !hasVersion && !hasResources {
			if isExplicitCFNTemplateName(rel) {
				res.warnings = append(res.warnings, fmt.Sprintf("cloudformation %q missing AWSTemplateFormatVersion and Resources", rel))
			}
			continue
		}
		_ = isJSON
		res.detected = true

		// Merge template Parameter defaults (local parameters.json wins).
		tplParams := cloneTags(params)
		if tplParams == nil {
			tplParams = make(map[string]string)
		}
		if pNode := root.mapVal["Parameters"]; pNode != nil && pNode.kind == cfnKindMap {
			for _, pName := range pNode.mapKeys {
				if _, already := tplParams[pName]; already {
					continue
				}
				pDef := pNode.mapVal[pName]
				if pDef != nil && pDef.kind == cfnKindMap {
					if defNode := pDef.mapVal["Default"]; defNode != nil && defNode.kind == cfnKindScalar {
						tplParams[pName] = defNode.scalar
					}
				}
			}
		}

		if hasResources && resNode != nil && resNode.kind == cfnKindMap {
			for _, logicalID := range resNode.mapKeys {
				rNode := resNode.mapVal[logicalID]
				if rNode == nil || rNode.kind != cfnKindMap {
					continue
				}
				resTypeNode := rNode.mapVal["Type"]
				if resTypeNode == nil || resTypeNode.kind != cfnKindScalar {
					continue
				}
				resType := strings.TrimSpace(resTypeNode.scalar)
				switch resType {
				case "AWS::EC2::Instance", "AWS::AutoScaling::AutoScalingGroup", "AWS::EC2::LaunchTemplate":
					rec := extractCFNComputeResource(rel, logicalID, resType, rNode.mapVal["Properties"], tplParams)
					records = append(records, rec)
				}
			}
		}

		// Record Outputs referencing compute instance attributes (e.g. !GetAtt Web.PublicIp).
		if outNode := root.mapVal["Outputs"]; outNode != nil && outNode.kind == cfnKindMap {
			for _, outKey := range outNode.mapKeys {
				oDef := outNode.mapVal[outKey]
				if oDef == nil || oDef.kind != cfnKindMap {
					continue
				}
				valNode := oDef.mapVal["Value"]
				if targetID, attrName, ok := extractCFNGetAttTarget(valNode); ok {
					lowerAttr := strings.ToLower(attrName)
					if lowerAttr == "publicip" || lowerAttr == "privateip" || lowerAttr == "publicdnsname" {
						outputToInstance[outKey] = targetID
					}
				}
			}
		}
	}

	if !res.detected && !(opts.Live && opts.Provider == "cloudformation") {
		return res, nil
	}

	if opts.Live {
		bin, err := resolveBinary(opts.AWSBin, "aws")
		if err != nil {
			return res, err
		}
		outBytes, err := runLiveCommand(ctx, absRoot, bin, []string{"AWS_PAGER="}, "cloudformation", "describe-stacks", "--output", "json")
		if err != nil {
			return res, err
		}
		res.detected = true
		liveOutputs, liveWarnings := parseCFNDescribeStacksJSON(outBytes)
		res.warnings = append(res.warnings, liveWarnings...)
		for k, v := range liveOutputs {
			stackOutputs[k] = v
			outputSources[k] = "aws cloudformation describe-stacks"
		}
	}

	// Bind resolved stack outputs onto matching declared EC2 instance records.
	consumedOutputs := make(map[string]bool)
	recordByID := make(map[string]int, len(records))
	for idx, rec := range records {
		recordByID[rec.logicalID] = idx
	}
	for _, outKey := range sortedMapKeys(outputToInstance) {
		val, ok := stackOutputs[outKey]
		if !ok || strings.TrimSpace(val) == "" {
			continue
		}
		logicalID := outputToInstance[outKey]
		if idx, exists := recordByID[logicalID]; exists {
			if isLiteralHostOrIP(val) {
				records[idx].address = strings.TrimSpace(val)
				if src := outputSources[outKey]; src != "" {
					records[idx].tags["outputs_source"] = src
				}
				consumedOutputs[outKey] = true
			}
		}
	}

	seenAddrs := make(map[string]bool)
	for _, rec := range records {
		readiness, nextAction := classifyHostReadiness(rec.address, opts.DefaultUser, opts.KeyFile, opts.KnownHostsFile)
		if rec.address == "" {
			readiness = ReadinessDeclared
			nextAction = "deploy CloudFormation stack, then run fleet trust"
		} else {
			seenAddrs[rec.address] = true
		}

		res.hosts = append(res.hosts, DiscoveredHost{
			Name:       rec.name,
			Address:    rec.address,
			Port:       opts.DefaultPort,
			User:       opts.DefaultUser,
			KeyFile:    opts.KeyFile,
			JumpHost:   opts.JumpHost,
			Tags:       rec.tags,
			Provider:   "cloudformation",
			SourceFile: rec.sourceFile,
			Readiness:  readiness,
			NextAction: nextAction,
		})
	}

	// Emit remaining IP/host-bearing stack outputs not bound to a specific EC2 logical ID.
	for _, outKey := range sortedMapKeys(stackOutputs) {
		if consumedOutputs[outKey] {
			continue
		}
		val := strings.TrimSpace(stackOutputs[outKey])
		if val == "" {
			continue
		}
		lowerKey := strings.ToLower(outKey)
		hostHint := strings.Contains(lowerKey, "ip") ||
			strings.Contains(lowerKey, "host") ||
			strings.Contains(lowerKey, "addr") ||
			strings.Contains(lowerKey, "endpoint") ||
			strings.Contains(lowerKey, "bastion")

		parts := strings.Split(val, ",")
		for i, part := range parts {
			candidate := strings.TrimSpace(part)
			if !isValidOutputTarget(candidate, hostHint) {
				continue
			}
			if seenAddrs[candidate] {
				continue
			}
			seenAddrs[candidate] = true
			name := outKey
			if len(parts) > 1 {
				name = fmt.Sprintf("%s-%d", outKey, i+1)
			}
			readiness, nextAction := classifyHostReadiness(candidate, opts.DefaultUser, opts.KeyFile, opts.KnownHostsFile)
			res.hosts = append(res.hosts, DiscoveredHost{
				Name:       name,
				Address:    candidate,
				Port:       opts.DefaultPort,
				User:       opts.DefaultUser,
				KeyFile:    opts.KeyFile,
				JumpHost:   opts.JumpHost,
				Tags:       map[string]string{"cfn_output": outKey},
				Provider:   "cloudformation",
				SourceFile: firstNonEmpty(outputSources[outKey], "stack-outputs.json"),
				Readiness:  readiness,
				NextAction: nextAction,
			})
		}
	}

	return res, nil
}

// isCloudFormationCandidate reports whether rel matches a CloudFormation
// template path convention (*.template, template.{yaml,yml,json},
// cloudformation/*, cfn/*).
//
// # Parameters
//
//   - rel: Workspace-relative slash path.
//
// # Returns
//
// true when rel should be inspected as a CloudFormation template candidate.
//
// # Example
//
//	_ = isCloudFormationCandidate("cfn/cluster.yaml") // true
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/cloudformation.go:105 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func isCloudFormationCandidate(rel string) bool {
	if isExplicitCFNTemplateName(rel) {
		return true
	}
	base := path.Base(rel)
	if !strings.HasSuffix(base, ".yaml") && !strings.HasSuffix(base, ".yml") && !strings.HasSuffix(base, ".json") && !strings.HasSuffix(base, ".template") {
		return false
	}
	parts := strings.Split(rel, "/")
	for _, seg := range parts[:len(parts)-1] {
		if seg == "cloudformation" || seg == "cfn" {
			return true
		}
	}
	return false
}

// isExplicitCFNTemplateName reports whether rel's basename unambiguously names
// a CloudFormation template file.
//
// # Parameters
//
//   - rel: Workspace-relative slash path.
//
// # Returns
//
// true for *.template, *.template.{yaml,yml,json}, or template.{yaml,yml,json}.
//
// # Example
//
//	_ = isExplicitCFNTemplateName("infra/template.yaml") // true
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/cloudformation.go:194 (direct call)
//   - internal/infra/discovery/cloudformation.go:402 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func isExplicitCFNTemplateName(rel string) bool {
	base := path.Base(rel)
	return strings.HasSuffix(base, ".template") ||
		strings.HasSuffix(base, ".template.yaml") ||
		strings.HasSuffix(base, ".template.yml") ||
		strings.HasSuffix(base, ".template.json") ||
		base == "template.yaml" ||
		base == "template.yml" ||
		base == "template.json"
}

// parseCloudFormationDocument decodes JSON or YAML (with CFN short intrinsic
// tags enabled) into a uniform *cfnNode tree.
//
// # Parameters
//
//   - rel: Workspace-relative path used for format detection.
//   - data: Raw template file bytes.
//
// # Returns
//
// Root *cfnNode, true if decoded as JSON, and any parse error.
//
// # Example
//
//	root, isJSON, err := parseCloudFormationDocument("template.yaml", []byte("AWSTemplateFormatVersion: '2010-09-09'\n"))
//	_, _, _ = root, isJSON, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/cloudformation.go:183 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func parseCloudFormationDocument(rel string, data []byte) (*cfnNode, bool, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil, false, nil
	}
	if strings.HasSuffix(rel, ".json") || strings.HasPrefix(trimmed, "{") {
		var raw any
		if err := json.Unmarshal(data, &raw); err == nil {
			return jsonAnyToCFN(raw), true, nil
		} else if strings.HasSuffix(rel, ".json") || strings.HasPrefix(trimmed, "{") {
			// If explicitly .json or starts with '{', still try strictyaml only when not .json;
			// CloudFormation YAML allows flow mappings, whereas .json must be valid JSON.
			if strings.HasSuffix(rel, ".json") {
				return nil, true, err
			}
		}
	}

	yamlRoot, err := strictyaml.ParseWithOptions(data, strictyaml.Options{AllowCFNTags: true})
	if err != nil {
		return nil, false, err
	}
	return strictYAMLToCFN(yamlRoot), false, nil
}

// strictYAMLToCFN converts a strictyaml.Node AST into a *cfnNode.
//
// # Parameters
//
//   - n: Parsed strictyaml AST node.
//
// # Returns
//
// Equivalent *cfnNode (or nil if n is nil).
//
// # Example
//
//	node := strictYAMLToCFN(yamlNode)
//	_ = node
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/cloudformation.go:498 (direct call)
//   - internal/infra/discovery/cloudformation.go:537 (direct call)
//   - internal/infra/discovery/cloudformation.go:543 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func strictYAMLToCFN(n *strictyaml.Node) *cfnNode {
	if n == nil {
		return nil
	}
	switch n.Kind {
	case strictyaml.KindNull:
		return &cfnNode{kind: cfnKindNull, tag: n.Tag}
	case strictyaml.KindScalar:
		return &cfnNode{kind: cfnKindScalar, tag: n.Tag, scalar: n.Scalar}
	case strictyaml.KindSeq:
		seq := make([]*cfnNode, 0, len(n.Seq))
		for _, item := range n.Seq {
			seq = append(seq, strictYAMLToCFN(item))
		}
		return &cfnNode{kind: cfnKindSeq, tag: n.Tag, seqVal: seq}
	case strictyaml.KindMap:
		m := make(map[string]*cfnNode, len(n.MapKeys))
		for _, k := range n.MapKeys {
			m[k] = strictYAMLToCFN(n.Map[k])
		}
		return &cfnNode{kind: cfnKindMap, tag: n.Tag, mapKeys: slices.Clone(n.MapKeys), mapVal: m}
	default:
		return &cfnNode{kind: cfnKindNull}
	}
}

// jsonAnyToCFN converts a generic encoding/json value into a *cfnNode.
//
// # Parameters
//
//   - v: Arbitrary value produced by json.Unmarshal into any.
//
// # Returns
//
// Equivalent *cfnNode.
//
// # Example
//
//	node := jsonAnyToCFN(map[string]any{"Ref": "MyKey"})
//	_ = node
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/cloudformation.go:484 (direct call)
//   - internal/infra/discovery/cloudformation.go:588 (direct call)
//   - internal/infra/discovery/cloudformation.go:595 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func jsonAnyToCFN(v any) *cfnNode {
	switch val := v.(type) {
	case nil:
		return &cfnNode{kind: cfnKindNull}
	case string:
		return &cfnNode{kind: cfnKindScalar, scalar: val}
	case float64:
		return &cfnNode{kind: cfnKindScalar, scalar: strconv.FormatFloat(val, 'f', -1, 64)}
	case bool:
		return &cfnNode{kind: cfnKindScalar, scalar: strconv.FormatBool(val)}
	case []any:
		seq := make([]*cfnNode, 0, len(val))
		for _, item := range val {
			seq = append(seq, jsonAnyToCFN(item))
		}
		return &cfnNode{kind: cfnKindSeq, seqVal: seq}
	case map[string]any:
		keys := sortedMapKeys(val)
		m := make(map[string]*cfnNode, len(val))
		for _, k := range keys {
			m[k] = jsonAnyToCFN(val[k])
		}
		return &cfnNode{kind: cfnKindMap, mapKeys: keys, mapVal: m}
	default:
		return &cfnNode{kind: cfnKindNull}
	}
}

// extractCFNComputeResource converts a CloudFormation EC2, ASG, or
// LaunchTemplate resource node into a cfnInstanceRecord.
//
// # Parameters
//
//   - rel: Workspace-relative template path.
//   - logicalID: Resource logical ID inside Resources.
//   - resType: CloudFormation resource type string.
//   - props: Properties *cfnNode (may be nil).
//   - params: Merged parameter name -> value lookup map.
//
// # Returns
//
// Populated cfnInstanceRecord.
//
// # Example
//
//	rec := extractCFNComputeResource("template.yaml", "WebServer", "AWS::EC2::Instance", props, nil)
//	_ = rec
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/cloudformation.go:234 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func extractCFNComputeResource(rel, logicalID, resType string, props *cfnNode, params map[string]string) cfnInstanceRecord {
	tags := map[string]string{
		"cfn_type":   resType,
		"logical_id": logicalID,
	}
	name := logicalID
	var addr string

	if props != nil && props.kind == cfnKindMap {
		switch resType {
		case "AWS::EC2::Instance":
			extractCFNTagsList(props.mapVal["Tags"], params, tags)
			if keyName := resolveCFNScalar(props.mapVal["KeyName"], params); keyName != "" {
				tags["key_name"] = keyName
			}
			if it := resolveCFNScalar(props.mapVal["InstanceType"], params); it != "" {
				tags["instance_type"] = it
			}
			if priv := resolveCFNScalar(props.mapVal["PrivateIpAddress"], params); isLiteralHostOrIP(priv) {
				addr = priv
			}
		case "AWS::AutoScaling::AutoScalingGroup":
			extractCFNTagsList(props.mapVal["Tags"], params, tags)
			if asgName := resolveCFNScalar(props.mapVal["AutoScalingGroupName"], params); asgName != "" {
				name = asgName
			}
			if capStr := resolveCFNScalar(props.mapVal["DesiredCapacity"], params); capStr != "" {
				tags["desired_capacity"] = capStr
			}
			if minStr := resolveCFNScalar(props.mapVal["MinSize"], params); minStr != "" {
				tags["min_size"] = minStr
			}
		case "AWS::EC2::LaunchTemplate":
			if ltName := resolveCFNScalar(props.mapVal["LaunchTemplateName"], params); ltName != "" {
				name = ltName
			}
			if data := props.mapVal["LaunchTemplateData"]; data != nil && data.kind == cfnKindMap {
				if keyName := resolveCFNScalar(data.mapVal["KeyName"], params); keyName != "" {
					tags["key_name"] = keyName
				}
				if it := resolveCFNScalar(data.mapVal["InstanceType"], params); it != "" {
					tags["instance_type"] = it
				}
				if tagSpecs := data.mapVal["TagSpecifications"]; tagSpecs != nil && tagSpecs.kind == cfnKindSeq {
					for _, spec := range tagSpecs.seqVal {
						if spec != nil && spec.kind == cfnKindMap {
							extractCFNTagsList(spec.mapVal["Tags"], params, tags)
						}
					}
				}
			}
		}
	}

	if tagName := strings.TrimSpace(tags["Name"]); tagName != "" && !strings.Contains(tagName, "${") {
		name = tagName
	}

	return cfnInstanceRecord{
		logicalID:  logicalID,
		resType:    resType,
		name:       name,
		address:    addr,
		tags:       tags,
		sourceFile: rel,
	}
}

// extractCFNTagsList extracts CloudFormation `Tags: [{Key: ..., Value: ...}]`
// entries into dst.
//
// # Parameters
//
//   - tagsNode: CFN sequence node holding tag maps.
//   - params: Parameter map used to resolve !Ref / !Sub scalars.
//   - dst: Destination tag map updated in place.
//
// # Returns
//
// None. Mutates dst.
//
// # Example
//
//	extractCFNTagsList(tagsNode, params, tags)
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/cloudformation.go:641 (direct call)
//   - internal/infra/discovery/cloudformation.go:652 (direct call)
//   - internal/infra/discovery/cloudformation.go:676 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func extractCFNTagsList(tagsNode *cfnNode, params map[string]string, dst map[string]string) {
	if tagsNode == nil || tagsNode.kind != cfnKindSeq {
		return
	}
	for _, entry := range tagsNode.seqVal {
		if entry == nil || entry.kind != cfnKindMap {
			continue
		}
		k := resolveCFNScalar(entry.mapVal["Key"], params)
		v := resolveCFNScalar(entry.mapVal["Value"], params)
		if k != "" && v != "" {
			dst[k] = v
		}
	}
}

// resolveCFNScalar resolves literal scalars, !Ref / {"Ref": ...}, and simple
// !Sub / {"Fn::Sub": ...} expressions using known template parameters.
//
// # Parameters
//
//   - n: Candidate *cfnNode.
//   - params: Parameter name -> value lookup map.
//
// # Returns
//
// Resolved scalar string, or "" if n cannot be resolved to a scalar.
//
// # Example
//
//	val := resolveCFNScalar(node, map[string]string{"Env": "prod"})
//	_ = val
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/cloudformation.go:642 (direct call)
//   - internal/infra/discovery/cloudformation.go:645 (direct call)
//   - internal/infra/discovery/cloudformation.go:648 (direct call)
//   - internal/infra/discovery/cloudformation.go:653 (direct call)
//   - internal/infra/discovery/cloudformation.go:656 (direct call)
//   - internal/infra/discovery/cloudformation.go:659 (direct call)
//   - internal/infra/discovery/cloudformation.go:663 (direct call)
//   - internal/infra/discovery/cloudformation.go:667 (direct call)
//   - internal/infra/discovery/cloudformation.go:670 (direct call)
//   - internal/infra/discovery/cloudformation.go:732 (direct call)
//   - internal/infra/discovery/cloudformation.go:733 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func resolveCFNScalar(n *cfnNode, params map[string]string) string {
	if n == nil {
		return ""
	}
	if n.tag == "!Ref" && n.kind == cfnKindScalar {
		if val, ok := params[n.scalar]; ok {
			return val
		}
		return ""
	}
	if n.tag == "!Sub" && n.kind == cfnKindScalar {
		return substituteCFNParams(n.scalar, params)
	}
	if n.kind == cfnKindScalar {
		if n.tag == "" {
			return strings.TrimSpace(n.scalar)
		}
		return ""
	}
	if n.kind == cfnKindMap {
		if refNode, ok := n.mapVal["Ref"]; ok && refNode != nil && refNode.kind == cfnKindScalar {
			if val, exists := params[refNode.scalar]; exists {
				return val
			}
			return ""
		}
		if subNode, ok := n.mapVal["Fn::Sub"]; ok && subNode != nil && subNode.kind == cfnKindScalar {
			return substituteCFNParams(subNode.scalar, params)
		}
	}
	return ""
}

// substituteCFNParams replaces `${ParamName}` tokens in expr when ParamName is
// present in params, leaving unresolved expressions unchanged.
//
// # Parameters
//
//   - expr: Template string from !Sub or Fn::Sub.
//   - params: Parameter name -> value lookup map.
//
// # Returns
//
// Substituted string.
//
// # Example
//
//	s := substituteCFNParams("${Env}-web", map[string]string{"Env": "prod"})
//	_ = s
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/cloudformation.go:785 (direct call)
//   - internal/infra/discovery/cloudformation.go:801 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func substituteCFNParams(expr string, params map[string]string) string {
	out := expr
	for k, v := range params {
		out = strings.ReplaceAll(out, "${"+k+"}", v)
	}
	return strings.TrimSpace(out)
}

// extractCFNGetAttTarget parses `!GetAtt LogicalID.Attr`,
// `!GetAtt [LogicalID, Attr]`, or `{"Fn::GetAtt": ["LogicalID", "Attr"]}`.
//
// # Parameters
//
//   - n: Output Value *cfnNode.
//
// # Returns
//
// Target resource logical ID, attribute name, and true if matched.
//
// # Example
//
//	id, attr, ok := extractCFNGetAttTarget(valNode)
//	_, _, _ = id, attr, ok
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/cloudformation.go:248 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func extractCFNGetAttTarget(n *cfnNode) (string, string, bool) {
	if n == nil {
		return "", "", false
	}
	if n.tag == "!GetAtt" {
		if n.kind == cfnKindScalar {
			id, attr, ok := strings.Cut(strings.TrimSpace(n.scalar), ".")
			if ok && id != "" && attr != "" {
				return id, attr, true
			}
		}
		if n.kind == cfnKindSeq && len(n.seqVal) == 2 {
			if n.seqVal[0].kind == cfnKindScalar && n.seqVal[1].kind == cfnKindScalar {
				return strings.TrimSpace(n.seqVal[0].scalar), strings.TrimSpace(n.seqVal[1].scalar), true
			}
		}
	}
	if n.kind == cfnKindMap {
		if attNode, ok := n.mapVal["Fn::GetAtt"]; ok && attNode != nil {
			if attNode.kind == cfnKindSeq && len(attNode.seqVal) == 2 {
				if attNode.seqVal[0].kind == cfnKindScalar && attNode.seqVal[1].kind == cfnKindScalar {
					return strings.TrimSpace(attNode.seqVal[0].scalar), strings.TrimSpace(attNode.seqVal[1].scalar), true
				}
			}
			if attNode.kind == cfnKindScalar {
				id, attr, ok := strings.Cut(strings.TrimSpace(attNode.scalar), ".")
				if ok && id != "" && attr != "" {
					return id, attr, true
				}
			}
		}
	}
	return "", "", false
}

// parseCFNParametersJSON decodes CloudFormation parameters.json in either AWS
// CLI `[{"ParameterKey": ..., "ParameterValue": ...}]` form or flat JSON map form.
//
// # Parameters
//
//   - raw: JSON bytes from parameters.json.
//
// # Returns
//
// Parameter key -> value map, or JSON decode error.
//
// # Example
//
//	params, err := parseCFNParametersJSON([]byte(`[{"ParameterKey":"Env","ParameterValue":"prod"}]`))
//	_, _ = params, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/cloudformation.go:128 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func parseCFNParametersJSON(raw []byte) (map[string]string, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil, nil
	}
	if strings.HasPrefix(trimmed, "[") {
		var list []struct {
			ParameterKey   string `json:"ParameterKey"`
			ParameterValue string `json:"ParameterValue"`
		}
		if err := json.Unmarshal([]byte(trimmed), &list); err != nil {
			return nil, err
		}
		out := make(map[string]string, len(list))
		for _, item := range list {
			if k := strings.TrimSpace(item.ParameterKey); k != "" {
				out[k] = item.ParameterValue
			}
		}
		return out, nil
	}

	var flat map[string]any
	if err := json.Unmarshal([]byte(trimmed), &flat); err != nil {
		return nil, err
	}
	out := make(map[string]string, len(flat))
	for k, v := range flat {
		if s, ok := anyAsString(v); ok {
			out[k] = s
		}
	}
	return out, nil
}

// parseCFNStackOutputsJSON decodes stack-outputs.json from either describe-stacks
// JSON (`{"Stacks": [...]}`), an Outputs array (`[{"OutputKey": ..., "OutputValue": ...}]`),
// or a flat `{"Key": "Value"}` map.
//
// # Parameters
//
//   - raw: JSON bytes from stack-outputs.json.
//
// # Returns
//
// OutputKey -> OutputValue map, or JSON decode error.
//
// # Example
//
//	outs, err := parseCFNStackOutputsJSON([]byte(`{"WebPublicIP":"203.0.113.10"}`))
//	_, _ = outs, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/cloudformation.go:154 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func parseCFNStackOutputsJSON(raw []byte) (map[string]string, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil, nil
	}
	if strings.HasPrefix(trimmed, "[") {
		var list []cfnLiveOutput
		if err := json.Unmarshal([]byte(trimmed), &list); err != nil {
			return nil, err
		}
		out := make(map[string]string, len(list))
		for _, item := range list {
			if k := strings.TrimSpace(item.OutputKey); k != "" {
				out[k] = item.OutputValue
			}
		}
		return out, nil
	}

	var resp cfnDescribeStacksResp
	if err := json.Unmarshal([]byte(trimmed), &resp); err == nil && len(resp.Stacks) > 0 {
		out := make(map[string]string)
		for _, st := range resp.Stacks {
			for _, o := range st.Outputs {
				if k := strings.TrimSpace(o.OutputKey); k != "" {
					out[k] = o.OutputValue
				}
			}
		}
		return out, nil
	}

	var flat map[string]any
	if err := json.Unmarshal([]byte(trimmed), &flat); err != nil {
		return nil, err
	}
	out := make(map[string]string, len(flat))
	for k, v := range flat {
		if s, ok := anyAsString(v); ok {
			out[k] = s
		}
	}
	return out, nil
}

// parseCFNDescribeStacksJSON decodes `aws cloudformation describe-stacks --output json`
// output into an OutputKey -> OutputValue map.
//
// # Parameters
//
//   - raw: Stdout JSON bytes from aws cloudformation describe-stacks.
//
// # Returns
//
// OutputKey -> OutputValue map and any non-fatal decode warning.
//
// # Example
//
//	outs, warnings := parseCFNDescribeStacksJSON([]byte(`{"Stacks":[]}`))
//	_, _ = outs, warnings
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/cloudformation.go:272 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func parseCFNDescribeStacksJSON(raw []byte) (map[string]string, []string) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "{}" {
		return nil, nil
	}
	var resp cfnDescribeStacksResp
	if err := json.Unmarshal([]byte(trimmed), &resp); err != nil {
		return nil, []string{fmt.Sprintf("aws cloudformation describe-stacks: %v", err)}
	}
	out := make(map[string]string)
	for _, st := range resp.Stacks {
		for _, o := range st.Outputs {
			if k := strings.TrimSpace(o.OutputKey); k != "" {
				out[k] = o.OutputValue
			}
		}
	}
	return out, nil
}
