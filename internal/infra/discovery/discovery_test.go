package discovery_test

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/andreimerlescu/fleet/internal/infra/discovery"
	"github.com/andreimerlescu/fleet/internal/security"
)

// TestDiscover_TerraformDeclaredProvisionedAndLive verifies Terraform .tf
// compute block discovery (declared), .tfstate merging (provisioned/ssh-ready),
// ToFleet reachability filtering, and --live output -json with minimal env
// isolation and sensitive output filtering.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestDiscover_TerraformDeclaredProvisionedAndLive$' ./internal/infra/discovery
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestDiscover_TerraformDeclaredProvisionedAndLive(t *testing.T) {
	t.Parallel()
	ws := t.TempDir()

	tfContent := `
resource "aws_instance" "web" {
  ami           = "ami-123456"
  instance_type = "t3.micro"
  tags = {
    Name = "web-prod"
    env  = "prod"
  }
  user_data = <<-EOT
    #!/bin/bash
    echo "{not a tf block}"
  EOT
}

resource "digitalocean_droplet" "edge" {
  name = "edge-1"
}

output "public_ips" {
  value = aws_instance.web[*].public_ip
}
`
	writeTestFile(t, ws, "main.tf", tfContent)

	// Phase 1: Purely declared .tf resources with no state -> ReadinessDeclared.
	rep, err := discovery.Discover(t.Context(), ws, discovery.DiscoverOptions{
		Provider:    "terraform",
		DefaultUser: "ubuntu",
	})
	if err != nil {
		t.Fatalf("Discover(declared): %v", err)
	}
	if !slices.Equal(rep.Providers, []string{"terraform"}) {
		t.Fatalf("Providers = %v, want [terraform]", rep.Providers)
	}
	if len(rep.Hosts) != 2 {
		t.Fatalf("len(Hosts) = %d, want 2: %+v", len(rep.Hosts), rep.Hosts)
	}
	for _, h := range rep.Hosts {
		if h.Readiness != discovery.ReadinessDeclared {
			t.Errorf("host %q Readiness = %q, want %q", h.Name, h.Readiness, discovery.ReadinessDeclared)
		}
		if h.NextAction == "" {
			t.Errorf("host %q missing NextAction", h.Name)
		}
	}
	if _, err := rep.ToFleet("ubuntu", 22, "", "", ""); !errors.Is(err, discovery.ErrNoReachableHosts) {
		t.Fatalf("ToFleet(declared) = %v, want ErrNoReachableHosts", err)
	}

	// Phase 2: Add .terraform/terraform.tfstate -> merges provisioned IP and tags.
	stateJSON := `{
  "version": 4,
  "outputs": {
    "extra_ip": {"value": "198.51.100.44", "sensitive": false},
    "secret_token": {"value": "198.51.100.99", "sensitive": true}
  },
  "resources": [
    {
      "mode": "managed",
      "type": "aws_instance",
      "name": "web",
      "instances": [
        {
          "index_key": 0,
          "attributes": {
            "public_ip": "203.0.113.10",
            "tags": {"env": "prod", "tier": "web"}
          }
        }
      ]
    }
  ]
}`
	writeTestFile(t, ws, ".terraform/terraform.tfstate", stateJSON)

	repState, err := discovery.Discover(t.Context(), ws, discovery.DiscoverOptions{
		Provider:    "terraform",
		DefaultUser: "ubuntu",
	})
	if err != nil {
		t.Fatalf("Discover(state): %v", err)
	}
	// Expect: aws_instance.web[0] (provisioned), extra_ip (provisioned), digitalocean_droplet.edge (declared).
	// secret_token must be skipped because sensitive=true.
	var foundWeb, foundExtra, foundSecret bool
	for _, h := range repState.Hosts {
		switch h.Name {
		case "aws_instance.web[0]":
			foundWeb = true
			if h.Address != "203.0.113.10" || h.Readiness != discovery.ReadinessProvisioned {
				t.Errorf("web[0] = %+v", h)
			}
			if h.Tags["tier"] != "web" {
				t.Errorf("web[0] tags = %v, want tier=web", h.Tags)
			}
		case "extra_ip":
			foundExtra = true
			if h.Address != "198.51.100.44" || h.Readiness != discovery.ReadinessProvisioned {
				t.Errorf("extra_ip = %+v", h)
			}
		case "secret_token":
			foundSecret = true
		}
	}
	if !foundWeb || !foundExtra || foundSecret {
		t.Fatalf("unexpected state hosts: web=%v extra=%v secret=%v hosts=%+v", foundWeb, foundExtra, foundSecret, repState.Hosts)
	}

	fl, err := repState.ToFleet("ubuntu", 2222, "", "", "")
	if err != nil {
		t.Fatalf("ToFleet(provisioned): %v", err)
	}
	if fl.Len() != 2 {
		t.Fatalf("ToFleet Len = %d, want 2", fl.Len())
	}

	// Phase 3: --live via Go test-double binary.
	fakeTF := buildFakeProviderBinary(t, "terraform")
	repLive, err := discovery.Discover(t.Context(), ws, discovery.DiscoverOptions{
		Provider:       "terraform",
		Live:           true,
		DefaultUser:    "ubuntu",
		KeyFile:        "/tmp/test_id_ed25519",
		KnownHostsFile: "/tmp/test_known_hosts",
		TerraformBin:   fakeTF,
	})
	if err != nil {
		t.Fatalf("Discover(live): %v", err)
	}
	if !repLive.Live {
		t.Fatal("WorkspaceReport.Live = false, want true")
	}
	var foundLive bool
	for _, h := range repLive.Hosts {
		if h.Address == "203.0.113.77" {
			foundLive = true
			if h.Readiness != discovery.ReadinessSSHReady {
				t.Errorf("live host Readiness = %q, want %q", h.Readiness, discovery.ReadinessSSHReady)
			}
		}
		if h.Address == "203.0.113.88" {
			t.Errorf("sensitive live output leaked into Hosts: %+v", h)
		}
	}
	if !foundLive {
		t.Fatalf("missing live terraform output host 203.0.113.77 in %+v", repLive.Hosts)
	}
}

// TestDiscover_ChefBootstrapAndLive verifies Chef Policyfile/roles/recipes/nodes
// parsing, SSH cookbook bootstrap-required detection, and --live knife status
// integration.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestDiscover_ChefBootstrapAndLive$' ./internal/infra/discovery
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestDiscover_ChefBootstrapAndLive(t *testing.T) {
	t.Parallel()
	ws := t.TempDir()

	writeTestFile(t, ws, "Policyfile.rb", "name 'web-stack'\nrun_list 'recipe[openssh::default]'\n")
	writeTestFile(t, ws, "cookbooks/openssh/recipes/default.rb", "package 'openssh-server'\nservice 'sshd' do\n  action [:enable, :start]\nend\n")
	writeTestFile(t, ws, "roles/web.json", `{"name":"web","run_list":["recipe[openssh::default]"]}`)
	writeTestFile(t, ws, "nodes/app-01.json", `{
  "name": "app-01",
  "chef_environment": "staging",
  "run_list": ["role[web]", "recipe[openssh::default]"]
}`)
	writeTestFile(t, ws, "nodes/db-01.json", `{
  "name": "db-01",
  "chef_environment": "prod",
  "run_list": ["recipe[openssh::default]"],
  "automatic": {"ipaddress": "10.20.0.15"},
  "normal": {"ssh_user": "chefop", "ssh_port": 2222}
}`)

	rep, err := discovery.Discover(t.Context(), ws, discovery.DiscoverOptions{
		Provider: "chef",
		KeyFile:  "/tmp/chef_key",
	})
	if err != nil {
		t.Fatalf("Discover(chef): %v", err)
	}
	if len(rep.Hosts) != 2 {
		t.Fatalf("len(Hosts) = %d, want 2: %+v", len(rep.Hosts), rep.Hosts)
	}

	var appFound, dbFound bool
	for _, h := range rep.Hosts {
		switch h.Name {
		case "app-01":
			appFound = true
			if h.Readiness != discovery.ReadinessBootstrapRequired {
				t.Errorf("app-01 Readiness = %q, want %q", h.Readiness, discovery.ReadinessBootstrapRequired)
			}
			wantAction := "converge Chef to install/configure sshd, then run fleet trust"
			if h.NextAction != wantAction {
				t.Errorf("app-01 NextAction = %q, want %q", h.NextAction, wantAction)
			}
		case "db-01":
			dbFound = true
			if h.Address != "10.20.0.15" || h.User != "chefop" || h.Port != 2222 || h.Readiness != discovery.ReadinessSSHReady {
				t.Errorf("db-01 = %+v", h)
			}
		}
	}
	if !appFound || !dbFound {
		t.Fatalf("missing chef hosts: app=%v db=%v", appFound, dbFound)
	}

	// Only db-01 is reachable in ToFleet.
	fl, err := rep.ToFleet("fallback", 22, "", "", "")
	if err != nil {
		t.Fatalf("ToFleet(chef): %v", err)
	}
	if fl.Len() != 1 || fl.Hosts()[0].ID() != "db-01" {
		t.Fatalf("ToFleet = %+v", fl.Hosts())
	}

	// --live upgrades/merges knife status --format json.
	fakeKnife := buildFakeProviderBinary(t, "knife")
	repLive, err := discovery.Discover(t.Context(), ws, discovery.DiscoverOptions{
		Provider:    "chef",
		Live:        true,
		DefaultUser: "chefop",
		KnifeBin:    fakeKnife,
	})
	if err != nil {
		t.Fatalf("Discover(chef --live): %v", err)
	}
	var upgraded bool
	for _, h := range repLive.Hosts {
		if h.Name == "app-01" && h.Address == "10.20.0.99" && h.Readiness == discovery.ReadinessProvisioned {
			upgraded = true
		}
	}
	if !upgraded {
		t.Fatalf("app-01 was not upgraded by live knife status: %+v", repLive.Hosts)
	}
}

// TestDiscover_AnsibleINIYAMLAndVars verifies Ansible INI/YAML inventory
// parsing, group_vars/host_vars precedence, home path expansion, ProxyJump
// extraction, and ToFleet translation.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestDiscover_AnsibleINIYAMLAndVars$' ./internal/infra/discovery
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestDiscover_AnsibleINIYAMLAndVars(t *testing.T) {
	t.Parallel()
	ws := t.TempDir()

	writeTestFile(t, ws, "ansible.cfg", "[defaults]\nremote_user = cfguser\n")
	writeTestFile(t, ws, "hosts.ini", `
[web]
web-01 ansible_host=10.1.0.10 ansible_port=2222 ansible_ssh_private_key_file=~/.ssh/web_key ansible_ssh_common_args='-o StrictHostKeyChecking=yes -o ProxyJump=bastion@10.1.0.1:2209'

[db]
db-01 ansible_host=10.1.0.20 ansible_ssh_common_args="-J jump@10.1.0.2"

[prod:children]
web
db

[prod:vars]
env=production
`)
	writeTestFile(t, ws, "hosts.yml", `
all:
  children:
    cache:
      vars:
        ansible_user: ymluser
      hosts:
        cache-01:
          ansible_host: 10.1.0.30
          ansible_port: 2200
`)
	writeTestFile(t, ws, "group_vars/web.yml", "ansible_user: webadmin\ntier: frontend\n")
	writeTestFile(t, ws, "host_vars/cache-01.yml", "ansible_ssh_private_key_file: ~/.ssh/cache_key\n")

	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("UserHomeDir: %v", err)
	}

	rep, err := discovery.Discover(t.Context(), ws, discovery.DiscoverOptions{
		Provider: "ansible",
	})
	if err != nil {
		t.Fatalf("Discover(ansible): %v", err)
	}
	if len(rep.Hosts) != 3 {
		t.Fatalf("len(Hosts) = %d, want 3: %+v", len(rep.Hosts), rep.Hosts)
	}

	byName := make(map[string]discovery.DiscoveredHost, len(rep.Hosts))
	for _, h := range rep.Hosts {
		byName[h.Name] = h
	}

	web := byName["web-01"]
	wantWebKey := filepath.Join(home, ".ssh", "web_key")
	if web.Address != "10.1.0.10" || web.Port != 2222 || web.User != "webadmin" ||
		web.KeyFile != wantWebKey || web.JumpHost != "bastion@10.1.0.1:2209" ||
		web.Readiness != discovery.ReadinessSSHReady ||
		!slices.Contains(web.Groups, "prod") || web.Tags["env"] != "production" || web.Tags["tier"] != "frontend" {
		t.Fatalf("unexpected web-01: %+v", web)
	}

	db := byName["db-01"]
	if db.JumpHost != "jump@10.1.0.2" || db.User != "cfguser" || db.Readiness != discovery.ReadinessProvisioned {
		t.Fatalf("unexpected db-01: %+v", db)
	}

	cache := byName["cache-01"]
	wantCacheKey := filepath.Join(home, ".ssh", "cache_key")
	if cache.Address != "10.1.0.30" || cache.Port != 2200 || cache.User != "ymluser" ||
		cache.KeyFile != wantCacheKey || cache.Readiness != discovery.ReadinessSSHReady {
		t.Fatalf("unexpected cache-01: %+v", cache)
	}

	fl, err := rep.ToFleet("fallback", 22, "", "", "")
	if err != nil {
		t.Fatalf("ToFleet(ansible): %v", err)
	}
	if fl.Len() != 3 {
		t.Fatalf("ToFleet Len = %d, want 3", fl.Len())
	}
	for _, h := range fl.Hosts() {
		if h.ID() == "web-01" && h.JumpHost().String() != "bastion@10.1.0.1:2209" {
			t.Errorf("fleet web-01 JumpHost = %q, want bastion@10.1.0.1:2209", h.JumpHost().String())
		}
	}
}

// TestDiscover_CloudFormationTagsOutputsAndLive verifies CloudFormation YAML
// (!Ref, !GetAtt, !Sub) and JSON template parsing, EC2/ASG/LaunchTemplate
// extraction, local parameters.json / stack-outputs.json merging, and --live
// aws cloudformation describe-stacks integration.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestDiscover_CloudFormationTagsOutputsAndLive$' ./internal/infra/discovery
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestDiscover_CloudFormationTagsOutputsAndLive(t *testing.T) {
	t.Parallel()
	ws := t.TempDir()

	writeTestFile(t, ws, "cfn/cluster.yaml", `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  EnvName:
    Type: String
    Default: dev
  KeyPairName:
    Type: String
Resources:
  WebNode:
    Type: AWS::EC2::Instance
    Properties:
      ImageId: ami-0123456789
      InstanceType: t3.small
      KeyName: !Ref KeyPairName
      Tags:
        - Key: Name
          Value: !Sub "${EnvName}-web"
  WorkerASG:
    Type: AWS::AutoScaling::AutoScalingGroup
    Properties:
      MinSize: "2"
      DesiredCapacity: "3"
      LaunchTemplate:
        LaunchTemplateId: !Ref WorkerLT
        Version: !GetAtt WorkerLT.LatestVersionNumber
  WorkerLT:
    Type: AWS::EC2::LaunchTemplate
    Properties:
      LaunchTemplateName: worker-lt
      LaunchTemplateData:
        InstanceType: t3.micro
        KeyName: !Ref KeyPairName
Outputs:
  WebPublicIP:
    Value: !GetAtt WebNode.PublicIp
`)
	// Unrelated YAML under cfn/ without AWSTemplateFormatVersion or Resources must be ignored.
	writeTestFile(t, ws, "cfn/notes.yaml", "owner: platform-team\n")
	writeTestFile(t, ws, "parameters.json", `[{"ParameterKey":"EnvName","ParameterValue":"prod"},{"ParameterKey":"KeyPairName","ParameterValue":"fleet-prod"}]`)
	writeTestFile(t, ws, "stack-outputs.json", `[{"OutputKey":"WebPublicIP","OutputValue":"198.51.100.55"}]`)

	rep, err := discovery.Discover(t.Context(), ws, discovery.DiscoverOptions{
		Provider:    "cloudformation",
		DefaultUser: "ec2-user",
	})
	if err != nil {
		t.Fatalf("Discover(cfn): %v", err)
	}
	if len(rep.Hosts) != 3 {
		t.Fatalf("len(Hosts) = %d, want 3: %+v", len(rep.Hosts), rep.Hosts)
	}

	byName := make(map[string]discovery.DiscoveredHost, len(rep.Hosts))
	for _, h := range rep.Hosts {
		byName[h.Name] = h
	}
	web, ok := byName["prod-web"]
	if !ok {
		t.Fatalf("missing resolved !Sub name prod-web in %+v", rep.Hosts)
	}
	if web.Address != "198.51.100.55" || web.Readiness != discovery.ReadinessProvisioned || web.Tags["key_name"] != "fleet-prod" {
		t.Fatalf("unexpected prod-web: %+v", web)
	}
	if _, ok := byName["WorkerASG"]; !ok {
		t.Fatalf("missing WorkerASG in %+v", rep.Hosts)
	}
	if _, ok := byName["worker-lt"]; !ok {
		t.Fatalf("missing worker-lt in %+v", rep.Hosts)
	}

	// JSON template + --live aws describe-stacks.
	writeTestFile(t, ws, "bastion.template.json", `{
  "AWSTemplateFormatVersion": "2010-09-09",
  "Resources": {
    "Bastion": {
      "Type": "AWS::EC2::Instance",
      "Properties": {"InstanceType": "t3.nano"}
    }
  },
  "Outputs": {
    "BastionIP": {"Value": {"Fn::GetAtt": ["Bastion", "PublicIp"]}}
  }
}`)
	fakeAWS := buildFakeProviderBinary(t, "aws")
	repLive, err := discovery.Discover(t.Context(), ws, discovery.DiscoverOptions{
		Provider:    "cloudformation",
		Live:        true,
		DefaultUser: "ec2-user",
		AWSBin:      fakeAWS,
	})
	if err != nil {
		t.Fatalf("Discover(cfn --live): %v", err)
	}
	var bastionLive bool
	for _, h := range repLive.Hosts {
		if h.Name == "Bastion" && h.Address == "203.0.113.200" && h.Readiness == discovery.ReadinessProvisioned {
			bastionLive = true
		}
	}
	if !bastionLive {
		t.Fatalf("Bastion did not receive live IP 203.0.113.200: %+v", repLive.Hosts)
	}
}

// TestDiscover_BoundsZeroIndexAndMalformedFiles verifies the zero-index disk
// invariant, skipped vendor/.git/.terraform/providers directories, maxWalkDepth,
// maxFileBytes, maxFilesScanned, malformed file warnings, and error paths.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestDiscover_BoundsZeroIndexAndMalformedFiles$' ./internal/infra/discovery
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestDiscover_BoundsZeroIndexAndMalformedFiles(t *testing.T) {
	t.Parallel()
	ws := t.TempDir()

	// Skipped directories must not be reported even when containing IaC files.
	writeTestFile(t, ws, ".git/hosts.ini", "[bad]\n1.1.1.1\n")
	writeTestFile(t, ws, "node_modules/main.tf", `resource "aws_instance" "ignored" {}`)
	writeTestFile(t, ws, "vendor/hosts.ini", "[bad]\n1.1.1.2\n")
	writeTestFile(t, ws, ".terraform/providers/registry.tf", `resource "aws_instance" "ignored" {}`)

	// Valid root file + malformed files across providers.
	writeTestFile(t, ws, "main.tf", `resource "null_resource" "ok" {}`)
	writeTestFile(t, ws, "broken.tf", `resource "aws_instance" "broken" { unclosed`)
	writeTestFile(t, ws, "terraform.tfstate", `{broken-json`)
	writeTestFile(t, ws, "nodes/broken.json", `{broken-json`)
	writeTestFile(t, ws, "hosts.ini", "[unclosed\n")
	writeTestFile(t, ws, "inventory.ini", "\"\" ansible_host=10.0.0.5\n")
	writeTestFile(t, ws, "hosts.yml", "all:\n  hosts:\n    \"\":\n      ansible_host: 10.0.0.6\n")
	writeTestFile(t, ws, "broken.template.yaml", "Resources: &anchor_not_allowed\n")

	// Depth > maxWalkDepth (8) must be skipped with a warning.
	writeTestFile(t, ws, "d1/d2/d3/d4/d5/d6/d7/d8/d9/deep.tf", `resource "aws_instance" "too_deep" {}`)

	// Oversized file (> 4 MiB) must be skipped with a warning.
	oversized := make([]byte, (4<<20)+16)
	for i := range oversized {
		oversized[i] = '#'
	}
	if err := os.WriteFile(filepath.Join(ws, "huge.tf"), oversized, 0o600); err != nil {
		t.Fatalf("write huge.tf: %v", err)
	}

	before := snapshotTree(t, ws)
	rep, err := discovery.Discover(t.Context(), ws, discovery.DiscoverOptions{})
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	after := snapshotTree(t, ws)

	if !slices.Equal(before, after) {
		t.Fatalf("zero-index invariant violated: workspace tree mutated (%v -> %v)", before, after)
	}
	if len(rep.Hosts) != 1 || rep.Hosts[0].Name != "null_resource.ok" {
		t.Fatalf("Hosts = %+v, want single null_resource.ok", rep.Hosts)
	}
	if len(rep.Warnings) < 5 {
		t.Fatalf("expected warnings for malformed/deep/oversized files, got %d: %v", len(rep.Warnings), rep.Warnings)
	}

	// Verify maxFilesScanned (2000) bounds huge workspaces cleanly.
	manyDir := t.TempDir()
	for i := range 2005 {
		writeTestFile(t, manyDir, fmt.Sprintf("f-%04d.txt", i), "noop")
	}
	repMany, err := discovery.Discover(t.Context(), manyDir, discovery.DiscoverOptions{})
	if err != nil {
		t.Fatalf("Discover(2005 files): %v", err)
	}
	if !slices.ContainsFunc(repMany.Warnings, func(w string) bool {
		return strings.Contains(w, "maxFilesScanned")
	}) {
		t.Fatalf("expected maxFilesScanned warning, got %v", repMany.Warnings)
	}

	// Invalid provider, empty root, cancelled context, and invalid key path fail closed.
	if _, err := discovery.Discover(t.Context(), ws, discovery.DiscoverOptions{Provider: "pulumi"}); !errors.Is(err, discovery.ErrUnsupportedProvider) {
		t.Errorf("unsupported provider = %v, want ErrUnsupportedProvider", err)
	}
	if _, err := discovery.Discover(t.Context(), "", discovery.DiscoverOptions{}); !errors.Is(err, discovery.ErrInvalidWorkspace) {
		t.Errorf("empty root = %v, want ErrInvalidWorkspace", err)
	}
	if _, err := discovery.Discover(t.Context(), ws, discovery.DiscoverOptions{KeyFile: "~other/id_ed25519"}); !errors.Is(err, security.ErrInvalidPath) {
		t.Errorf("~other key = %v, want ErrInvalidPath", err)
	}
	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := discovery.Discover(canceledCtx, ws, discovery.DiscoverOptions{}); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled ctx = %v, want context.Canceled", err)
	}
}

// TestDiscover_LiveMissingBinaryAndMinimalEnv verifies sequential missing-binary
// errors wrapping security.ErrMissingBinary across terraform, knife, and aws,
// non-zero live exit errors, and minimal env isolation stripping ambient secrets.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestDiscover_LiveMissingBinaryAndMinimalEnv$' ./internal/infra/discovery
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestDiscover_LiveMissingBinaryAndMinimalEnv(t *testing.T) {
	ws := t.TempDir()
	writeTestFile(t, ws, "main.tf", `resource "aws_instance" "web" {}`)
	writeTestFile(t, ws, "Policyfile.rb", "name 'web'\n")
	writeTestFile(t, ws, "template.yaml", "AWSTemplateFormatVersion: '2010-09-09'\nResources: {}\n")

	// Build test-double binaries before clearing PATH for missing-binary assertions.
	fakeFail := buildFakeProviderBinary(t, "terraform-fail")
	fakeProbe := buildFakeProviderBinary(t, "terraform")

	// Empty PATH guarantees missing binary error for every --live provider.
	t.Run("missing_binaries", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		for _, provider := range []string{"terraform", "chef", "cloudformation"} {
			_, err := discovery.Discover(t.Context(), ws, discovery.DiscoverOptions{
				Provider: provider,
				Live:     true,
			})
			if !errors.Is(err, security.ErrMissingBinary) {
				t.Errorf("Discover(%s, --live) with empty PATH = %v, want security.ErrMissingBinary", provider, err)
			}
		}
	})

	t.Setenv("FLEET_TEST_AMBIENT_SECRET", "top-secret-do-not-leak")
	if _, err := discovery.Discover(t.Context(), ws, discovery.DiscoverOptions{
		Provider:     "terraform",
		Live:         true,
		TerraformBin: fakeFail,
	}); !errors.Is(err, discovery.ErrLiveCommandFailed) {
		t.Fatalf("Discover(terraform-fail) = %v, want ErrLiveCommandFailed", err)
	}

	if _, err := discovery.Discover(t.Context(), ws, discovery.DiscoverOptions{
		Provider:     "terraform",
		Live:         true,
		TerraformBin: fakeProbe,
	}); err != nil {
		t.Fatalf("Discover(terraform probe with ambient secret) failed (possible env leak): %v", err)
	}
}

// FuzzAnsibleInventory exercises Discover against fuzzed Ansible INI and YAML
// inventory bytes, guaranteeing zero panics and valid port/name invariants on
// every returned host.
//
// # Parameters
//
//   - f: Fuzz handle provided by `go test -fuzz`.
//
// # Example
//
//	go test -run '^$' -fuzz '^FuzzAnsibleInventory$' -fuzztime=3s ./internal/infra/discovery
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func FuzzAnsibleInventory(f *testing.F) {
	seeds := []string{
		"[web]\nweb-01 ansible_host=10.0.0.1 ansible_user=deploy ansible_port=2222 ansible_ssh_common_args='-J bastion:22'\n",
		"[db:vars]\nansible_user=postgres\n[all:children]\nweb\n",
		"all:\n  hosts:\n    node-1:\n      ansible_host: 127.0.0.1\n      ansible_port: 2201\n",
		"[unclosed\n",
		`""`,
		"all:\n  hosts:\n    \"\":\n      ansible_host: 10.0.0.1\n",
		"hosts:\n\t- tab-indented\n",
		"",
	}
	for _, s := range seeds {
		f.Add([]byte(s), true)
		f.Add([]byte(s), false)
	}

	f.Fuzz(func(t *testing.T, raw []byte, asYAML bool) {
		if len(raw) > 16384 {
			return
		}
		ws := t.TempDir()
		name := "hosts.ini"
		if asYAML {
			name = "hosts.yml"
		}
		if err := os.WriteFile(filepath.Join(ws, name), raw, 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		rep, err := discovery.Discover(t.Context(), ws, discovery.DiscoverOptions{
			Provider: "ansible",
		})
		if err != nil {
			t.Fatalf("Discover(ansible) unexpected error: %v", err)
		}
		for _, h := range rep.Hosts {
			if h.Provider != "ansible" {
				t.Fatalf("unexpected provider %q", h.Provider)
			}
			if h.Name == "" {
				t.Fatalf("empty host Name: %+v", h)
			}
		}
	})
}

// ExampleDiscover demonstrates offline zero-index discovery against an Ansible
// inventory directory.
//
// # Parameters
//
// None. Executed by `go test`.
//
// # Example
//
//	go test -run '^ExampleDiscover$' ./internal/infra/discovery
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func ExampleDiscover() {
	ws, err := os.MkdirTemp("", "fleet-doc-example-*")
	if err != nil {
		return
	}
	defer func() { _ = os.RemoveAll(ws) }()

	inv := "[web]\nweb-01 ansible_host=10.0.1.10 ansible_user=fleetop ansible_ssh_private_key_file=/tmp/id_ed25519\n"
	if err := os.WriteFile(filepath.Join(ws, "hosts.ini"), []byte(inv), 0o600); err != nil {
		return
	}

	rep, err := discovery.Discover(context.Background(), ws, discovery.DiscoverOptions{Provider: "ansible"})
	if err != nil {
		return
	}
	fmt.Println(rep.Providers[0], rep.Hosts[0].Name, rep.Hosts[0].Readiness)
	// Output:
	// ansible web-01 ssh-ready
}

// ExampleWorkspaceReport_ToFleet demonstrates converting discovered reachable
// hosts into a validated inventory.Fleet.
//
// # Parameters
//
// None. Executed by `go test`.
//
// # Example
//
//	go test -run '^ExampleWorkspaceReport_ToFleet$' ./internal/infra/discovery
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func ExampleWorkspaceReport_ToFleet() {
	rep := discovery.WorkspaceReport{
		RootDir: "/tmp/example-fleet",
		Hosts: []discovery.DiscoveredHost{
			{
				Name:      "node-1",
				Address:   "127.0.0.1",
				Port:      2201,
				User:      "fleetop",
				Provider:  "ansible",
				Readiness: discovery.ReadinessSSHReady,
			},
			{
				Name:      "pending-node",
				Provider:  "terraform",
				Readiness: discovery.ReadinessDeclared,
			},
		},
	}
	fl, err := rep.ToFleet("fleetop", 22, "", "", "")
	if err != nil {
		return
	}
	fmt.Println(fl.Len(), fl.Hosts()[0].Endpoint().Address())
	// Output:
	// 1 127.0.0.1:2201
}

// writeTestFile writes relPath under root, creating parent directories as needed.
//
// # Parameters
//
//   - t: Testing handle marked with t.Helper().
//   - root: Base temporary workspace directory.
//   - relPath: Slash-separated path relative to root.
//   - content: File contents to write with mode 0600.
//
// # Returns
//
// None. Fails the test immediately on write error.
//
// # Example
//
//	writeTestFile(t, ws, "hosts.ini", "[web]\n10.0.0.1\n")
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/discovery_test.go:66 (direct call)
//   - internal/infra/discovery/discovery_test.go:118 (direct call)
//   - internal/infra/discovery/discovery_test.go:217 (direct call)
//   - internal/infra/discovery/discovery_test.go:218 (direct call)
//   - internal/infra/discovery/discovery_test.go:219 (direct call)
//   - internal/infra/discovery/discovery_test.go:220 (direct call)
//   - internal/infra/discovery/discovery_test.go:225 (direct call)
//   - internal/infra/discovery/discovery_test.go:321 (direct call)
//   - internal/infra/discovery/discovery_test.go:322 (direct call)
//   - internal/infra/discovery/discovery_test.go:336 (direct call)
//   - internal/infra/discovery/discovery_test.go:347 (direct call)
//   - internal/infra/discovery/discovery_test.go:348 (direct call)
//   - internal/infra/discovery/discovery_test.go:429 (direct call)
//   - internal/infra/discovery/discovery_test.go:467 (direct call)
//   - internal/infra/discovery/discovery_test.go:468 (direct call)
//   - internal/infra/discovery/discovery_test.go:469 (direct call)
//   - internal/infra/discovery/discovery_test.go:501 (direct call)
//   - internal/infra/discovery/discovery_test.go:558 (direct call)
//   - internal/infra/discovery/discovery_test.go:559 (direct call)
//   - internal/infra/discovery/discovery_test.go:560 (direct call)
//   - internal/infra/discovery/discovery_test.go:561 (direct call)
//   - internal/infra/discovery/discovery_test.go:564 (direct call)
//   - internal/infra/discovery/discovery_test.go:565 (direct call)
//   - internal/infra/discovery/discovery_test.go:566 (direct call)
//   - internal/infra/discovery/discovery_test.go:567 (direct call)
//   - internal/infra/discovery/discovery_test.go:568 (direct call)
//   - internal/infra/discovery/discovery_test.go:569 (direct call)
//   - internal/infra/discovery/discovery_test.go:570 (direct call)
//   - internal/infra/discovery/discovery_test.go:571 (direct call)
//   - internal/infra/discovery/discovery_test.go:574 (direct call)
//   - internal/infra/discovery/discovery_test.go:605 (direct call)
//   - internal/infra/discovery/discovery_test.go:655 (direct call)
//   - internal/infra/discovery/discovery_test.go:656 (direct call)
//   - internal/infra/discovery/discovery_test.go:657 (direct call)
//   - internal/infra/discovery/discovery_test.go:1068 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func writeTestFile(t *testing.T, root, relPath, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
		t.Fatalf("mkdir %q: %v", filepath.Dir(full), err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatalf("write %q: %v", full, err)
	}
}

// snapshotTree returns a sorted list of relative paths and sizes under root to
// verify Discover leaves zero index or cache files behind.
//
// # Parameters
//
//   - t: Testing handle marked with t.Helper().
//   - root: Directory root to inspect.
//
// # Returns
//
// Sorted slice of "relPath:size" entries.
//
// # Example
//
//	entries := snapshotTree(t, ws)
//	_ = entries
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/discovery_test.go:585 (direct call)
//   - internal/infra/discovery/discovery_test.go:590 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func snapshotTree(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		if d.IsDir() {
			out = append(out, "D:"+filepath.ToSlash(rel))
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		out = append(out, fmt.Sprintf("F:%s:%d", filepath.ToSlash(rel), info.Size()))
		return nil
	})
	if err != nil {
		t.Fatalf("snapshotTree: %v", err)
	}
	slices.Sort(out)
	return out
}

// buildFakeProviderBinary compiles a small cross-platform Go test-double
// executable in t.TempDir() emulating terraform, knife, aws, or failure modes.
//
// # Parameters
//
//   - t: Testing handle marked with t.Helper().
//   - mode: Binary behavior selector ("terraform", "terraform-fail", "knife", "aws").
//
// # Returns
//
// Absolute path to the compiled executable inside t.TempDir().
//
// # Example
//
//	bin := buildFakeProviderBinary(t, "terraform")
//	_ = bin
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/infra/discovery/discovery_test.go:162 (direct call)
//   - internal/infra/discovery/discovery_test.go:277 (direct call)
//   - internal/infra/discovery/discovery_test.go:513 (direct call)
//   - internal/infra/discovery/discovery_test.go:660 (direct call)
//   - internal/infra/discovery/discovery_test.go:661 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func buildFakeProviderBinary(t *testing.T, mode string) string {
	t.Helper()
	dir := t.TempDir()
	srcPath := filepath.Join(dir, "main.go")
	binName := mode
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(dir, binName)

	src := fmt.Sprintf(`package main

import (
	"fmt"
	"os"
)

func main() {
	if os.Getenv("FLEET_TEST_AMBIENT_SECRET") != "" {
		fmt.Fprintln(os.Stderr, "ambient secret leaked to child environment")
		os.Exit(99)
	}
	switch %q {
	case "terraform":
		fmt.Print(`+"`"+`{"live_hosts":{"value":["203.0.113.77"],"sensitive":false},"secret_hosts":{"value":["203.0.113.88"],"sensitive":true}}`+"`"+`)
	case "terraform-fail":
		fmt.Fprintln(os.Stderr, "simulated terraform failure")
		os.Exit(2)
	case "knife":
		fmt.Print(`+"`"+`[{"name":"app-01","ip":"10.20.0.99","chef_environment":"staging","run_list":["recipe[openssh::default]"]}]`+"`"+`)
	case "aws":
		fmt.Print(`+"`"+`{"Stacks":[{"StackName":"bastion-stack","Outputs":[{"OutputKey":"BastionIP","OutputValue":"203.0.113.200"}]}]}`+"`"+`)
	default:
		os.Exit(3)
	}
}
`, mode)

	if err := os.WriteFile(srcPath, []byte(src), 0o600); err != nil {
		t.Fatalf("write fake binary source: %v", err)
	}
	cmd := exec.CommandContext(t.Context(), "go", "build", "-o", binPath, srcPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("compile fake binary %q: %v\n%s", mode, err, string(out))
	}
	return binPath
}

// TestDiscover_SymlinkWorkspaceRoot verifies that Discover handles a symlinked
// workspace root directory consistently (discovering hosts in the resolved
// workspace rather than silently returning an empty WorkspaceReport).
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestDiscover_SymlinkWorkspaceRoot$' ./internal/infra/discovery
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestDiscover_SymlinkWorkspaceRoot(t *testing.T) {
	t.Parallel()
	realWS := t.TempDir()
	writeTestFile(t, realWS, "hosts.ini", "[web]\n10.0.0.1 ansible_user=fleetop\n")

	linkParent := t.TempDir()
	linkWS := filepath.Join(linkParent, "ws-link")
	if err := os.Symlink(realWS, linkWS); err != nil {
		t.Skipf("symlink unsupported in environment: %v", err)
	}

	rep, err := discovery.Discover(t.Context(), linkWS, discovery.DiscoverOptions{Provider: "ansible"})
	if err != nil {
		t.Fatalf("Discover(symlink root): %v", err)
	}
	if len(rep.Hosts) != 1 {
		t.Fatalf("Discover(symlink root %q) found %d hosts (warnings=%v), want 1", linkWS, len(rep.Hosts), rep.Warnings)
	}
}
