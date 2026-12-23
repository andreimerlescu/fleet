# CloudFormation Stacks

`fleet` inspects CloudFormation YAML and JSON templates (`*.template`, `template.{yaml,yml,json}`, `cloudformation/*`, `cfn/*`) alongside local `parameters.json` / `stack-outputs.json` sidecars and optional live AWS CloudFormation stack queries.

## 1. Parse Templates with Intrinsic Tags Offline

`internal/strictyaml` supports CloudFormation short intrinsic tags (`!Ref`, `!GetAtt`, `!Sub`, `!Base64`, `!Join`, `!If`, `!Select`, `!ImportValue`, `!FindInMap`, `!And`, `!Or`, `!Not`, `!Equals`, `!Condition`, `!Split`, `!Transform`, `!Cidr`) when reading CloudFormation YAML templates:

```bash
fleet cloudformation list ./stacks/web
```

`fleet` inspects `AWS::EC2::Instance`, `AWS::AutoScaling::AutoScalingGroup`, and `AWS::EC2::LaunchTemplate` resources, resolves parameter defaults and `parameters.json` overrides, and maps `Outputs` referencing `!GetAtt <Instance>.PublicIp` / `PrivateIp` / `PublicDnsName` when `stack-outputs.json` or `--live` outputs are available.

## 2. Query Live Stack Outputs (`--live`)

Pass `--live` to invoke `aws cloudformation describe-stacks --output json` via a minimal subprocess environment (`AWS_PAGER=`):

```bash
fleet cloudformation list ./stacks/web \
  --live \
  --user ec2-user \
  --key-file ~/.ssh/aws_ed25519 \
  --known-hosts ~/.ssh/known_hosts
```

- Requires the host `aws` CLI binary in `PATH` with ambient AWS credentials/profile configured outside `fleet`.
- If `aws` is missing from `PATH`, `fleet` fails cleanly with a missing-runtime-binary error.

## 3. Readiness Progression

| State | Meaning | Next Action |
| --- | --- | --- |
| `declared` | Compute resource declared in template with no deployed IP/endpoint output yet. | `deploy CloudFormation stack, then run fleet trust` |
| `provisioned` | Stack output or sidecar provided an IP/DNS target; SSH key or `known_hosts` still needed. | Supply `--key-file` / `--known-hosts` and run `fleet trust` |
| `ssh-ready` | Endpoint, SSH user, key path, and `known_hosts` path resolved. | Run `fleet ping` / `fleet run` |

Once stack outputs resolve to `provisioned` or `ssh-ready`, trust and query hosts directly:

```bash
fleet trust \
  --workspace ./stacks/web \
  --provider cloudformation \
  --user ec2-user \
  --key-file ~/.ssh/aws_ed25519 \
  --known-hosts ~/.ssh/known_hosts

fleet run \
  --workspace ./stacks/web \
  --provider cloudformation \
  --user ec2-user \
  --key-file ~/.ssh/aws_ed25519 \
  --known-hosts ~/.ssh/known_hosts \
  "cloud-init status"
```
