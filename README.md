# `fleet`

**Concurrent SSH execution, host-key verification, SHA-256 file distribution, and zero-index IaC host discovery in a zero-dependency Go CLI that offloads transport to your host OpenSSH.**

---

## Why `fleet`?

- **Zero external Go dependencies:** Built solely on the Go 1.26.12 standard library. Network SSH/SFTP operations offload directly to your host `ssh`, `sftp`, and `ssh-keyscan` binaries via minimal, isolated subprocess environments.
- **Stateless `~/.ssh/.fleet.<name>` profiles:** No daemon, database, or cache files—profiles are plain `0600` YAML files in `~/.ssh`, and `fleet profiles` scans them live.
- **Fail-closed security posture:** Mandatory strict host-key checking (`known_hosts` or `SHA256:...` pinning), `0600` private-key validation, non-interpolated `SSH_ASKPASS` passphrases, strict command policies (`--policy`), and SHA-256 readback verification on `fleet copy`.
- **Zero-index IaC discovery:** Inspect Terraform, Chef, Ansible, and CloudFormation repositories offline (or with `--live` provider hooks) to see which hosts are `declared`, `provisioned`, `ssh-ready`, or `bootstrap-required`.

---

## Quickstart

```bash
fleet init perforce --user ops --key ~/.ssh/ops_ed25519 --hosts 10.0.1.10,10.0.1.11
fleet trust @perforce
fleet run @perforce "date -u"
```

---

## Examples

### Zero-Index IaC Discovery

Scan any infrastructure directory automatically, or target a specific provider:

```bash
fleet list ./infra
fleet terraform list ./infra/tf --live
fleet chef list ./chef-repo
fleet ansible list ./ansible-prod
fleet cloudformation list ./stacks/web --format table
```

### Bastion `ProxyJump` & SHA-256 Verified `fleet copy`

```bash
# Run through a ProxyJump bastion with redacted stderr transport tracing
fleet run @perforce --jump jump@203.0.113.10:2222 --verbose "uname -a"

# Distribute a config file concurrently over SFTP with readback SHA-256 verification
fleet copy @perforce ./app.conf /etc/app/app.conf --mode 0640
```

### Policy Guardrails, Scripts, & JSONL Audit Logs

```bash
fleet run @perforce \
  --policy deploy/policy.example.yaml \
  --audit-log ~/.local/state/fleet-audit.jsonl \
  --format json \
  --script ./checks/audit.sh
```

---

## Installation

### Homebrew (macOS / Linux)

```bash
brew tap andreimerlescu/tap
brew install --cask fleet
fleet version
```

### Go Install (Go 1.26.12+)

```bash
go install github.com/andreimerlescu/fleet/cmd/fleet@latest
```

### Build from Source

```bash
git clone https://github.com/andreimerlescu/fleet.git
cd fleet
make build
./bin/fleet version
```

Requires host OpenSSH (`ssh`, `sftp`, `ssh-keyscan`) in `PATH`. Optional `--live` discovery invokes `terraform`, `knife`, or `aws` when installed.

---

## Documentation

| Guide | Topic |
| --- | --- |
| [01 — Profiles & Host-Key Trust](docs/01-profiles-and-trust.md) | Stateless `~/.ssh/.fleet.<name>` profiles, `fleet init`, `fleet trust`, `--pin` |
| [02 — Terraform Workspaces](docs/02-terraform-workspaces.md) | Offline `.tf`/`tfstate` discovery, `--live` outputs, post-apply workflow |
| [03 — Chef Workspaces](docs/03-chef-workspaces.md) | `Policyfile.rb`/`nodes/*.json` parsing, `bootstrap-required`, `knife status` |
| [04 — Ansible Inventories](docs/04-ansible-inventories.md) | INI/YAML inventories, `group_vars`/`host_vars`, `ProxyJump` extraction |
| [05 — CloudFormation Stacks](docs/05-cloudformation-stacks.md) | `!Ref`/`!GetAtt`/`!Sub` templates, stack outputs, readiness progression |
| [06 — Bastions & File Distribution](docs/06-bastion-and-file-distribution.md) | Multi-hop `ProxyJump` tunneling and SHA-256 verified concurrent `fleet copy` |
| [07 — Compliance & Audit](docs/07-compliance-and-audit.md) | Fleet checks, `--script`, `--policy`, `--verbose` tracing, JSONL `--audit-log` |
| [Architecture & DDD](docs/architecture.md) | Bounded contexts, concurrency ownership, system-binary offload |
| [Security Posture](docs/security.md) | Threat model, `strictyaml` bounds, dual-profile container isolation |

---

## Verification

`fleet` is verified with `-race` unit tests, shuffled repeat runs, benchmarks, fuzz targets (`strictyaml`, profiles, endpoints, command policies, CSV, Ansible inventories, SVG rendering), `cmd/docrefs` GoDoc verification, `govulncheck`, and a hardened dual-profile Docker Compose E2E suite.

```bash
make vet test-race test-shuffle test-bench test-fuzz docrefs-check
make test-e2e
```

![Fleet Verification & E2E Benchmark Report](docs/fleet-verification.svg)

---

## License

Apache 2.0 — see [LICENSE](LICENSE).
