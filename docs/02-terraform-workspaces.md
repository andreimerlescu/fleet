# Terraform Workspaces

`fleet` discovers Terraform compute resources and outputs directly from your workspace files—without Terraform Go SDKs, plugins, or local cache files.

## 1. Inspect a Workspace Offline

Scan a Terraform directory (`*.tf` and `terraform.tfstate` / `.terraform/terraform.tfstate`):

```bash
fleet terraform list ./deploy/terraform/docker-cluster
```

For machine-readable output:

```bash
fleet terraform list ./infra/prod --format json
```

### Readiness States

| State | Meaning | Next Action |
| --- | --- | --- |
| `declared` | Compute block (`aws_instance`, `google_compute_instance`, `azurerm_linux_virtual_machine`, `digitalocean_droplet`, `hcloud_server`, `docker_container`, `null_resource`) found in `*.tf`, with no provisioned IP in state yet. | `run terraform apply, then run fleet trust` |
| `provisioned` | Endpoint found in `terraform.tfstate` or live outputs, missing user, key, or `known_hosts` metadata. | Configure SSH key / `known_hosts` and run `fleet trust` |
| `ssh-ready` | Endpoint, SSH user, key path, and `known_hosts` path are all resolved. | Target directly with `fleet run` or `fleet copy` |

## 2. Query Live Outputs (`--live`)

When state is stored remotely (S3, Terraform Cloud, GitLab HTTP backend) and no local `terraform.tfstate` is present, pass `--live` to invoke `terraform -chdir=<dir> output -json` using a minimal subprocess environment:

```bash
fleet terraform list ./infra/prod \
  --live \
  --user ubuntu \
  --key-file ~/.ssh/prod_ed25519 \
  --known-hosts ~/.ssh/known_hosts
```

If `terraform` is not installed in `PATH`, `fleet` fails cleanly with a missing-runtime-binary error.

## 3. Post-Apply Workflow (`trust` then `run`)

Once `terraform apply` completes, trust host keys and execute commands directly against the workspace:

```bash
fleet trust \
  --workspace ./infra/prod \
  --provider terraform \
  --user ubuntu \
  --key-file ~/.ssh/prod_ed25519 \
  --known-hosts ~/.ssh/known_hosts

fleet run \
  --workspace ./infra/prod \
  --provider terraform \
  --user ubuntu \
  --key-file ~/.ssh/prod_ed25519 \
  --known-hosts ~/.ssh/known_hosts \
  "uname -a"
```

### Using Terraform Outputs Directly (`--tf-dir`)

When your module exports a specific output variable (`public_ips` list or `public_ip` string), `--tf-dir` queries `terraform output -json <var>` directly (or reads GitLab HTTP state via `--gitlab-api`, `--gitlab-project-id`, `--gitlab-user`, and `--gitlab-token-file` / `FLEET_GITLAB_TOKEN`):

```bash
fleet run \
  --tf-dir ./deploy/terraform/docker-cluster \
  --tf-var public_ips \
  --user ubuntu \
  --key-file ~/.ssh/prod_ed25519 \
  --known-hosts ~/.ssh/known_hosts \
  "uptime"
```
