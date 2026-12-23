# Chef Workspaces

`fleet` scans Chef repositories directly in pure Go—inspecting `Policyfile.rb`, `Berksfile`, `metadata.rb`, `knife.rb`, `nodes/*.json`, `roles/*.json`, `environments/*.json`, and `cookbooks/*/recipes/*.rb`—with zero Ruby or Chef SDK dependencies.

## 1. Inspect a Chef Repository Offline

```bash
fleet chef list ./chef-repo
```

For structured output with readiness states and next actions:

```bash
fleet chef list ./chef-repo --format table
fleet chef list ./chef-repo --format json
```

### Readiness States & Bootstrap Lifecycle

| State | Trigger | Next Action |
| --- | --- | --- |
| `bootstrap-required` | Workspace or node `run_list` references an SSH cookbook/recipe (`openssh`, `sshd`, `ssh_hardening`, `ssh`) without an active endpoint, or Chef declarations exist before any node JSON is converged. | `converge Chef to install/configure sshd, then run fleet trust` |
| `declared` | Chef workspace metadata exists without converged node endpoints. | `bootstrap Chef node and converge, then run fleet trust` |
| `provisioned` | `nodes/*.json` or `knife status` contains an IP/FQDN, awaiting SSH key or `known_hosts`. | Run `fleet trust` and supply `--key-file` / `--known-hosts` |
| `ssh-ready` | Converged node endpoint, user, key path, and `known_hosts` path are present. | Target with `fleet ping` / `fleet run` |

## 2. Query Live Chef Server State (`--live`)

Pass `--live` to run `knife status --format json` inside the workspace (or `.chef/knife.rb` parent directory) using a minimal environment:

```bash
fleet chef list ./chef-repo \
  --live \
  --user chefop \
  --key-file ~/.ssh/chef_ed25519 \
  --known-hosts ~/.ssh/known_hosts
```

If `knife` is not installed in `PATH`, `fleet` returns a clear missing-binary error rather than falling back silently.

## 3. Bootstrap, Trust, & Operate

1. Check workspace readiness before bootstrapping:

```bash
fleet chef list ./chef-repo
```

2. After Chef convergence completes and `sshd` is running on the target nodes, verify and record host keys:

```bash
fleet trust \
  --workspace ./chef-repo \
  --provider chef \
  --user chefop \
  --key-file ~/.ssh/chef_ed25519 \
  --known-hosts ~/.ssh/known_hosts
```

3. Run ad-hoc verification or maintenance commands across all converged nodes (filtered by Chef environment via `--group` or `--tag chef_environment=<env>`):

```bash
fleet run \
  --workspace ./chef-repo \
  --provider chef \
  --group production \
  --user chefop \
  --key-file ~/.ssh/chef_ed25519 \
  --known-hosts ~/.ssh/known_hosts \
  "chef-client --version"
```
