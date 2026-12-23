# Ansible Inventories

`fleet` parses Ansible `ansible.cfg`, INI inventories (`inventory`, `inventory.ini`, `hosts`, `hosts.ini`, `inventory/*.ini`), YAML inventories (`hosts.yml`, `hosts.yaml`, `inventory.yml`, `inventory.yaml`, `inventory/*.{yml,yaml}`), `group_vars/*`, and `host_vars/*` directly in Go standard library.

## 1. Discover Ansible Targets

```bash
fleet ansible list ./ansible-prod
```

Or scan a multi-provider repository automatically:

```bash
fleet list ./infra --format table
```

### Supported Ansible Attributes

`fleet` resolves host variables with group hierarchy propagation (`[group:children]` / YAML `children:`), `group_vars/`, and `host_vars/` precedence:

- `ansible_host` -> target address (falls back to inventory host alias)
- `ansible_user` / `ansible_ssh_user` / `ansible.cfg` `remote_user` -> SSH username
- `ansible_port` / `ansible_ssh_port` / `ansible.cfg` `remote_port` -> SSH TCP port
- `ansible_ssh_private_key_file` / `ansible.cfg` `private_key_file` -> private key path (`~/` expanded)
- `ansible_ssh_common_args` / `ansible_ssh_extra_args` -> `-J <jump>` or `-o ProxyJump=<jump>` automatically populates `JumpHost`
- `ansible_connection=local` -> reported as `declared` and excluded from remote SSH runs
- Non-`ansible_*` variables -> preserved as target tags for `--tag key=value` filtering

## 2. Trust & Run Ad-Hoc Commands

Verify host keys (including any `ProxyJump` bastions extracted from `ansible_ssh_common_args`):

```bash
fleet trust \
  --workspace ./ansible-prod \
  --provider ansible \
  --known-hosts ~/.ssh/known_hosts
```

Run concurrent commands scoped by Ansible group or variable tag:

```bash
fleet run \
  --workspace ./ansible-prod \
  --provider ansible \
  --group webservers \
  --tag tier=edge \
  --known-hosts ~/.ssh/known_hosts \
  "systemctl is-active nginx"
```

## 3. Pin an Inventory Subset as a Stateless Profile

If you repeatedly target a bastion-protected subset from an Ansible directory, save a stateless `~/.ssh/.fleet.web-edge` profile:

```bash
fleet init web-edge \
  --user deploy \
  --key ~/.ssh/prod_ed25519 \
  --known-hosts ~/.ssh/known_hosts \
  --jump bastion@203.0.113.10 \
  --hosts 10.20.1.10,10.20.1.11
```

Then operate without flags:

```bash
fleet run @web-edge "date -u"
```
