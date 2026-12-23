# Stateless Profiles & Host-Key Trust

`fleet` stores host profiles as ultra-lean YAML files under `~/.ssh/.fleet.<name>` with `0600` file permissions. There is no background daemon, SQLite cache, or hidden index file—`fleet profiles` scans `~/.ssh` live on every invocation.

## 1. Create a Profile (`fleet init`)

Create `~/.ssh/.fleet.prod` with default user, key path, `known_hosts` path, and targets:

```bash
fleet init prod \
  --user fleetop \
  --port 22 \
  --key ~/.ssh/fleet_ed25519 \
  --known-hosts ~/.ssh/known_hosts \
  --hosts 192.0.2.11,192.0.2.12,192.0.2.13:2222 \
  --groups app,canary \
  --tags env=prod,region=us-east-1
```

Resulting `~/.ssh/.fleet.prod` (`0600`, zero comments):

```yaml
user: fleetop
port: 22
key: ~/.ssh/fleet_ed25519
known_hosts: ~/.ssh/known_hosts
groups:
  - app
  - canary
tags:
  env: prod
  region: us-east-1
hosts:
  - 192.0.2.11
  - 192.0.2.12
  - 192.0.2.13:2222
```

### Profile Rules

- **Allowed profile slugs:** `^[a-z0-9][a-z0-9._-]{0,63}$` (path separators, `..`, and leading dots are rejected).
- **Atomic writes:** `fleet init` writes to a temporary file inside `~/.ssh` (`0700`), calls `Chmod(0600)` and `Sync()`, and renames atomically. Use `--force` to overwrite an existing profile.
- **Per-host overrides:** Individual entries in `--hosts` accept `[user@]host[:port]`, including IPv6 bracket notation such as `fleetop@[::1]:2222`.
- **Inspect profiles live:**

```bash
fleet profiles
fleet profiles --format json
fleet list @prod --format table
```

## 2. Verify & Record Host Keys (`fleet trust`)

`fleet` enforces strict OpenSSH host-key verification (`StrictHostKeyChecking=yes`) and never disables host-key checking. Before running commands against new hosts, inspect and record their public keys:

```bash
fleet trust @prod
```

`fleet trust` uses the host `ssh-keyscan` binary (or `ssh` through `--jump` when a bastion is configured), prints normalized hosts and `SHA256:...` fingerprints, and prompts for interactive confirmation before modifying `known_hosts`.

### Non-Interactive & Pin-Verified Trust

When provisioning hosts from out-of-band metadata (such as a cloud serial console or build output), require an exact fingerprint match with `--pin`:

```bash
fleet trust @prod \
  --pin sha256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU \
  --yes
```

- **Conflicting keys fail closed:** If `known_hosts` already contains a different public key for the same normalized host (`host` for port 22, `[host]:port` for non-22) and key type, `fleet trust` aborts without modifying `known_hosts`.
- **Existing entries preserved:** Comments, blank lines, hashed `|1|...` entries, `@revoked`, and `@cert-authority` lines are preserved verbatim.
- **JSON automation output:**

```bash
fleet trust @prod --yes --format json
```

## 3. Verify Connectivity (`fleet ping`)

Confirm SSH authentication and strict `known_hosts` matching across the profile:

```bash
fleet ping @prod
```

`fleet` resolves target inventory before configuring SSH host-key fallback: if every host in `@prod` (or an inventory file) already carries `known_hosts`, `~/.ssh/known_hosts` is not required to exist unless `--known-hosts` is omitted on hosts lacking a `known_hosts` setting.
