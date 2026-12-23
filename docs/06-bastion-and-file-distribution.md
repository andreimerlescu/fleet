# Bastion `ProxyJump` & Verified File Distribution

`fleet` offloads SSH multiplexing/tunneling and SFTP file transfers to your host OpenSSH `ssh` and `sftp` binaries while preserving strict host-key checks on both the bastion hop and every private target.

## 1. Multi-Hop `ProxyJump` Bastions

Configure a bastion on a stateless profile, YAML inventory (`jump:`), Ansible inventory (`ansible_ssh_common_args`), or `--jump` flag:

```bash
fleet init private-app \
  --user fleetop \
  --key ~/.ssh/fleet_ed25519 \
  --known-hosts ~/.ssh/known_hosts \
  --jump jumpop@203.0.113.10:2222 \
  --hosts 10.0.1.10:22,10.0.1.11:22
```

### Trust Keys Through a Bastion

`fleet trust` connects through the bastion using an ephemeral `0600` OpenSSH config with strict bastion verification (`StrictHostKeyChecking=yes` against your `known_hosts`) and captures each private host's public key fingerprint:

```bash
fleet trust @private-app
```

Ensure the bastion's own host key is already in `known_hosts` (for example via `fleet trust --hosts jumpop@203.0.113.10:2222`) before trusting internal targets behind it.

### Execute Through the Bastion

```bash
fleet ping @private-app
fleet run @private-app "hostname -f"
```

You can also override or supply a bastion ad hoc on any command:

```bash
fleet run \
  --hosts 10.0.1.10,10.0.1.11 \
  --user fleetop \
  --key-file ~/.ssh/fleet_ed25519 \
  --known-hosts ~/.ssh/known_hosts \
  --jump jumpop@203.0.113.10:2222 \
  "uptime"
```

## 2. Concurrent SHA-256 Verified `fleet copy`

`fleet copy` distributes a local file across targets concurrently via the host `sftp` binary (`sftp -b -`), enforcing strict host keys and `ProxyJump` when configured:

```bash
fleet copy @private-app ./nginx.conf /etc/nginx/conf.d/app.conf --mode 0644
```

### Verification & Atomicity Protocol

For every target host, `fleet copy` performs a multi-step verified transfer:

1. **Local preflight:** Opens the local file, verifies via `f.Stat()` that it is a regular file within `--max-copy-bytes` (default `64 MiB`, hard ceiling `512 MiB`), and computes the local SHA-256 digest.
2. **Staged upload & chmod:** Uploads via `sftp` to `<remote-path>.fleet.<16hex>.tmp` and applies the validated octal `--mode` (`0000`–`0777`).
3. **Readback & constant-time SHA-256 verification:** Downloads the staged remote file into an ephemeral `0700` local verification directory (`0600` temp file) and compares byte size and SHA-256 digest using `subtle.ConstantTimeCompare`. Any mismatch removes the remote staging file and fails the host.
4. **Atomic rename:** Renames `<remote-path>.fleet.<16hex>.tmp` to `<remote-path>`. Temporary staging files are cleaned up on cancellation or failure.

### Useful Copy Flags

```bash
# Preview target validation without opening SFTP connections
fleet copy @private-app ./app.env /etc/app/app.env --mode 0600 --dry-run

# Stop scheduling remaining hosts on first transfer failure and emit JSON results
fleet copy @private-app ./release.tar.gz /opt/releases/release.tar.gz \
  --concurrency 4 \
  --fail-fast \
  --format json
```
