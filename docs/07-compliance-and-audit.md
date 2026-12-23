# Compliance Checks, Policy Guardrails, Tracing, & Audit Logs

`fleet` is built for auditable, policy-controlled fleet operations across production hosts.

## 1. Fleet-Wide Compliance Checks

Run deterministic checks across a profile, YAML fleet, or IaC workspace:

```bash
fleet run @prod --format table "date -u"
```

### Run a Local Compliance Script (`--script`)

When a check requires multi-line shell logic, pass `--script <file>` (mutually exclusive with `--cmd` and trailing command arguments):

```bash
fleet run @prod --script ./checks/cis-ssh-audit.sh --format json
```

- Scripts are opened via regular-file `f.Stat()` validation and capped at `16 KiB`.
- Script contents are evaluated against `CommandPolicy` before any SSH connection opens.

## 2. Enforce Command Policies (`--policy`)

Constrain allowed or denied commands using a strict YAML policy file ([`deploy/policy.example.yaml`](../deploy/policy.example.yaml)):

```yaml
allow_patterns:
  - '^sudo (date|ls)(\s|$)'
  - '^date -u$'
  - '^systemctl is-active '

deny_patterns:
  - 'rm\s+-rf\s+/'
  - 'curl\s+.*\|\s*(sh|bash)'
```

Apply the policy on `run`/`exec`:

```bash
fleet run @prod --policy deploy/policy.example.yaml "date -u"
```

- **Deny overrides allow:** Any match against `deny_patterns` rejects execution before SSH connects.
- **Fail-closed parsing:** Unknown YAML keys, duplicate keys, or invalid regexes fail closed with exit code `2`.

## 3. Stream Output & Trace Execution (`--stream`, `--verbose`)

Stream host lines as they arrive (with secret values redacted):

```bash
fleet run @prod --stream "uname -sr && date -u"
```

Inspect step-by-step transport diagnostics on `stderr` with `--verbose` (or `--debug`). Trace lines use `+ [stage target] detail` format and automatically redact any passphrase or token secrets:

```bash
fleet run @prod --verbose "date -u"
```

Disable ANSI color on TTYs with `--no-color` or `NO_COLOR=1`.

## 4. Write Tamper-Evident JSONL Audit Logs (`--audit-log`)

Record structured `DomainEvent` records (`run_started`, `host_completed`, `run_finished`) to a `0600` regular JSONL file during `run`, `ping`, or `copy`:

```bash
fleet run @prod \
  --policy deploy/policy.example.yaml \
  --audit-log ~/.local/state/fleet-audit.jsonl \
  --format json \
  "date -u"
```

- Symlinks and non-regular files are rejected via `os.Lstat` + `f.Stat()`/`os.SameFile`.
- Audit records contain `kind`, `run_id`, `occurred_at`, `host_id`, `host_status`, and `run_status`—never raw secrets or passphrases.
- Buffered writes are explicitly flushed (`Flush`), synced (`Sync`), and closed (`Close`), surfacing any I/O failure cleanly.
