# `fleet` Security Posture & Threat Model

`fleet` is engineered with a fail-closed security posture across supply chain, local operator files, child process execution, and remote SSH/SFTP targets.

## Supply Chain & Runtime Offload Architecture

- **Zero external Go dependencies:** `go.mod` targets `go 1.26.12` with zero `require` directives. No third-party SSH, YAML, SFTP, AST, or cloud SDK packages are compiled into `fleet`.
- **System-binary offload:** Network SSH/SFTP operations offload to audited host OpenSSH binaries (`ssh`, `sftp`, `ssh-keyscan`), and optional `--live` IaC discovery queries offload to `terraform`, `knife`, and `aws`. Missing binaries are resolved via `exec.LookPath` and fail cleanly with `security.ErrMissingBinary`.
- **Isolated subprocess environment (`buildMinimalEnv`):** Subprocesses never inherit ambient credentials or arbitrary environment variables. Only `PATH`, `HOME`, optional `LANG`/`LC_ALL`, `SSH_AUTH_SOCK` (only when `--use-agent` is enabled), ephemeral `SSH_ASKPASS` paths (when key passphrase is set), and explicitly scoped IaC variables (`TF_IN_AUTOMATION=1`, `TF_HTTP_*`, or `AWS_PAGER=`) are passed.

## Trust Boundaries & Controls

| Boundary | Threat | Enforced Control |
| --- | --- | --- |
| **SSH Server Identity** | MITM / spoofed target or bastion | Strict OpenSSH verification (`-o StrictHostKeyChecking=yes`, `-o GlobalKnownHostsFile=/dev/null`). Supports `HostKeyModeStrict` (`known_hosts`) and `HostKeyModePinned` (`SHA256:...` verified via `subtle.ConstantTimeCompare` and ephemeral `0600` `known_hosts` for both bastion and target). `fleet trust` rejects conflicting keys without modifying `known_hosts`. |
| **SSH Private Keys & Passphrases** | World-readable keys, TOCTOU swaps, `argv`/`ps`/trace leakage | Open-first `os.Open` + `f.Stat()` validation requiring a regular file (`<= 64 KiB`) and Unix mode `0600` or stricter, followed immediately by `clear(raw)`. Passphrases enter via `0600` files, env, or stdin into redacting `security.Secret`, and are delivered to `ssh`/`sftp` via a `0600` `FLEET_ASKPASS_FILE` + `SSH_ASKPASS_REQUIRE=force` (never interpolated into shell scripts or CLI args). |
| **SFTP File Distribution (`fleet copy`)** | Partial writes, silent corruption, mode drift, path/control injection | `NewCopySpec` rejects NUL/CR/LF/control bytes in both local and remote paths and validates octal modes (`0000`–`0777`) and size caps (`64 MiB` default, `512 MiB` max). Transfers upload to `<remote>.fleet.<16hex>.tmp`, `chmod`, read back to an ephemeral `0700`/`0600` temp file, compare size and SHA-256 via `subtle.ConstantTimeCompare`, and atomically rename. |
| **YAML & IaC Inputs** | Billion-laughs / anchor expansion, tab ambiguity, unknown/secret keys, symlink traversal | `internal/strictyaml` caps payloads at `4 MiB`, depth at `32`, and AST nodes at `10,000`, and rejects tabs in leading indentation, anchors, aliases, merge keys, complex keys, multi-doc streams, duplicate keys, and unapproved tags (`RejectUnknownKeys`). `internal/infra/discovery` enforces depth (`8`), file count (`2000`), and `4 MiB` `io.LimitReader` bounds with zero on-disk cache/index files. |
| **Filesystem Paths & Profiles** | `~other` expansion tricks, path traversal, symlink overwrites | `security.ExpandHomePath` rejects NUL bytes and `~user/` syntax. Profile names match `^[a-z0-9][a-z0-9._-]{0,63}$` and write atomically at `0600` inside `0700` `~/.ssh`. `--audit-log` verifies `os.Lstat` + `f.Stat()`/`os.SameFile` on a `0600` regular file and checks `Flush`, `Sync`, and `Close`. |
| **Remote Command Payload & Output** | Control-char spoofing, policy bypass, noisy output OOM | `CommandPolicy.Evaluate` rejects empty commands, `> 16 KiB` payloads (`--script` capped at `16 KiB` on regular files), NUL/CR/ESC bytes, and enforces YAML `allow_patterns` / `deny_patterns` (deny wins). `boundedBuffer` caps per-host stdout/stderr (`1 MiB` default, `16 MiB` max). |
| **Logs, Traces & Structured Outputs** | Secret disclosure in `%+v`, JSON, `--verbose`, or `--audit-log` | `security.Secret` redacts to `[REDACTED]` in `String`, `GoString`, `Format`, `MarshalJSON`, `MarshalText`, and `LogValue`. `FormatTraceLine`, `--stream`, and `--verbose` scrub dynamic secrets and normalize control bytes. |

## Hardened Dual-Profile Docker E2E Verification

The Docker Compose E2E suite (`tests/e2e.Dockerfile`, `tests/docker-compose.yml`, `tests/scripts/run-e2e.sh`) exercises real OpenSSH/SFTP traffic against digest-pinned `alpine:3.21` containers across two security profiles:

- **Profile A (Minimal-Capability Target & Bastion):** Non-root `fleetop` user with `cap_drop: ["ALL"]`, zero `DAC_OVERRIDE` and zero `CHOWN`, `read_only: true`, bounded `tmpfs` mounts, loopback-only ports, and tightly scoped `NOPASSWD` sudoers permitting only `/bin/date` and `/bin/ls` while denying `sudo id`. Covers `ProxyJump` bastion tunneling, `fleet copy` + SHA-256 verification, `--script`, `--audit-log` JSONL, `@profile` execution, and tampered `known_hosts` rejection.
- **Profile B (`fleet-zerocap` Zero-Capability Kernel Lockout):** Runs directly as `USER fleetop` with `cap_drop: ["ALL"]`, zero `cap_add`, `security_opt: ["no-new-privileges:true"]`, `read_only: true`, and unprivileged `sshd` on port `2222`. Verifies unprivileged SSH commands and `fleet copy` succeed while `sudo` fails at the kernel level.
- **Out-of-band key verification & clean teardown:** Host public keys are read directly from container key files via `docker compose exec -T` rather than blind scanning, and a mandatory `EXIT` trap guarantees full container/network teardown.
