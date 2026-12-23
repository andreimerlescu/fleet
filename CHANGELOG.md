# Changelog

All notable changes to `fleet` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.0.1] - 2026-12-18

### Added

- Renamed application and Go module to `fleet` (`github.com/andreimerlescu/fleet`).
- Domain-Driven Design architecture under `internal/` (`inventory`, `security`, `execution`, `app`, `reporting`, `docrefs`, `infra/inventory`, `infra/ssh`).
- Native Go SSH client (`golang.org/x/crypto/ssh`) with strict `known_hosts` enforcement, `0600` private-key validation, `ssh-agent` support, bounded stdout/stderr capture, and deterministic context cancellation.
- Subcommand CLI (`cmd/fleet`): `exec`, `ping`, `inventory`, and `version` with declarative YAML fleet inventories, inline `--hosts` CSV (`host:port` / `user@host:port`), and hardened Terraform output targeting.
- High-security secret handling: redacting `Secret` value object, `0600`-checked credential file loading, env/stdin fallback, and zero CLI-argument secret flags.
- Deterministic SVG verification infographic generator (`cmd/fleet-report`) writing `docs/fleet-verification.svg`.
- Typed-AST Go documentation reference updater and verifier (`cmd/docrefs`) for `# Used By` contracts.
- Hardened Docker E2E smoke test suite (`tests/e2e.Dockerfile`, `tests/docker-compose.yml`) validating fleet scales of 1, 2, 3, 5, and 8 minimal-capability SSH containers with allowlisted `sudo date`/`sudo ls` and denied `sudo id`.
- Manual `workflow_dispatch` GitHub Actions workflows for cross-OS/binary testing and GoReleaser Homebrew distribution to `andreimerlescu/homebrew-tap`.

### Removed

- Legacy `esb.sh`, `lib/*.sh`, tracked `bin/exec-multi-remote-ssh-bash-cmd`, `cmd/command`, and `cmd/data`.
