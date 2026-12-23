# `fleet` Architecture & Domain-Driven Design

`fleet` is built exclusively on the **Go 1.26.12 standard library** with zero external Go module dependencies (`go.mod` contains zero `require` directives). It follows **Domain-Driven Design (DDD)** bounded contexts and **Patterns of Enterprise Application Architecture (PEAA)** layering so domain invariants remain decoupled from CLI flag parsing, host binary transport, YAML/IaC formats, and presentation output.

## Bounded Context & Acyclic Package Map

```mermaid
flowchart LR
    CLI["cmd/fleet (Modular CLI)"]
    App["internal/app (Application Services)"]

    subgraph Core["Domain Layer"]
        Inv["internal/inventory\nFleet · Host · Endpoint · Username · JumpHost · Profile"]
        Sec["internal/security\nSecret · SecretProvider · CommandPolicy · HostKeyPolicy · ExpandHomePath"]
        Exec["internal/execution\nRun · CommandSpec · CopySpec · Dispatcher · CopyDispatcher"]
    end

    subgraph Adapters["Infrastructure, Discovery, & Foundation"]
        YAML["internal/strictyaml\nMinimal Stdlib Strict YAML Parser"]
        InvACL["internal/infra/inventory\nYAML · CSV · Terraform ACL"]
        Disc["internal/infra/discovery\nZero-Index Terraform · Chef · Ansible · CloudFormation"]
        SSH["internal/infra/ssh\nSystem-Binary ssh / sftp / ssh-keyscan / ProxyJump"]
        Rep["internal/reporting\nPretty · Table · JSON · JSONL · Trace · SVG"]
    end

    CLI --> App
    CLI --> Disc
    CLI --> Rep
    App --> Inv
    App --> Sec
    App --> Exec
    Inv --> Sec
    Inv --> YAML
    Sec --> YAML
    InvACL -. implements HostSource .-> Inv
    InvACL --> YAML
    InvACL --> Sec
    Disc --> Inv
    Disc --> Sec
    Disc --> YAML
    SSH -. implements RemoteExecutor & RemoteCopier .-> Exec
    SSH --> Inv
    SSH --> Sec
    Rep --> Exec
    Rep --> Inv
    Rep --> Disc
    Rep --> Sec
```

## Ubiquitous Language & Subdomains

| Package | Role | Key Types & Ports | Invariants & Design Guarantees |
| --- | --- | --- | --- |
| `internal/strictyaml` | Foundation | `Node`, `Kind`, `Options`, `Parse`, `ParseWithOptions`, `RejectUnknownKeys` | Stdlib-only strict YAML parser bounded to `4 MiB`, depth `32`, and `10,000` nodes; optional closed CFN tag allowlist (`AllowCFNTags`); fails closed on tabs, anchors, aliases, merge keys, multi-doc streams, and duplicate keys. |
| `internal/execution` | **Core Domain** | `Run`, `CommandSpec`, `CopySpec`, `Dispatcher`, `CopyDispatcher`, `DomainEvent`, `EventSink`, `OutputLineSink` | Ports: `RemoteExecutor`, `RemoteCopier`. Bounded worker pool, deterministic fleet-ordered results, `EventSink` never invoked under `Run.mu`, guaranteed goroutine join. |
| `internal/inventory` | Supporting | `Fleet`, `Host`, `Endpoint`, `Username`, `JumpHost`, `Profile`, `ProfileSummary` | Port: `HostSource`. Stateless `~/.ssh/.fleet.<name>` profiles (`0600` atomic write, live directory scan), strict slug/POSIX/endpoint validation, option-injection rejection. |
| `internal/security` | Security Policy | `Secret`, `CommandPolicy`, `HostKeyPolicy`, `ExpandHomePath`, `ErrMissingBinary`, `ErrInvalidPath` | Port: `SecretProvider`. Open-first `f.Stat()` `0600` checks, uniform `~/` expansion rejecting `~user/`, zero insecure host-key defaults, control-byte & regex policy guardrails. |
| `internal/infra/ssh` | Infrastructure Gateway | `Client`, `ClientConfig`, `HostKeyEntry`, `FetchHostKeys` | Offloads network transport to host `ssh`, `sftp`, and `ssh-keyscan` (plus `ProxyJump`) via `exec.CommandContext` + `buildMinimalEnv`, `SSH_ASKPASS` file-backed passphrases, SHA-256 readback verification on `CopyFile`. |
| `internal/infra/inventory` | Infrastructure ACL | `YAMLSource`, `CSVSource`, `TerraformSource` | Implements `inventory.HostSource`. Uses `strictyaml.RejectUnknownKeys` and minimal child environments for `terraform output`. |
| `internal/infra/discovery` | Zero-Index Discovery | `Discover`, `WorkspaceReport`, `DiscoveredHost`, `Readiness` | Pure stdlib offline scanners for Terraform, Chef, Ansible, and CloudFormation (`maxWalkDepth=8`, `maxFilesScanned=2000`, `4 MiB` cap) with optional `--live` CLI hooks (`terraform`, `knife`, `aws`) and zero disk caches. |
| `internal/app` | Application Service | `FleetService`, `ExecRequest`, `PingRequest`, `CopyRequest` | Thin use-case coordinators wiring ports without absorbing domain invariants. |
| `internal/reporting` | Read Model / Presentation | `RenderRunWithOptions`, `RenderCopyRunWithOptions`, `RenderFleetWithOptions`, `RenderWorkspaceReportWithOptions`, `FormatTraceLine`, `RenderVerificationSVG` | TTY-aware color output (`NO_COLOR`, `--no-color`), redacted `+ [stage target] detail` stderr traces, and XML-safe dark-slate SVG generation. |
| `internal/docrefs` & `cmd/docrefs` | Engineering Tooling | `Refresh`, `Check`, `Summary` | Pure stdlib two-phase AST/typechecker (`go/build`, `go/parser`, `go/token`, `go/types`, `go/importer`, `go/format`) maintaining `# Used By` GoDoc references. |
| `cmd/fleet` | Modular CLI | `init`, `trust`, `list`, `profiles`, `run`/`exec`, `ping`, `copy`, `terraform|chef|ansible|cloudformation list`, `version` | Inventory-first SSH host-key resolution, uniform `~/` expansion, mutually exclusive `--cmd`/`--script`, and `0600` JSONL `--audit-log`. |

## Concurrency & Transport Lifecycle

- **Bounded Worker Pool (`internal/execution/execution.go`):**
  - Workers are capped at `min(requested, MaxConcurrency, fleet.Len())` (default `min(8, max(1, GOMAXPROCS))`).
  - A single producer goroutine sends indexed host jobs over an unbuffered channel and is its sole closer (`defer close(jobs)`).
  - Worker goroutines enforce per-host timeouts, record immutable `HostResult` or `CopyResult` entries under `Run.mu` (never across I/O or callbacks), and emit `DomainEvent` values to `EventSink` immediately after releasing `Run.mu`.
  - Under `--fail-fast` or parent signal cancellation, `cancelRun()` aborts pending work, all goroutines join via `wg.Wait()`, and skipped hosts receive `HostStatusCancelled`.
- **System-Binary Subprocess Offload (`internal/infra/ssh/client.go`):**
  - `NewClient` validates `HostKeyPolicy` and resolves `ssh` via `exec.LookPath` (returning `security.ErrMissingBinary` if absent).
  - Every `ssh`, `sftp`, and `ssh-keyscan` invocation runs via `exec.CommandContext` with `cmd.WaitDelay = 2 * time.Second`, `cmd.Env = buildMinimalEnv(...)` (`PATH`, `HOME`, optional `LANG`/`LC_ALL`, optional `SSH_AUTH_SOCK`, and ephemeral askpass vars when needed), and `boundedBuffer` pipe caps (`1 MiB` default, `16 MiB` hard max) feeding optional mutex-guarded `OutputLineSink`.
  - When `Passphrase` is non-zero, `createAskpassArtifacts` writes the passphrase to a `0600` file inside a `0700` temp directory (`clear(passBytes)` immediately) and exports `FLEET_ASKPASS_FILE`, `SSH_ASKPASS`, `SSH_ASKPASS_REQUIRE=force`, and `DISPLAY=fleet:0` without ever interpolating secret bytes into shell commands or `argv`.
