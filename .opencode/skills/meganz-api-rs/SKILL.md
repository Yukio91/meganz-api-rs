---
name: meganz-api-rs
description: Project conventions for meganz-api-rs, the async Rust MEGA cloud storage API client: module architecture, MEGA crypto formats, wire protocol, loopback-mock testing, secret handling, board-first workflow and quality gate. Load before writing, reviewing or refactoring any meganz-api-rs code, tests, docs or board tasks.
---

# meganz-api-rs project skill

`meganz-api-rs` is a standalone, asynchronous Rust client library for the MEGA
cloud storage API. Its behavior follows the MIT-licensed C# `MegaApiClient`
(attribution in `LICENSE`) while exposing an idiomatic Rust API. `AGENTS.md`
stays binding in full while this skill is loaded.

## Non-negotiables

- Never commit, log, print or put in error messages passwords, password
  hashes, MFA codes/secrets, session ids, master/node/share keys, decrypted
  node attributes, file contents or private links with keys. Tests use
  synthetic values only.
- Crypto and wire formats are compatibility contracts. Do not change key
  derivation, chunk layout, MAC/MetaMac, attribute encoding, `^!keys` layout
  or JSON field names without a decision record and golden-vector tests.
- Library code (`src/` outside `#[cfg(test)]` modules) forbids `unsafe`,
  `unwrap`, `expect`, `panic!`, `todo!`, `unimplemented!`, `unreachable!` and
  stdout/stderr printing. Return typed errors; log through `tracing` with
  secrets redacted.
- Every public I/O method takes a `CancellationToken`, propagates it down and
  returns promptly on cancel. No blocking calls in async tasks, no
  fire-and-forget tasks, bounded retries, timeouts and buffers. CPU-heavy
  work such as hashcash mining runs on the blocking pool.
- Public secret-bearing types redact `Debug` output and zeroize secrets where
  owned. Error messages never include URLs with session ids or raw response
  bodies.
- Tests are deterministic and offline: loopback mocks only, no live MEGA
  endpoints, accounts or production databases.
- Slice before work; one board task per branch/worktree; run the gate and
  wait for `GATE PASSED`; never merge or push from a developer task.
- Protect the main context: do not read large files whole; locate material
  with search (`Select-String`/ripgrep) and read only targeted excerpts. Split
  broad research, fixture inventories and self-contained drafts into
  subagents so bulky tool output stays in child sessions and only concise
  summaries return to the main session. Keep integration, verification and
  commits in the main session (see `references/workflow.md`).
- Delegate Rust code writing to the local `ollama/rust-coder:latest` worker;
  cloud or default subagents need explicit operator approval. A local worker
  writes code only (code, patch or diff as text): the main model applies it,
  runs tools, tests, gate and commits. Text or tool-call JSON is normal
  output, not missing tool support; retry the same local model up to five
  failed code attempts before fallback (see `references/workflow.md`).

## Architecture

Single crate at the repository root; modules depend downward only:

| Module | Responsibility | State |
|---|---|---|
| `error`, `options`, `util` | Contract surfaces: typed errors and API codes, client options/defaults, base64/MPI helpers | exists |
| `crypto/` | Pure MEGA cryptography (no I/O, no HTTP): AES helpers, attributes, file cipher, fingerprints, `^!keys`, password derivation, RSA | exists |
| `protocol/` | JSON request/response DTOs and envelope codecs; no transport state | planned (M1+) |
| `transport/` | HTTP API transport, query/session parameters, retries, hashcash, streaming GET/POST | planned (M1+) |
| `model/` | Public domain types (`Node`, `AccountInfo`, `SessionInfo`, `AuthInfos`, `LogonSessionToken`, `PublicLink`, ...) with redacted secrets | planned (M2-M4) |
| `client/` | Stateful `MegaClient` facade: session, node tree, CRUD, links, upload/download orchestration | planned (M2-M5) |

Dependency direction: `error`/`options`/`util` <- `crypto`; `protocol` -> `crypto`/`util`;
`transport` -> `protocol`/`error`/`options`; `model` -> `crypto`; `client` -> all.
Nothing below `client` performs network I/O on its own except `transport`.
No SQLite, checker logic, CLI parsing, TOTP generation or account scheduling
in this crate; the account checker is a separate repository that consumes
`meganz-api-rs`.

## Contract surfaces

- `src/lib.rs`: public exports; `src/error.rs`: `Error`, `api_code`,
  `api_code_name`; `src/options.rs`: `ClientOptions` and defaults. Protected:
  change only when a task scope explicitly owns them.
- Protocol wire names, crypto layouts and the parity table in
  `references/architecture.md` are contracts. `docs/DECISIONS.md` outranks
  this skill.
- HTTP errors are sanitized into `Error::Transport` (no URLs/query/session
  ids/body), MEGA API codes stay in `Error::Api { code, name }`.
- Public link operations require a logged-in session (authenticated or
  anonymous), matching `MegaApiClient`.

## Read on demand

| Reference | Read it when |
|---|---|
| [references/architecture.md](references/architecture.md) | choosing module placement, dependency direction, public facade shape or mapping a C# `MegaApiClient` method to the parity plan |
| [references/crypto.md](references/crypto.md) | touching or consuming MEGA cryptography: key wrapping, attributes, password v1/v2, file cipher, fingerprints, RSA, `^!keys` |
| [references/protocol.md](references/protocol.md) | implementing requests, responses, auth/login, account info, hashcash, retries or `^!keys` flows |
| [references/endpoints.md](references/endpoints.md) | implementing node DTOs/tree, CRUD mutations, public links, download/upload or file attributes |
| [references/testing.md](references/testing.md) | writing tests, fixtures, golden vectors, loopback mocks or running the quality gate |
| [references/workflow.md](references/workflow.md) | claiming/closing a board task, worktree/scope/gate mechanics, local-model code-only workflow, commits, review rounds and archive bookkeeping |

## Before you start

1. Read `AGENTS.md`, your task row and detail section in `docs/TASKS.md`, and
   any related entries in `docs/DECISIONS.md` and `docs/OPEN-QUESTIONS.md`.
2. Load only the references listed for the touched area; do not read all of
   them up front.
3. Create or enter the task worktree on `feat/<slug>` from `develop`, claim
   the task, then implement exactly the scoped change.
4. Finish with `scripts/gate.ps1 -BaseBranch develop` printing `GATE PASSED`
   and a concise report: commits, files, test tally, gate tail, risks.
