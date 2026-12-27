# Testing and quality gate

Read when writing tests, fixtures, golden vectors or loopback mocks, and
before claiming a task done.

## Tooling

- `cargo test --all-features` runs unit tests, integration tests and
  doctests. `cargo fmt --all -- --check`, `cargo clippy --all-targets
  --all-features -- -D warnings`, and doc build with `RUSTDOCFLAGS=-D
  warnings cargo doc --no-deps --all-features` are the required checks.
- Gate command in a feature worktree:
  `powershell -NoProfile -ExecutionPolicy Bypass -File scripts\gate.ps1 -BaseBranch develop`
  must print `GATE PASSED`.
- Current bootstrap tally: 33 unit tests in `src/` (crypto, util, options),
  zero warnings. No network-dependent tests exist and none may be added.

## Test layers

| Layer | Where | What it proves |
|---|---|---|
| Pure unit | `#[cfg(test)] mod tests` at end of a `src/` file | crypto/formats, parsing, validation, DTO serde, state transitions |
| Loopback transport | `tests/` with `tokio::net::TcpListener` on `127.0.0.1:0` | query params, headers, retries, hashcash, body streaming, timeout/cancel |
| End-to-end mock | `tests/e2e_*.rs` with a scenario mock server | login -> tree -> CRUD -> links -> upload/download as one flow |

- Put unit test modules at the end of the source file under
  `#[cfg(test)] mod tests { ... }`. The gate treats lines from
  `#[cfg(test)]` + following `mod ... {` to EOF as test code and relaxes
  library-only lints there.
- `tests/` files are always treated as test code. Tests may use `.expect("why")`;
  library code may not.

## Rules

- Offline and deterministic: bind loopback port 0, never call real MEGA
  hosts, never use live accounts or production databases. Network tests must
  use an injected base URL pointing at the loopback mock.
- No `sleep` for synchronization. Use channels/`Notify`/`Barrier` or
  join handles in the mock server; use bounded `tokio::time::timeout` only to
  prevent a hung test. Do not assert wall-clock durations tightly.
- Every fixture is synthetic: fixed hex keys, generated deterministic JSON,
  fake emails/passwords/handles. Never copy production rows, session ids,
  share links or decrypted attributes from real accounts.
- Golden vectors: cite the source in a comment (NIST/RFC vector, independent
  implementation, or documented reference behavior). Keep existing crypto
  vectors intact; add vectors for new formats before changing code.
- A bug fix includes a regression test that fails before the fix.
- Tests assert contract behavior (wire JSON, decrypted values, typed errors,
  redaction), not private implementation details.
- No test may require `gh`, network credentials, extra binaries not in the
  gate, or machine-local paths. Non-ASCII fixtures mark the line
  `language-lint: allow` if they validate locale behavior.
- Verify secrets: assert `Debug`/error strings do not contain session ids,
  keys or passwords in tests that cover those types.

## Loopback mock pattern

1. Start `TcpListener::bind("127.0.0.1:0")`, read the assigned port.
2. Spawn the mock server task that accepts one connection per expected
   request, parses the HTTP/1.1 request line, headers and body, decides the
   response from scripted steps, and signals assertions through a channel.
3. Point `ClientOptions { api_base_url: format!("http://{addr}/cs"), .. }`
   at it (the base URL is configurable, never hard-coded in tests).
4. Cancel or join the server task at the end; assert the exact scripted
   request count so unexpected retries fail loudly.

Use raw TCP HTTP/1.1 for small deterministic mocks; add a dev-dependency
only if the task manifest explicitly owns it and explains the need.

## Gate behavior (`scripts/gate.ps1`)

Runs in a worktree and checks, in order:
1. Branch check: current branch must not equal `-BaseBranch` (default
   `develop`) or be detached `HEAD`.
2. Scope/protected check using `<git-dir>/agent-scope.txt` (one glob per
   line, `#` comments). Protected paths are supervisor-only unless named in
   the scope file; `-AllowProtected` bypasses protection only for
   supervisor/admin integrated checks. `docs/TASKS.md`,
   `docs/TASKS-ARCHIVE.md` and `CHANGELOG.md` are always allowed.
3. Added-line lints on `*.rs` non-test `src/` lines: no `unsafe`, `.unwrap(`,
   `.expect(`, `panic!`/`todo!`/`unimplemented!`/`unreachable!`, no
   `println!/eprintln!/print!/eprint!/dbg!`, no obvious hard-coded secret
   string literal.
4. Repository hygiene scan: UTF-8 readability, no CP1251-mojibake markers, no
   machine-local absolute paths (drive paths rooted at user/project folders).
5. Commit subjects from `base..HEAD`: conventional commit prefix unless
   `Merge *`, subject <= 72 chars.
6. Cargo steps (only when static checks are clean): fmt check, clippy,
   tests (skipped with `-SkipTests`), rustdoc with warnings denied.
7. Prints `WARNINGS` (if any), high-risk touched paths, `ERRORS` on failure,
   then `GATE PASSED` or `GATE FAILED`; full tool output goes to
   `<git-dir>/gate-last.log`, JSON summary to `<git-dir>/gate-report.json`.

High-risk paths (`src/crypto/*`, `src/protocol/*`, `src/transport/*`,
`src/client/*`, `*auth*`, `*hashcash*`) are reported for strong review; they
do not fail the gate by themselves.

## Before reporting done

- Run gate in the feature worktree, read the tail, and report the exact test
  tally and gate output tail.
- Do not use `-SkipTests` to claim completion; `-SkipTests` is only for
  documentation-only spot checks, never for closing a task.
- Keep `<git-dir>/gate-last.log` available for the reviewer; it is local
  metadata and never committed.
