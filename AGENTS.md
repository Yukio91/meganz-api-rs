# meganz-api-rs agent rules

`meganz-api-rs` is a standalone, asynchronous Rust client library for the MEGA
cloud storage API. It is an independent implementation of the protocol and
feature set of the MIT-licensed C# `MegaApiClient` (attribution in `LICENSE`).
Stack: Rust 2021 (MSRV 1.88), tokio, reqwest (rustls), serde, aes-gcm,
num-bigint. MIT. Targets: Windows, Linux and macOS. The account checker is a
separate consumer project; keep checker-specific concerns out of this crate.

These rules bind every session. The working canon (architecture, crypto,
protocol, testing) lives in the `meganz-api-rs` project skill; load it before
writing, reviewing or refactoring code.

## Roles

- **Supervisor** (`supervisor` agent): slices milestones into board tasks
  before work starts, writes self-contained briefs, owns protected shared
  files and contract decisions, dispatches developers, verifies landings and
  keeps the board truthful. The supervisor does not implement product code
  except its own explicitly scoped admin task. By default the human approves
  every merge; the standing multi-agent supervisor mode applies only when the
  operator invokes it explicitly.
- **Developer** (`developer` agent): implements exactly one board task in its
  own worktree and branch, writes tests, runs the gate and reports evidence.
  The developer never merges, never pushes and never edits outside the task
  scope.
- **Reviewer** (`reviewer` agent): read-only review of one task diff against
  the acceptance criteria and the canon. Returns `APPROVE`,
  `CHANGES_REQUESTED` or `HUMAN_REVIEW_REQUIRED` with severity-ordered
  findings. The reviewer never edits code.

## Task order (board first)

1. **Slice before work.** The supervisor slices each milestone in
   `docs/ROADMAP.md` into board tasks with a concrete scope, testable
   acceptance criteria and dependencies before anyone starts them. Undefined
   work is never pulled into a session.
2. **The board is the only queue.** Work only on a task that has a row and a
   detail section in `docs/TASKS.md`, is unblocked, and is claimed in your
   branch. If the task is missing, ambiguous or blocked, stop and report to the
   supervisor; do not invent scope.
3. **One task per branch and worktree.** Feature branches are based on
   `develop`, never on `main`:
   `powershell -NoProfile -ExecutionPolicy Bypass -File scripts\new-worktree.ps1 -Name <slug> -Base develop`.
   Never commit directly to `main` or `develop`. Remove the worktree and
   branch after landing.
4. **Board discipline:** claim -> feature -> close. Update the board row and
   the task section in the same commit series as the work. A finished task
   moves its detail section verbatim to `docs/TASKS-ARCHIVE.md` in canonical
   order and adds `done. Canon:` to the status bullet; the board row stays.
5. **Sync before touching `develop`:** when a remote exists, run
   `git fetch origin` and verify the integration tip did not move. Rebase
   onto the fresh `develop` before landing; never stack onto a stale top.
   Machine-local absolute paths never enter repository text.
6. **Gate before done:** run
   `powershell -NoProfile -ExecutionPolicy Bypass -File scripts\gate.ps1 -BaseBranch develop`.
   It must print `GATE PASSED`. The gate checks fmt, clippy, tests, rustdoc,
   added-line lints and protected files. `-AllowProtected` is only for a
   supervisor/admin change that legitimately owns protected files.
7. **Reviews:** at most two review rounds per task, then escalate to the human
   with the exact blocker.
8. **Version and changelog:** while pre-release, each task that changes the
   shipped library bumps the patch version in `Cargo.toml` (`0.0.N` ->
   `0.0.N+1`) and adds the matching top section to `CHANGELOG.md`; release
   readiness (T-120) sets `0.1.0`. Docs-only and tests-only tasks do neither.
   The supervisor assigns the number for each wave.
9. **Commits:** English conventional commits (`feat:`, `fix:`, `refactor:`,
   `test:`, `docs:`, `chore:`), imperative subject under 72 characters, 2-4
   line body explaining why and risk. One logical change per commit; keep
   every committed state building. All commits use the repository-local
   identity `Yukio91 <20688341+Yukio91@users.noreply.github.com>` (D-011);
   never commit under the machine's global git identity, never override
   author/committer per command and never edit the global git config.
10. **Language:** repository text is English-only (code, comments, rustdoc,
    docs, skills, agent cards, tests, commits). Chat replies follow the
    operator language (Russian by default). Reason internally in English.
11. **Decisions outrank habits:** read `docs/DECISIONS.md` before changing a
    contract surface. A contract change updates the record, the code and the
    tests in the same series.

## Protected and shared files (conflict hotspots)

- `Cargo.toml`, `Cargo.lock`: supervisor only, unless the task explicitly owns
  a dependency or version change. Remove unused dependencies in the change
  that stops using them.
- `src/lib.rs` public exports, `src/error.rs`, `src/options.rs`: public
  contract surfaces. Change only when the task's scope names them; otherwise
  stop and report.
- `scripts/*`, `.github/*`, `.opencode/*`, `AGENTS.md`, `LICENSE`, `README.md`,
  `docs/DECISIONS.md`, `docs/ROADMAP.md`, `docs/OPEN-QUESTIONS.md`: supervisor
  only unless the task explicitly owns them.
- `docs/TASKS.md`, `docs/TASKS-ARCHIVE.md`: every task edits only its own row,
  section and archive entry. The supervisor resolves cross-task conflicts.
- `CHANGELOG.md`: each app-changing task edits only the top section it adds.
- `src/client/mod.rs`, `src/model/mod.rs`, `src/protocol/mod.rs`: shared module
  surfaces. Tasks touching the same file family run in sequence, not in
  parallel.

## Safety and security (CRITICAL, never relax)

- Never commit, log, print or put in error messages: passwords, password
  hashes, MFA secrets, session ids, master keys, node/share keys, decrypted
  node attributes, file contents or private links with keys.
- Secret material in memory is zeroized where owned (`zeroize`); `Debug`
  implementations redact secret fields. Tests use synthetic values only.
- No live MEGA accounts, production databases or real user data in tests or
  examples. Network tests use loopback mocks only. Any live smoke is opt-in
  through environment variables, ignored by default and never part of the
  gate.
- Cryptographic and wire-format behavior is compatibility-critical. Do not
  change key derivation, chunk layout, MAC/MetaMac, attribute encoding,
  `^!keys` layout or protocol field names without a decision record and
  golden-vector tests.
- Do not weaken or bypass security checks to make tests pass. Never add a
  home-grown bignum; use `num-bigint`, X25519/RSA as specified by the task.
- Library code forbids `unsafe`, `unwrap`, `expect`, `panic!`, `todo!` and
  `unimplemented!`; return typed errors. Tests may use `expect`.
- Async all the way: every public I/O method accepts a cancellation token and
  passes it down; no blocking calls in async tasks; no fire-and-forget tasks;
  retries, timeouts and buffers are bounded.
- A library never writes to stdout/stderr. Use `tracing` events with secrets
  redacted; `println!` is forbidden in `src/`.
- Dependencies: justify the need, check license and target support, keep
  `Cargo.lock` in the change, and remove unused crates. Never point a build
  script or test at a live endpoint.

## Definition of done

1. The task's acceptance criteria are met and covered by tests at the lowest
   layer that proves them.
2. Every bug fix has a regression test that fails before the fix.
3. `scripts/gate.ps1` prints `GATE PASSED` in the worktree.
4. Public API changes have rustdoc examples/comments and a decision record
   when they change a contract.
5. The board row and section are truthful; version and changelog are updated
   for app-changing tasks; the archive entry is written on close.
6. The final report lists changed files, test tally, gate tail, every commit
   sha and subject, and open risks/hazards.

## Canon map

- `AGENTS.md`: identity, roles, task order, protected files, safety rules.
- `.opencode/skills/meganz-api-rs/SKILL.md`: architecture, crypto, protocol and
  testing canon with the read-on-demand index.
- `.opencode/agents/supervisor.md`, `developer.md`, `reviewer.md`: role cards.
- `docs/ROADMAP.md`: milestones and exit criteria.
- `docs/TASKS.md` and `docs/TASKS-ARCHIVE.md`: the task board and archive.
- `docs/DECISIONS.md`: accepted decisions; check before changing a contract.
- `docs/OPEN-QUESTIONS.md`: decisions that need the owner.
- `CHANGELOG.md`: released and in-flight version notes.
