# Task archive

Completed task detail sections, moved verbatim from `docs/TASKS.md` in
canonical task-id order. The board rows stay in `docs/TASKS.md`.

### T-001 - Crate foundation and crypto layer

- **Status:** done. Canon: initial `main` commit `6a84219` plus the M0
  rename/layout bootstrap commit; 33 crypto/util unit tests green; fmt,
  clippy and rustdoc clean.
- **Milestone:** M0.
- **Blocker:** -.
- **Scope:** `Cargo.toml`, `Cargo.lock`, `LICENSE`, `README.md`,
  `.gitignore`, `.gitattributes`, `src/lib.rs`, `src/error.rs`,
  `src/options.rs`, `src/util.rs`, `src/crypto/**`, crypto unit tests.
- **Acceptance:**
  - Standalone crate named `meganz-api-rs` (lib `meganz_api_rs`) at
    repository root with MIT license and `MegaApiClient` attribution.
  - Crypto modules cover AES key wrapping/CBC helpers, node attributes, file
    cipher with MetaMac, fingerprints, password derivation v1/v2, RSA/private
    key session decryption and `^!keys`, each with golden/roundtrip tests.
  - `Error`, API code table, `ClientOptions` defaults and encoding helpers
    are public and documented; no warnings under fmt/clippy/rustdoc.
- **Notes:** crypto formats are frozen as the compatibility baseline; keep
  existing vectors intact.

### T-002 - Workflow canon, project skill, board and quality gate

- **Status:** done. Canon: M0 bootstrap commit on `main`; gate verified on
  the bootstrap tree and `develop` created from the bootstrap tip.
- **Milestone:** M0.
- **Blocker:** T-001.
- **Scope:** `AGENTS.md`, `.opencode/**`, `docs/**`, `scripts/**`,
  `README.md`, `CHANGELOG.md`.
- **Acceptance:**
  - `AGENTS.md` defines roles, board-first task flow, protected files,
    safety rules and definition of done; role cards exist for supervisor,
    developer and reviewer in `.opencode/agents/`.
  - Project skill `.opencode/skills/meganz-api-rs/` has a concise hub and
    on-demand references for architecture, crypto, protocol, endpoints,
    testing and workflow.
  - `docs/ROADMAP.md` milestones M1-M5 and downstream checker summary exist;
    `docs/TASKS.md` slices all tasks T-101..T-120 up front with scope,
    acceptance criteria and dependencies; `docs/DECISIONS.md` and
    `docs/OPEN-QUESTIONS.md` are recorded.
  - `scripts/new-worktree.ps1` creates `feat/<slug>` worktrees from
    `develop`; `scripts/gate.ps1` checks branch, scope/protected files,
    added-line lints, hygiene, commits, fmt, clippy, tests and rustdoc and
    prints `GATE PASSED`.
  - `develop` branch exists at the bootstrap tip; no M1 work started.
- **Notes:** bootstrap-only exception to the feature-branch workflow; later
  changes follow `docs/TASKS.md`.
