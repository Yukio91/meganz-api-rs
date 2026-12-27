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

### T-101 - Protocol envelope and error decoding

- **Status:** done. Canon: commits `df231fb` and `8f7969e` on `feat/protocol-envelope`; 13 new envelope tests, 46 total; gate `GATE PASSED`.
- **Milestone:** M1.
- **Blocker:** -.
- **Scope:** `src/protocol/mod.rs`, `src/protocol/envelope.rs`, `src/lib.rs`
  (add `pub mod protocol;` only), module tests. No transport or reqwest.
  Owns version bump 0.0.2 (supervisor confirms the exact number).
- **Acceptance:**
  - A request value serializes to a single-element JSON array
    `[{"a":"<action>", ...fields}]`; absent optional fields are omitted.
  - A response decoder accepts success payloads `[{"...": ...}]`, array
    errors `[<code>]` and scalar errors `<code>`, mapping nonzero codes to
    `Error::Api { code, name }` with the code preserved.
  - Empty/null responses map to retryable `-3` semantics at the transport
    layer or a typed envelope outcome; malformed JSON, non-array objects and
    unexpected shapes return `Error::UnexpectedResponse` without echoing raw
    response bodies.
  - Unit tests cover success object, empty array, array error, scalar error,
    null/empty body, invalid JSON and no raw-body leakage in error text.
- **Notes:** pure JSON layer only; see `references/protocol.md` envelope
  rules. Keep request/response value types small and reusable by later DTOs.

### T-102 - Hashcash challenge parser and solver

- **Status:** done. Canon: commits `21de854`, `c6aea6f`, `4441ca8` and `90c08a3` on `feat/hashcash-solver`; 10 new hashcash/error tests, 56 total; gate `GATE PASSED`; version 0.0.3.
- **Milestone:** M1.
- **Blocker:** T-101.
- **Scope:** `src/transport/mod.rs` (create), `src/transport/hashcash.rs`,
  `src/error.rs` (add `Error::Cancelled`), `src/lib.rs` (add
  `pub mod transport;` only), `Cargo.toml`/`Cargo.lock` (add `tokio-util`
  with the feature that provides `tokio_util::sync::CancellationToken`),
  module tests. No HTTP, no reqwest. Owns version bump 0.0.3.
- **Acceptance:**
  - Challenge parser validates version 1 and at least four `:`-separated
    fields (`version:easiness:param:token`), extracts `easiness` and
    `token_string`, ignores `param`, and base64-decodes the token to at
    least 48 bytes (use the first 48); malformed or short tokens fail with
    `Error::InvalidInput` or `Error::Crypto`.
  - Threshold uses
    `(((easiness & 63) << 1) + 1) << (((easiness >> 6) * 7) + 3)` with
    overflow-safe saturating arithmetic (thresholds above `u64::MAX` behave
    as `u64::MAX`), with boundary tests for low and high easiness values.
  - Solver builds the 4-byte prefix + 262144 x 48-byte token buffer
    (12,582,916 bytes) once per solve, accepts a SHA-256 digest whose first
    4 bytes as a big-endian u32 are `<= threshold`, increments the prefix as
    a little-endian counter, checks cancellation between iterations
    (`Error::Cancelled`), and formats the header value
    `1:<token-string>:<base64url(prefix)>`.
  - `Error::Cancelled` is added to `src/error.rs` with clear `Display` and
    no secret payload.
  - Tests cover parser success/failures, threshold boundaries, header
    formatting, prefix increment/wrap and a solver path with an injectable
    threshold or buffer hook; no test mines a realistic difficulty and a
    pre-cancelled token returns `Error::Cancelled`.
- **Notes:** hashcash buffer is ~12.6 MB; allocate it once per solve and do
  not allocate per iteration. Async transport invokes the solver on the
  blocking pool in T-122.

### T-121 - Retry policy classification

- **Status:** done. Canon: commits `3882329` and `621d602` on `feat/retry-policy`; 6 new retry/options tests, 62 total; gate `GATE PASSED`; version 0.0.4.
- **Milestone:** M1.
- **Blocker:** T-102 (transport module exists).
- **Scope:** `src/transport/retry.rs`, `src/transport/mod.rs` (exports),
  module tests. No HTTP calls, no reqwest. Owns version bump 0.0.4.
- **Acceptance:**
  - API result codes classify as `-3` retry, `-27` hashcash and every other
    nonzero code fatal; upload callers can opt into treating `-4` and `-5`
    as retryable while normal API callers keep them fatal; `0` is not a
    retry decision.
  - HTTP classification maps status 500 with reason phrase
    `Server Too Busy` (trimmed, case-insensitive) to synthetic `-3`, HTTP
    402 with non-empty `X-Hashcash` to `-27` plus the challenge string, and
    any other non-2xx status to a non-retryable outcome preserving the
    status code; 2xx is success.
  - `ClientOptions::retry_delay` boundary behavior is covered (attempt
    0/out-of-range, first delay, growth factor, optional cap).
  - Table-driven unit tests cover all classifications and edge cases; no
    network or sleeps.
- **Notes:** classification is pure and transport-agnostic; T-122 wires it
  into `HttpTransport`. Use the exact `references/protocol.md` retry rules.
