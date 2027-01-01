# Task board

Statuses: `planned` -> `in-progress` -> `review` -> `done`. One task per
branch and worktree. Agents work only in their own worktree and branch,
within the listed scope. Feature branches base on `develop`, never on `main`.

A finished task's detail section moves verbatim to `docs/TASKS-ARCHIVE.md`
in canonical task-id order; the board row stays with state `done`. Rows
reference only portable facts; machine-local absolute paths never enter
repository text.

Milestone definitions and exit criteria live in `docs/ROADMAP.md`.
Decisions live in `docs/DECISIONS.md`; open owner questions in
`docs/OPEN-QUESTIONS.md`.

> **Gate:** M0-M7 are complete and archived. M8 is in progress on
> feat/security-policy (T-133).

## Board

| Task | Milestone | Title | State | Blocker |
|---|---|---|---|---|
| T-001 | M0 | Crate foundation and crypto layer | done | - |
| T-002 | M0 | Workflow canon, project skill, board and quality gate | done | T-001 |
| T-101 | M1 | Protocol envelope and error decoding | done | - |
| T-102 | M1 | Hashcash challenge parser and solver | done | T-101 |
| T-121 | M1 | Retry policy classification | done | T-102 |
| T-103 | M1 | HTTP API transport core | done | T-101, T-102, T-121 |
| T-122 | M1 | Transport retries and hashcash handshake | done | T-102, T-103, T-121 |
| T-104 | M2 | Auth and account protocol DTOs | done | T-101 |
| T-105 | M2 | Session lifecycle and credential derivation | done | T-103, T-104, T-122 |
| T-106 | M2 | Account information and session history | done | T-104, T-105 |
| T-107 | M3 | Node DTOs and key/attribute decoding | done | T-101 |
| T-108 | M3 | `^!keys` load/update service and share-key cache | done | T-103, T-105 |
| T-109 | M3 | Node tree assembly and node queries | done | T-103, T-105, T-107, T-108 |
| T-110 | M3 | Folder creation and rename | done | T-109 |
| T-111 | M3 | Move and delete (trash and permanent) | done | T-110 |
| T-112 | M4 | Public link parsing, file link export and resolution | done | T-103, T-105, T-107, T-109 |
| T-113 | M4 | Folder export share and folder link resolution | done | T-108, T-109, T-112 |
| T-114 | M4 | Streaming download with checksum verification | done | T-103, T-105, T-107, T-109, T-112 |
| T-115 | M4 | Chunked upload and node creation | done | T-103, T-105, T-107 |
| T-116 | M4 | File attribute (thumbnail/preview) download | done | T-103, T-105, T-107 |
| T-117 | M5 | Public `MegaClient` facade and crate exports | done | T-101..T-116, T-121, T-122 |
| T-118 | M5 | Offline end-to-end integration suite | done | T-117 |
| T-119 | M5 | README, usage guide and rustdoc examples | done | T-117 |
| T-120 | M5 | CI, release metadata and 0.1.0 readiness | done | T-117, T-119 |
| T-123 | M5 | Restore Rust 1.80 compatible lockfile | done | T-120 |
| T-124 | M6 | 0.2.0 streaming and progress API contract | done | - |
| T-125 | M6 | Streaming upload from `AsyncRead` | done | T-124 |
| T-126 | M6 | Bounded-memory `upload_file` with seekable retries | done | T-125 |
| T-127 | M6 | Download progress reporting | done | T-126 |
| T-128 | M6 | Upload progress reporting | done | T-127 |
| T-129 | M6 | Honest MSRV and lockfile-free consumer CI | done | T-128 |
| T-130 | M6 | Compile-checked examples and 0.2.0 user docs | done | T-129 |
| T-131 | M6 | 0.2.0 release readiness | done | T-124..T-130 |
| T-132 | M7 | Remove stale dead_code allowances and archived-task comments | done | - |
| T-133 | M8 | Add SECURITY.md vulnerability disclosure policy | in-progress | - |
| T-134 | M8 | Add dependency advisory scanning to CI | planned | - |
| T-135 | M8 | Record resumable transfer contract and staging decision | planned | - |
| T-136 | M8 | Record server-client notification contract decision | planned | T-135 |
| T-137 | M8 | Add folder-link and MFA examples | planned | T-133 |

## M0 task details

T-001 and T-002 are completed and archived in `docs/TASKS-ARCHIVE.md`.

## M1 - Protocol core and transport

T-101, T-102, T-103, T-121 and T-122 are completed and archived in
`docs/TASKS-ARCHIVE.md`.

## M2 - Session and account

T-104, T-105 and T-106 are completed and archived in `docs/TASKS-ARCHIVE.md`.

## M3 - Node tree and mutations

T-107, T-108, T-109, T-110 and T-111 are completed and archived in
`docs/TASKS-ARCHIVE.md`.

## M4 - Links and transfers

T-112, T-113, T-114, T-115 and T-116 are completed and archived in
`docs/TASKS-ARCHIVE.md`.

## M5 - Facade, integration, docs and release readiness

T-117, T-118, T-119 and T-120 are completed and archived in
`docs/TASKS-ARCHIVE.md`.

T-123 is completed and archived in `docs/TASKS-ARCHIVE.md`.

## M6 - Streaming uploads, progress and 0.2.0

T-124, T-125, T-126, T-127, T-128, T-129, T-130 and T-131 are completed and
archived in `docs/TASKS-ARCHIVE.md`.

## M7 - Post-0.2.0 cleanup

T-132 is completed and archived in `docs/TASKS-ARCHIVE.md`.

## M8 - Security policy, protocol decisions and examples

### T-133 - Add SECURITY.md vulnerability disclosure policy

- **Status:** in-progress (branch: feat/security-policy).
- **Milestone:** M8.
- **Blocker:** -.
- **Scope:** `SECURITY.md` (new), `README.md` (security-policy link only).
  Docs only; no public API, CI, dependency, wire-format or runtime behavior
  change. No version bump or changelog entry.
- **Acceptance:**
  - `SECURITY.md` names GitHub Private Vulnerability Reporting as the private
    channel, with no invented personal email address, and notes that the
    owner must enable the feature in repository settings.
  - The policy lists supported versions (`0.2.x`), in-scope issue classes
    (cryptography and wire handling, secret redaction/zeroization, unsafe
    input parsing, key or link exposure), out-of-scope items, what a report
    should contain (affected version, synthetic reproduction, impact), and
    asks reporters not to include real credentials, session ids, private
    links or user data.
  - `README.md` links `SECURITY.md` from the existing documentation or
    contributing area without changing release claims.
  - fmt, clippy, tests, rustdoc and `scripts\gate.ps1 -BaseBranch develop`
    print `GATE PASSED`.
- **Notes:** Keeping the contact channel in GitHub settings avoids publishing
  a personal address in repository text. Enabling Private Vulnerability
  Reporting, tagging and publishing remain owner actions.

### T-134 - Add dependency advisory scanning to CI

- **Status:** planned (branch: -).
- **Milestone:** M8.
- **Blocker:** -.
- **Scope:** `.github/workflows/ci.yml` or a new
  `.github/workflows/audit.yml`, and an optional `deny.toml` when
  `cargo-deny` is chosen. CI only; no `Cargo.toml`/`Cargo.lock` dependency
  updates unless a reported vulnerability requires a minimal fix, in which
  case the task report records the change and any version implication. No
  public API or runtime behavior change.
- **Acceptance:**
  - A dedicated job scans `Cargo.lock` for RustSec advisories using a pinned
    `cargo-audit` or `cargo-deny` version on push, pull request and a weekly
    schedule; it needs no secrets and has no `continue-on-error` or silent
    ignore list.
  - Tool installation uses a pinned version or a full commit-pinned action,
    not an unpinned latest install.
  - The scan passes on the branch. Any current advisory is either fixed
    minimally or reported to the owner without being silently suppressed.
  - Existing fmt, clippy, test, doc, example, MSRV and lockfile-free consumer
    jobs are unchanged; fmt, clippy, tests, rustdoc and
    `scripts\gate.ps1 -BaseBranch develop` print `GATE PASSED`.
- **Notes:** CI-only task; no version bump or changelog entry. Fetching the
  advisory database needs network in CI, while all crate tests and the local
  gate stay offline.

### T-135 - Record resumable transfer contract and staging decision

- **Status:** planned (branch: -).
- **Milestone:** M8.
- **Blocker:** -.
- **Scope:** `docs/DECISIONS.md` (add D-019), `docs/OPEN-QUESTIONS.md` when
  wire behavior needs an owner-run probe, and
  `.opencode/skills/meganz-api-rs/references/protocol.md` or `endpoints.md`
  only for factual protocol notes. Docs/research only; no `src/`, `tests/`,
  `examples/`, manifest or CI changes. No version bump or changelog entry.
- **Acceptance:**
  - D-019 analyses the current upload flow (`u` temporary URL, encrypted pack
    POSTs, completion `p`, no node handle before `p`, secret URL/file
    key/IV/MetaMac/completion state) and download flow (per-chunk file
    cipher, MetaMac verification, atomic file behavior), and records a staged
    contract for resumable transfers.
  - The decision stages uploads first: in-session resume of accepted packs is
    evaluated separately from persisted cross-process checkpoints; any
    persisted state defines secret handling/encryption/zeroization and does
    not add direct `Serialize`/`Deserialize` to secret types or assume a
    `node_id` before `p`. Download resume is gated on verified server range
    support and cipher/MetaMac continuation feasibility.
  - Concrete wire questions that need an owner-run live probe (for example
    temporary upload URL lifetime/reuse, range responses, server behavior
    after partial packs) are listed, with unresolved items recorded in
    `docs/OPEN-QUESTIONS.md`; no live test, account or secret enters the
    repository.
  - No public API or code is added; protocol reference notes, if updated,
    stay factual and secret-free. fmt, clippy, tests, rustdoc and
    `scripts\gate.ps1 -BaseBranch develop` print `GATE PASSED`.
- **Notes:** Blocks M9 slicing and shares decision files with T-136. Offline
  tests remain mandatory per D-015; manual live probes are owner-run.

### T-136 - Record server-client notification contract decision

- **Status:** planned (branch: -).
- **Milestone:** M8.
- **Blocker:** T-135 (shared `docs/DECISIONS.md` and
  `docs/OPEN-QUESTIONS.md` sequencing).
- **Scope:** `docs/DECISIONS.md` (add D-020), `docs/OPEN-QUESTIONS.md` when
  wire behavior needs an owner-run probe, and
  `.opencode/skills/meganz-api-rs/references/protocol.md` or `endpoints.md`
  only for factual protocol notes. Docs/research only; no `src/`, `tests/`,
  `examples/`, manifest or CI changes. No version bump or changelog entry.
- **Acceptance:**
  - D-020 documents what MEGA server-client events would require
    (authenticated session, event sequence cursor, long-poll request/response
    shape and event families), separating verified protocol facts from
    unknowns that need an owner-run live probe.
  - The decision defines staging as an additive event-stream API, not a
    `MegaApiClient` parity requirement, with cancellation, bounded
    reconnect/backoff, no fire-and-forget tasks, redacted/secret-free public
    event types and explicit cache-invalidation/refetch expectations for
    consumers.
  - Unresolved wire questions are recorded in `docs/OPEN-QUESTIONS.md`; no
    live account, credential or network test enters the repository, and no
    public code is added in this task.
  - Protocol reference notes, if updated, stay factual and secret-free. fmt,
    clippy, tests, rustdoc and `scripts\gate.ps1 -BaseBranch develop` print
    `GATE PASSED`.
- **Notes:** Blocks M10 slicing; M10 is scheduled after M9 under D-018.

### T-137 - Add folder-link and MFA examples

- **Status:** planned (branch: -).
- **Milestone:** M8.
- **Blocker:** T-133 (shared `README.md` sequencing).
- **Scope:** `examples/folder_link.rs`, `examples/mfa_login.rs`,
  `examples/download_progress.rs` only for an optional consumer-side rate
  example, and `README.md` (examples list only). Examples/docs only; no
  library API, manifest or CI workflow changes; the existing
  `cargo check --examples --all-features` job must cover the new examples.
  No version bump or changelog entry.
- **Acceptance:**
  - `examples/folder_link.rs` demonstrates exporting a folder public link
    from an authenticated session and resolving a folder link to nodes with
    an anonymous session (or explicit environment-selected modes), taking
    credentials/links only from arguments or environment variables. Any
    exported link is written only as explicit command output, never in
    errors/logs; warnings state that links embed secret keys, and no real
    link or credential is embedded.
  - `examples/mfa_login.rs` demonstrates login with `MEGA_EMAIL`,
    `MEGA_PASSWORD` and `MEGA_MFA_CODE` through `login_with_mfa` and logs out
    cleanly, printing no credentials, MFA codes, session tokens or links.
  - `README.md` lists both examples near the existing example links without
    claiming live coverage; both compile under
    `cargo check --examples --all-features`, and no test, gate step or CI job
    executes them against a live endpoint.
  - fmt, clippy, tests, rustdoc and `scripts\gate.ps1 -BaseBranch develop`
    print `GATE PASSED`.
- **Notes:** Optional: extend `examples/download_progress.rs` with a
  consumer-side throughput/ETA calculation from timestamped snapshots without
  changing `TransferProgress` or D-016. Folder-link operations require an
  active session per D-007.
