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

> **Gate:** M0-M6 are complete and archived. M7 (T-132) is in progress on
> feat/dead-code-cleanup.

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
| T-132 | M7 | Remove stale dead_code allowances and archived-task comments | in-progress | - |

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

### T-132 - Remove stale dead_code allowances and archived-task comments

- **Status:** in-progress (branch: feat/dead-code-cleanup).
- **Milestone:** M7.
- **Blocker:** -.
- **Scope:** `src/lib.rs`, `src/client/keys.rs`, `src/client/links.rs`,
  `src/client/mod.rs`, `src/client/nodes.rs`, `src/model/node.rs` (plus other
  `src/` files only if they carry the same stale `#[allow(dead_code)]` pattern
  or become unused when these are removed). No public API, wire-format or
  runtime behavior changes. No version bump or changelog entry unless the
  supervisor assigns one before work starts.
- **Acceptance:**
  - Every remaining `#[allow(dead_code)]` or
    `#[allow(dead_code, unused_imports)]` in `src/` is either removed or kept
    with a current, task-id-free justification; no allowance comment
    references archived tasks such as T-108, T-109, T-113 or T-114.
  - Allowances on items already used in non-test builds (for example
    `MAX_UPDATE_ATTEMPTS`, `KeysSnapshot`, `FetchedKeys`,
    `fetch_keys_attribute`, `keys_update`, `master_key`, `from_parts`,
    `parse_key_entries`, `parse_file_attributes`, `decode_node`) are removed;
    any genuinely unused private helper is deleted, or kept only with a
    concrete current reason if removal would change a required crate contract.
  - Library code still has no `unsafe`, `unwrap`, `expect`, `panic!`,
    `todo!`, `unimplemented!`, `dbg!` or `println!` additions, no test is
    weakened, and no new broad allow is introduced to silence a warning.
  - `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features
    -- -D warnings`, `cargo test --all-features`,
    `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features` and
    `scripts\gate.ps1 -BaseBranch develop` print `GATE PASSED`.
- **Notes:** Low-priority hygiene follow-up from the 0.2.0 review; not a
  correctness, security or release blocker. Check each site against non-test
  usage before removing an allowance, and do not delete public exports or
  compatibility behavior.
