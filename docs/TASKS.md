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

> **Gate:** M0-M8 are complete and archived; the docs follow-up T-140 is in
> progress on feat/pvr-docs-wording.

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
| T-133 | M8 | Add SECURITY.md vulnerability disclosure policy | done | - |
| T-134 | M8 | Add dependency advisory scanning to CI | done | - |
| T-135 | M8 | Record resumable transfer contract and staging decision | done | - |
| T-136 | M8 | Record server-client notification contract decision | done | T-135 |
| T-137 | M8 | Add folder-link and MFA examples | done | T-133 |
| T-138 | M8 | Record SDK reference findings for transfer and event questions | done | - |
| T-139 | M8 | Correct file cipher docs and SDK packet notes | done | - |
| T-140 | M8 | Refresh security policy and roadmap PVR wording | in-progress | - |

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

T-133, T-134, T-135, T-136, T-137, T-138 and T-139 are completed and
archived in `docs/TASKS-ARCHIVE.md`.

### T-140 - Refresh security policy and roadmap PVR wording

- **Status:** in-progress (branch: feat/pvr-docs-wording).
- **Milestone:** M8 (post-completion docs follow-up).
- **Blocker:** -.
- **Scope:** `SECURITY.md` (reporting section only), `docs/ROADMAP.md` (M8
  task list and completion note), `docs/TASKS.md` and
  `docs/TASKS-ARCHIVE.md` (T-140 row, section and archive entry only).
  Docs-only; no code, public API, wire format, test, manifest, CI, version or
  changelog changes. No live probes, secrets or machine-local paths.
- **Acceptance:**
  - `SECURITY.md` states that GitHub Private Vulnerability Reporting is
    enabled for this repository instead of saying the owner must enable it;
    the reporting instructions, fallback when the button is unavailable,
    supported versions and scope stay intact.
  - The M8 completion note in `docs/ROADMAP.md` no longer lists enabling
    GitHub Private Vulnerability Reporting as a remaining owner action, keeps
    live protocol probes and publishing as owner actions, and the M8 task list
    records T-140 as a post-completion docs follow-up.
  - The historical T-133 archive entry stays unchanged; change is docs-only
    and non-secret, with no live URLs, tokens, keys, cursors, session ids, user
    data or machine-local paths.
  - fmt, clippy, tests, rustdoc and `scripts\gate.ps1 -BaseBranch develop`
    print `GATE PASSED`.
- **Notes:** Cosmetic follow-up after PVR was enabled and PR #4 landed;
  no behavior or contract change. Live transfer and event probes remain Q-004
  and Q-005 owner actions.
