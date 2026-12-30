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

> **Gate:** M0-M5 are complete and archived. M6 (T-124..T-131) is sliced
> below for 0.2.0; T-124 is the first claimable task, and each later task
> becomes claimable once its listed blocker is done.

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
| T-124 | M6 | 0.2.0 streaming and progress API contract | in-progress | - |
| T-125 | M6 | Streaming upload from `AsyncRead` | planned | T-124 |
| T-126 | M6 | Bounded-memory `upload_file` with seekable retries | planned | T-125 |
| T-127 | M6 | Download progress reporting | planned | T-126 |
| T-128 | M6 | Upload progress reporting | planned | T-127 |
| T-129 | M6 | Honest MSRV and lockfile-free consumer CI | planned | T-128 |
| T-130 | M6 | Compile-checked examples and 0.2.0 user docs | planned | T-129 |
| T-131 | M6 | 0.2.0 release readiness | planned | T-124..T-130 |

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

### T-124 - 0.2.0 streaming and progress API contract

- **Status:** in-progress (branch: feat/transfer-contract).
- **Milestone:** M6.
- **Blocker:** -.
- **Scope:** `docs/DECISIONS.md` (add D-016 and amend or supersede the
  affected clauses of D-010 and D-013), `docs/OPEN-QUESTIONS.md` only if a
  real owner question remains. Docs-only; no source, manifest or version
  changes.
- **Acceptance:**
  - D-016 records exact public names, signatures and rustdoc contracts for:
    bounded-memory `upload_file`; upload from a non-seekable
    `AsyncRead + Unpin` with caller-declared size; and progress reporting for
    both downloads and uploads without changing any existing 0.1.0 method
    signature.
  - D-016 fixes the behavior for streaming metadata and fingerprint
    attributes, retry policy for seekable versus non-seekable sources, length
    mismatch and I/O errors, cancellation, and the guarantee that a failed,
    cancelled or wrong-length upload never sends the node-creating `p`
    request.
  - D-016 fixes progress semantics: public progress type and observer shape,
    plaintext byte units, total source, final-event timing, zero-byte input,
    upload retry rewind/reset behavior, and silence after error or cancel;
    progress never exposes names, keys or plaintext.
  - D-010 and D-013 point to D-016 where their 0.1.0 restrictions are lifted;
    T-125..T-128 have no unresolved API question. Gate prints `GATE PASSED`;
    no version bump or changelog entry.
- **Notes:** approved 0.2.0 scope: streaming uploads, transfer progress,
  honest MSRV with a lockfile-free consumer check, examples/docs and release
  readiness. Prefer additive APIs. Use `CancellationToken` last and typed
  errors; add no dependency unless justified.

### T-125 - Streaming upload from `AsyncRead`

- **Status:** planned (branch: -).
- **Milestone:** M6.
- **Blocker:** T-124.
- **Scope:** `src/client/upload.rs`, `src/client/mod.rs` and `src/lib.rs` only
  for the exports D-016 adds, `src/error.rs` only if D-016 adds an error
  variant, module/loopback tests, matching rustdoc. Owns version bump 0.1.1
  and the top `CHANGELOG.md` section. No changes to `upload_bytes` or
  `upload_file` behavior.
- **Acceptance:**
  - Public `AsyncRead` upload entry point from D-016 exists with the exact
    signature, validates name, parent, session, declared size and cancellation
    before any read or request, and has a compile-checked rustdoc example.
  - Input is read, encrypted and posted incrementally in bounded chunks
    independent of total size; payloads spanning multiple chunks and packs
    upload correctly, including a zero-byte input and default/custom
    `ClientOptions::chunks_pack_size`.
  - A non-seekable source is never rewound: after a retryable pack/transport
    failure the call returns the typed error per D-016 instead of restarting;
    attributes and modification-date handling follow D-016.
  - Reader shorter or longer than the declared size, reader I/O error,
    cancellation, fatal/retryable pack failure and malformed response return
    the documented typed error and never send the node-creating `p` request;
    errors and logs contain no plaintext, keys or response bodies.
  - Offline loopback tests cover multi-pack success, empty input, short and
    long readers, I/O failure, mid-stream cancellation, retryable failure
    without restart, fatal API code and no `p` after any failure.
- **Notes:** reuse the existing file cipher, pack layout and wire DTOs; no
  crypto format changes. Keep whole-upload retry support for seekable sources
  in T-126.

### T-126 - Bounded-memory `upload_file` with seekable retries

- **Status:** planned (branch: -).
- **Milestone:** M6.
- **Blocker:** T-125.
- **Scope:** `src/client/upload.rs`, `src/crypto/fingerprint.rs` only if a
  seek-based helper is needed (no format change), module/loopback tests,
  rustdoc. Owns version 0.1.2 and the top `CHANGELOG.md` section. No public
  signature change unless D-016 requires one.
- **Acceptance:**
  - `upload_file` no longer reads the whole file; it streams plaintext from
    the file through the T-125 engine in bounded buffers and computes the
    existing fingerprint and modification date without retaining file bytes.
  - Whole-upload retries reopen or seek the source to byte 0 and repeat with
    fresh key material under the same attributes, bounded by existing retry
    policy; a retry after a pack failure yields a node whose ciphertext and
    fingerprint decrypt and verify correctly.
  - File metadata/open/read errors and cancellation return typed errors
    without creating a node; a file shorter or longer than its declared size
    does not send `p`.
  - Offline loopback tests cover a multi-pack file, retry from byte 0,
    preserved modification date and fingerprint, read failure, cancellation
    and unchanged `upload_bytes`; existing upload tests remain green.
- **Notes:** keep 0.1.0 semantics (node name, mtime, fingerprint) and bounded
  memory; no full-file `tokio::fs::read` fallback.

### T-127 - Download progress reporting

- **Status:** planned (branch: -).
- **Milestone:** M6.
- **Blocker:** T-126 (shared manifest and changelog sequencing).
- **Scope:** new `src/model/transfer.rs` (or the D-016 location),
  `src/model/mod.rs`, `src/client/mod.rs`, `src/lib.rs` for the progress type
  and exports, `src/client/download.rs`, rustdoc and offline tests. Owns
  version 0.1.3 and the top `CHANGELOG.md` section. Existing download method
  signatures stay unchanged.
- **Acceptance:**
  - Public progress type and all download progress entry points defined by
    D-016 exist, with rustdoc examples; existing `download_to_bytes`,
    `download_to_writer` and `download_to_file` keep their signatures and
    behavior.
  - Download progress reports plaintext bytes delivered against the size from
    `g`, monotonically within a call, with exactly D-016's initial, final,
    zero-byte, checksum-mismatch, size-mismatch, I/O-error and cancellation
    callback behavior; no callback arrives after cancel or error.
  - Progress values and `Debug`/`Display` are secret-free (no names, keys,
    URLs or plaintext); the observer runs inline without spawning tasks.
  - Offline loopback tests cover multi-chunk files, zero-byte file, exact
    progress sequences, failure paths, checksum mismatch, cancellation and
    unchanged legacy behavior.
- **Notes:** progress counts plaintext written, not encrypted bytes read. Do
  not hold client locks across callbacks.

### T-128 - Upload progress reporting

- **Status:** planned (branch: -).
- **Milestone:** M6.
- **Blocker:** T-127.
- **Scope:** `src/client/upload.rs`, `src/client/mod.rs`/`src/lib.rs` only if
  D-016 adds exports, rustdoc, offline tests. Owns version 0.1.4 and the top
  `CHANGELOG.md` section. Existing upload method signatures stay unchanged.
- **Acceptance:**
  - All upload entry points listed in D-016 (bytes, file and non-seekable
    reader) report plaintext progress with total equal to the declared size.
  - Progress sequence, retry rewind/reset behavior, final callback timing
    relative to `p` and return, zero-byte input, short/long reader, local I/O
    error, pack/API failure and cancellation match D-016 exactly; no callback
    after error or cancel and no false completion on a failed attempt.
  - Existing upload methods that D-016 leaves unchanged keep signatures and
    behavior; progress values and formatting carry no names, keys, URLs or
    plaintext; the observer runs inline without new tasks.
  - Offline loopback tests cover progress for bytes, file and reader uploads,
    multi-pack totals, zero-byte upload, retry rewind, node-creation failure
    and cancellation.
- **Notes:** reuse the T-127 progress type; no duplicate type or dependency.

### T-129 - Honest MSRV and lockfile-free consumer CI

- **Status:** planned (branch: -).
- **Milestone:** M6.
- **Blocker:** T-128 (shared manifest and lockfile sequencing).
- **Scope:** `Cargo.toml`, `Cargo.lock`, `.github/workflows/ci.yml`,
  `docs/DECISIONS.md` (add D-017), `AGENTS.md`, MSRV mentions in `README.md`
  and `docs/USAGE.md`, rustdoc if it states MSRV. Owns version 0.1.5 and the
  top `CHANGELOG.md` section.
- **Acceptance:**
  - Audit a fresh external consumer with no lockfile against current
    crates.io resolution. The 2026-12-30 probe fails on Rust 1.80 because
    `icu_provider 2.4.0` requires edition 2024 and the dependency graph
    requires up to Rust 1.88. D-017 records the verified minimum found at
    implementation time (currently 1.88); `rust-version` and all active MSRV
    text match it. No stale 1.80 claim remains outside historical changelog
    entries.
  - `Cargo.lock` is regenerated on stable, and the crate passes
    `cargo +<msrv> check --locked --all-targets --all-features` and
    `cargo +<msrv> test --locked --all-features`; CI's MSRV job uses the same
    toolchain.
  - CI adds a lockfile-free downstream consumer check on the declared MSRV: a
    temporary crate depending on `meganz-api-rs` by path with no lockfile,
    checked with `cargo +<msrv> check`, plus a stable run if cheap; no secrets
    are needed.
  - README, `docs/USAGE.md`, `AGENTS.md` and `Cargo.toml` agree on the MSRV;
    stable fmt/clippy/test/rustdoc, packaging sanity and gate pass.
- **Notes:** raising `rust-version` to the real fresh-resolution minimum is
  preferred over upper-pinning transitive dependencies; the committed
  `Cargo.lock` does not constrain external consumers. Avoid unrelated
  dependency changes unless required by the lockfile regeneration.

### T-130 - Compile-checked examples and 0.2.0 user docs

- **Status:** planned (branch: -).
- **Milestone:** M6.
- **Blocker:** T-129.
- **Scope:** `examples/*.rs`, `README.md`, `docs/USAGE.md`, crate-level
  rustdoc in `src/lib.rs`, `.github/workflows/ci.yml` (examples check only),
  docs references. Docs/examples only; no version bump or changelog section.
- **Acceptance:**
  - `examples/` adds runnable examples for login/list/logout, file upload
    (including bounded-memory `upload_file`), and download with progress
    using the 0.2.0 APIs; inputs come from arguments or environment
    variables, no credentials or real data are embedded, and CI never runs
    them against a live endpoint.
  - `cargo check --examples --all-features` passes and CI's stable job checks
    examples as well; all rustdoc examples still compile under
    `cargo test --doc`.
  - README quickstart matches `examples/quickstart.rs`; the installation
    section targets crates.io `meganz-api-rs = "0.2"` and drops stale
    "prepared for 0.1.0" and git-dependency wording; the API table includes
    streaming upload and progress methods and the new MSRV.
  - `docs/USAGE.md` documents streaming upload limits/retry/fingerprint
    rules, bounded-memory `upload_file`, download/upload progress semantics,
    and points to D-016 and D-017; no claim contradicts D-016 or the code.
- **Notes:** keep README concise; the 0.2.0 release wording is finalized in
  T-131. Examples show `Result`-based errors without hard-coded secrets.

### T-131 - 0.2.0 release readiness

- **Status:** planned (branch: -).
- **Milestone:** M6.
- **Blocker:** T-124..T-130.
- **Scope:** `Cargo.toml`, `Cargo.lock`, `CHANGELOG.md`, `README.md`,
  `docs/USAGE.md`, `docs/ROADMAP.md`, `docs/DECISIONS.md` only if an accepted
  decision needs a status note, board bookkeeping. Version becomes 0.2.0;
  tagging and publishing stay owner-only.
- **Acceptance:**
  - `Cargo.toml` and the root package entry in `Cargo.lock` are 0.2.0.
  - `CHANGELOG.md` has a Keep a Changelog `## 0.2.0` section dated on release
    preparation that consolidates the 0.1.1-0.1.5 changes and keeps 0.1.0
    history; no unbumped in-flight section remains above it.
  - README, `docs/USAGE.md`, rustdoc, examples and package metadata agree on
    version 0.2.0 and the verified MSRV; release handoff lists owner-only
    steps for merging, tagging `v0.2.0`, `cargo publish` and post-publish
    verification with no credentials in the repository.
  - `docs/ROADMAP.md` marks M6 complete and its exit criteria met; all M6
    tasks are archived; gate prints `GATE PASSED`; `cargo test --locked
    --all-features`, `cargo doc --no-deps --all-features` with warnings
    denied, `cargo package --list` and the offline `cargo package` build check
    pass.
- **Notes:** no new features in this task. If any M6 exit criterion is unmet,
  stop and report instead of declaring readiness. Owner pushes, tags and
  publishes after local landing.
