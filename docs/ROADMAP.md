# Roadmap

`meganz-api-rs` is delivered in milestones. Each milestone exits only when all
its board tasks are `done` and the exit criteria below hold. The task board
in `docs/TASKS.md` is the only executable queue; every task is sliced with
scope and acceptance criteria before work starts. M1 and later start only
after the project owner confirms the plan after the M0 bootstrap.

## M0 - Foundation and workflow (done)

Crypto layer and working scheme are in place: `meganz-api-rs` crate identity,
MEGA cryptography layer with golden tests, MIT attribution, project skill,
role cards, board, decision records, worktree helper and quality gate.
Tasks: T-001, T-002 (archived). `develop` is the integration branch; `main`
holds the bootstrap commits.

## M1 - Protocol core and transport

Transport-independent request/response envelope, pure retry/hashcash logic
and the async HTTP transport with sanitized errors. Tasks: T-101, T-102,
T-121, T-103, T-122.

**Exit criteria:** loopback-mock tests prove query parameters (`id`, `ak`,
`sid`), single-element request envelope, response/error decoding, retry
policy, hashcash handshake (including HTTP 402 header and JSON -27 forms),
configured timeout and cancellation; no live network in tests.

## M2 - Session and account

Auth/account DTOs, login v1/v2, MFA code submission, anonymous sessions,
token restore, logout, recovery key, account quotas and session history.
Tasks: T-104, T-105, T-106.

**Exit criteria:** session lifecycle is fully covered against a loopback mock
for v1 and v2, MFA, anonymous, restore and logout; secret types redact
`Debug` and zeroize; account info and session history match the protocol
reference.

## M3 - Node tree and mutations

Node DTOs and key/attribute decryption, `^!keys` cache with versioned updates,
flat node list/children, create folder, rename, move and delete (trash and
permanent). Tasks: T-107, T-108, T-109, T-110, T-111.

**Exit criteria:** synthetic node fixtures cover own/shared/folder-link/
multi-key/unsupported nodes; `^!keys` load/retry-on-`-8`/monotonic
generation covered; mutation requests and validation covered; unknown share
keys trigger one `^!keys` reload.

## M4 - Links and transfers

Public link parsing, file/folder link export and resolution, folder export
share (`s2`), streaming download with checksum verification, chunked upload
with fingerprint attributes and node creation, file attribute download.
Tasks: T-112, T-113, T-114, T-115, T-116.

**Exit criteria:** link parsing table and both new/legacy formats covered;
export share path covered for legacy and `^!keys` accounts; download and
upload round-trip synthetic data across chunk boundaries under loopback
mocks with cancel and checksum/error cases; file attribute validation
covered; no partial output files on failure.

## M5 - Facade, integration, docs and release readiness

Public `MegaClient` facade and exports, offline end-to-end suite, user/API
documentation, CI and release metadata. Tasks: T-117, T-118, T-119, T-120.

**Exit criteria:** every item in the parity table is reachable through the
documented `MegaClient` API with cancellation tokens; end-to-end loopback
scenario passes; rustdoc and README are complete with compile-checked
examples; CI runs fmt/clippy/test/doc on Linux, Windows and macOS; `cargo
package` verification passes; `CHANGELOG.md` has `0.1.0`; gate prints
`GATE PASSED`. Publishing/tagging remains an owner action.

## M6 - Streaming uploads, progress and 0.2.0 (done)

Bounded-memory uploads from non-seekable readers and seekable files, plaintext
progress reporting for downloads and uploads, an honest MSRV checked by a
lockfile-free downstream consumer, compile-checked examples, refreshed user
documentation and 0.2.0 release readiness. Tasks: T-124, T-125, T-126, T-127,
T-128, T-129, T-130, T-131.

**Exit criteria:** D-016 and D-017 record the accepted 0.2.0 transfer, progress
and MSRV contracts while all 0.1.0 method signatures remain valid; uploads from
`AsyncRead` and `upload_file` run in bounded memory and failed, cancelled or
wrong-length uploads never create a file node; downloads and uploads report
plaintext progress with tested zero-byte, retry, failure and cancellation
behavior; the declared MSRV passes a lockfile-free downstream consumer check
in CI; examples compile; README and `docs/USAGE.md` describe 0.2.0;
`CHANGELOG.md` has `0.2.0`, packaging checks pass and the gate prints
`GATE PASSED`.

All M6 tasks T-124..T-131 are complete and archived, and the exit criteria
are met; tagging and publishing remain owner actions.

## M7 - Post-0.2.0 cleanup (done)

Small non-behavioral maintenance after 0.2.0: remove stale
`#[allow(dead_code)]` suppressions and archived-task comments, and delete or
justify any unused private code they masked. Tasks: T-132.

**Exit criteria:** no `#[allow(dead_code)]` attribute references an archived
task or suppresses code that is actually used; genuinely unused private items
are removed or kept with a current task-id-free reason; public API, wire
formats and runtime behavior are unchanged; fmt, clippy, tests, rustdoc and
the gate print `GATE PASSED`.

All M7 tasks T-132 are complete and archived, and the exit criteria are met.

## M8 - Security policy, protocol decisions and examples (done)

Post-0.2.0 preparation without public API or wire-format changes: add a
security policy, scan dependencies for advisories in CI, record protocol
decisions for resumable transfers and server-client notifications, and add
examples for existing folder-link and MFA flows. Tasks: T-133, T-134, T-135,
T-136, T-137, plus the post-completion docs addendum T-138, docs follow-ups
T-139 and T-140, and the post-completion protocol bug fix T-141.

**Exit criteria:** `SECURITY.md` documents private vulnerability reporting
without a personal address and is linked from README; CI runs a pinned
advisory scan against `Cargo.lock` on push, pull request and a weekly schedule
without secrets; D-019 and D-020 record the resumable-transfer and
server-client-event contracts, staged scope and open wire questions requiring
owner-run probes; compile-checked examples cover folder-link export/resolution
and MFA login without embedded credentials or live tests; public API and wire
formats remain unchanged; fmt, clippy, tests, rustdoc and the gate print
`GATE PASSED`.

All M8 tasks T-133..T-140 are complete and archived, and the original M8
exit criteria are met. T-138 records the MEGA SDK reference findings in
D-019 and D-020; T-139 corrects stale cipher comments and SDK packet notes;
T-140 updates the security policy and this note to reflect that GitHub
Private Vulnerability Reporting is enabled. T-141 is sliced as a
post-completion protocol bug fix accepting MEGA API_OK `0` responses so live
authenticated `sml` logout succeeds. Live protocol probes and publishing
remain owner actions.

## Later direction (unsliced)

Per D-018, the next milestones are not part of the executable queue until
their decisions and task slices exist:

- **M9 (0.3.0):** resumable transfers, uploads first (in-session pack resume
  before persisted secret checkpoints); download resume only after verified
  range and cipher/MetaMac feasibility (D-019).
- **M10:** server-client notification stream with cancellation, bounded
  reconnect and redacted event types (D-020), after M9.
- **M11:** general share management after a separate protocol decision;
  password-protected links and file versioning are later candidates.
- **Toward 1.0:** additive transport abstraction and fuzzing for untrusted
  parsing.

## Downstream: MegaAccountChecker (separate repository)

Not part of this board and not built from this crate. Planned slices for the
future Rust CLI that consumes `meganz-api-rs`, in ascending order:

- D-01 Inspect a read-only copy of the production SQLite DB and document its
  schema, selection rules and status semantics (never modify production data).
- D-02 Scaffold the CLI crate, configuration, logging to stderr, dry-run mode
  and fail-safe secret handling.
- D-03 SQLite account store: enabled-and-due selection, transactional status
  updates, backups and recovery-safe writes.
- D-04 TOTP code generation (RFC 6238) and login through `meganz-api-rs` with MFA.
- D-05 Check pipeline preserving human-like random delays, bounded
  concurrency, cancellation, retry/backoff and the original result
  classification.
- D-06 Optional TOTP-link and KeePass importers behind explicit flags, with
  synthetic fixtures.
- D-07 Scheduling, single-instance lock, systemd units and BrixS deployment
  artifacts prepared for owner-run console installation.
- D-08 Offline test suite with synthetic DBs and loopback MEGA mock; owner
  handoff runbook and verification checklist.

This downstream work starts only after `meganz-api-rs` 0.1.0 is usable and the
owner confirms the next phase. Q-003 tracks the DB schema prerequisite.
