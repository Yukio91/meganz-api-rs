# Decisions

Accepted decisions that bind future tasks. A contract change requires a new
entry referencing the superseded one and updates to code, tests and canon in
the same change series. Read this file before changing a public contract,
wire format or workflow rule.

| ID | Title | Status |
|---|---|---|
| D-001 | Standalone crate identity and layout | accepted |
| D-002 | Parity scope and staging | accepted |
| D-003 | Crypto primitives and compatibility | accepted |
| D-004 | Async stack, cancellation and timeouts | accepted |
| D-005 | Error model and redaction | accepted |
| D-006 | Auth, MFA code and session secrets | accepted |
| D-007 | Public link session requirement | accepted |
| D-008 | Workflow, worktrees and protected files | accepted |
| D-009 | Versioning and changelog | accepted |
| D-010 | Out of scope for 0.1.0 | accepted |
| D-011 | Repository git identity and GitHub account | accepted |
| D-012 | Crate and repository name | accepted |
| D-013 | Public facade contract and finalized API names | accepted |
| D-014 | Release metadata for 0.1.0 | accepted |
| D-015 | Offline-only test policy | accepted |
| D-016 | 0.2.0 streaming uploads and transfer progress | accepted |
| D-017 | Honest MSRV and lockfile-free consumer checks | accepted |
| D-018 | Post-0.2.0 direction and review dispositions | accepted |
| D-019 | Resumable transfer contract and staging | accepted |
| D-020 | Server-client notification contract and staging | accepted |

## D-001 - Standalone crate identity and layout

- **Status:** accepted (2026-12-27)
- **Context:** The MEGA client was previously prototyped as a workspace crate
  named `megaz` inside a larger folder, alongside a C# account checker.
- **Decision:** Publish the client as the standalone crate `meganz-api-rs`
  (Rust import name `meganz_api_rs`; name finalized by D-012) in its own git
  repository at the repository root, with no workspace members. It is an
  independent protocol implementation whose feature set follows the
  MIT-licensed C# `MegaApiClient`; `LICENSE` keeps the upstream copyright and
  attribution. The account checker is a separate downstream repository and is
  not built from this crate.
- **Consequences:** No dependency on the unmaintained `mega` crate. Checker
  concerns (SQLite, TOTP secret storage, scheduling) never enter this crate.

## D-002 - Parity scope and staging

- **Status:** accepted (2026-12-27)
- **Context:** `MegaApiClient` exposes synchronous/async C# methods over a
  stateful client. A line-by-line port would carry C# exceptions, events and
  blocking constructs into Rust.
- **Decision:** Deliver behavior parity in stages: M0 cryptography (done),
  M1 protocol/transport, M2 auth and account info, M3 node tree and CRUD,
  M4 public links and transfers, M5 facade, integration, docs and release.
  Mirror `MegaApiClient` validation, wire fields, crypto rules and flow
  outcomes; expose idiomatic async Rust methods returning `Result` with typed
  errors. Method names in the parity table are targets finalized in T-117.
  Export share (`s2`) is included because folder download links need it;
  general contact/user sharing management is not part of 0.1.0.
- **Consequences:** Task order follows the board; a missing feature means a
  new board task, not an ad-hoc addition during another task.

## D-003 - Crypto primitives and compatibility

- **Status:** accepted (2026-12-27)
- **Context:** The C# client carries a custom `BigInteger` and hand-written
  crypto wrappers.
- **Decision:** Use maintained RustCrypto crates (`aes`, `aes-gcm`, `hkdf`,
  `hmac`, `pbkdf2`, `sha2`), `num-bigint` for RSA arithmetic, and the
  existing `src/crypto/` implementation as the compatibility baseline.
  Preserve MEGA formats exactly (AES-ECB block key wrapping, AES-CBC zero-IV
  attributes, MEGA file cipher and MetaMac, fingerprint sampling, v1/v2
  password derivation, `^!keys` layout). Never add a home-grown bignum.
- **Consequences:** Format changes require a new decision and golden-vector
  tests; golden vectors never come from real accounts.

## D-004 - Async stack, cancellation and timeouts

- **Status:** accepted (2026-12-27)
- **Decision:** Use `tokio` and `reqwest` with `rustls`. Every public async
  I/O method accepts `&tokio_util::sync::CancellationToken` and propagates it
  to transport and streaming loops. `tokio-util` is added to `Cargo.toml` by
  the first task that needs it (T-102). The HTTP transport owns a configured
  request timeout and bounded retry/hashcash attempts; T-103 adds timeout
  fields to `ClientOptions` with documented defaults. CPU-heavy hashcash
  mining runs through the blocking pool with cancellation checks. No blocking
  calls in async tasks and no fire-and-forget tasks. SQLite (`rusqlite`) is
  for the downstream checker only.
- **Consequences:** A missing cancellation path is a review blocker. Timeouts
  and attempt limits are configurable but always bounded.

## D-005 - Error model and redaction

- **Status:** accepted (2026-12-27)
- **Decision:** Keep the typed `Error` enum; MEGA API errors preserve their
  numeric code and name via `Error::Api { code, name }`. Library code forbids
  `unsafe`, `unwrap`, `expect`, `panic!`, `todo!`, `unimplemented!` and
  `unreachable!`; return typed errors. Transport HTTP failures are mapped to
  a sanitized `Error::Transport` (kind plus static/redacted detail) in T-103,
  replacing `Error::Http(reqwest::Error)` so URLs, query strings (which carry
  `sid`) and response bodies never enter `Display`, `Debug` or logs.
- **Consequences:** T-103 explicitly owns `src/error.rs` and updates tests.
  Errors and tracing events never include secrets or raw response bodies.

## D-006 - Auth, MFA code and session secrets

- **Status:** accepted (2026-12-27)
- **Decision:** The `mfa` login field is the current one-time code, not the
  TOTP shared secret; TOTP secret storage and code generation belong to the
  consumer (the checker). `AuthInfos` holds email, login hash, password key
  and optional MFA code; `LogonSessionToken` holds session id and master key.
  Both redact `Debug` and zeroize owned secret material. v2 derivation is
  selected when prelogin reports version 2 with a non-empty salt; version 1
  otherwise for version 1; other versions return `Error::Unsupported`.
  Missing MFA surfaces the API code `-26` unchanged.
- **Consequences:** No TOTP crate in `meganz-api-rs`. Secret-bearing types are
  tested for redaction.

## D-007 - Public link session requirement

- **Status:** accepted (2026-12-27)
- **Decision:** Public link operations (link resolution, download by URI,
  link export) require an active session, authenticated or anonymous,
  matching `MegaApiClient`'s `EnsureLoggedIn` behavior. Link-only consumers
  call `login_anonymous()` first. A logged-out call returns
  `Error::NotLoggedIn` before any request.
- **Consequences:** Tests cover the not-logged-in error and the anonymous
  flow.

## D-008 - Workflow, worktrees and protected files

- **Status:** accepted (2026-12-27)
- **Context:** Multi-agent work needs one queue, isolated branches and
  conflict protection for shared contract files.
- **Decision:** Follow AgentCanon with three roles (supervisor, developer,
  reviewer), `develop` as integration branch and `main` as release branch.
  The supervisor slices tasks in `docs/TASKS.md` before work starts; work
  happens only on `feat/<slug>` branches in worktrees created by
  `scripts/new-worktree.ps1` from `develop`. Board flow is `planned` ->
  `in-progress` -> `review` -> `done` with claim and close commits; closed
  detail sections move verbatim to `docs/TASKS-ARCHIVE.md`. Protected files
  are supervisor-only unless listed explicitly in `<git-dir>/agent-scope.txt`
  for a task; `scripts/gate.ps1` enforces this and prints `GATE PASSED`.
  `-AllowProtected` is supervisor-only for integrated checks. Reviews are
  capped at two rounds, then escalated. Human approval is required to merge
  unless the operator explicitly enables multi-agent supervisor mode.
- **Consequences:** No direct commits to `main`/`develop` after the bootstrap
  exception recorded in TASKS-ARCHIVE. Machine-local paths never enter
  repository text or scope files (scope files stay untracked in git dir).

## D-009 - Versioning and changelog

- **Status:** accepted (2026-12-27)
- **Decision:** Stay on `0.0.x` during pre-release (bootstrap is `0.0.1`).
  Every app-changing task bumps the patch version assigned by the supervisor
  in `Cargo.toml` and adds the matching top section in `CHANGELOG.md`;
  docs-only and tests-only tasks do neither. M5 release readiness sets
  `0.1.0`, keeps Keep a Changelog format, and prepares the repository for
  GitHub and crates.io. Tagging, pushing and `cargo publish` are human-owned
  steps.
- **Consequences:** Version bumps are bookkeeping, not separate feature tasks.

## D-010 - Out of scope for 0.1.0

- **Status:** accepted (2026-12-27)
- **Decision:** 0.1.0 excludes account registration, payments/billing,
  contact/user sharing management, MFA secret storage and TOTP generation,
  browser/SSO/web-session handling, resumable uploads, and uploads from
  non-seekable streams (file path and in-memory bytes entry points only).
- **Consequences:** Requests for these become new decision records and tasks
  after 0.1.0. D-016 lifts the non-seekable stream and progress-callback
  restrictions for 0.2.0; resumable uploads remain out of scope.

## D-011 - Repository git identity and GitHub account

- **Status:** accepted (2026-12-27)
- **Context:** The workstation serves two GitHub accounts and has a global
  git identity that does not belong to this project. The project is published
  under the GitHub account `Yukio91` (numeric user id `20688341`); the other
  account, `ZettaTrade`, has user id `343847928`.
- **Decision:** Commits in this repository use the repository-local identity
  `Yukio91 <20688341+Yukio91@users.noreply.github.com>` and the repository
  config sets `credential.https://github.com.username = Yukio91` so pushes
  select the right account. GitHub attributes a noreply commit email by its
  numeric id prefix, so the id must be Yukio91's own; `343847928` belongs to
  ZettaTrade and must never be used. The global git config is never changed by
  project tooling or agents; linked worktrees inherit the repository-local
  config. Both bootstrap commits were rewritten to this identity before the
  first push and again after the stale noreply id misattributed them.
- **Consequences:** Never commit under the machine's global git identity or
  override author/committer per command. The repository name and URL are
  recorded in D-012; remaining crates.io metadata stays in Q-001.

## D-012 - Crate and repository name

- **Status:** accepted (2026-12-27)
- **Context:** The initial name `meganz-rs` mirrors the official MEGA GitHub
  organization (`meganz`) and the `-rs` suffix used by official Rust projects,
  so an unofficial client could be mistaken for an official one. The neutral
  alternative `mega-api-rs` does not say which service the API belongs to.
  `meganz-api-rs` and `meganz-sdk-rs` were both unclaimed on crates.io and
  GitHub; `-api-` describes the crate's scope better than `-sdk-` and reads
  less like an official product.
- **Decision:** The crate name is `meganz-api-rs` with Rust import name
  `meganz_api_rs`; the GitHub repository is `Yukio91/meganz-api-rs`
  (`https://github.com/Yukio91/meganz-api-rs`) and the local repository
  directory is `meganz-api-rs`. This supersedes the name in D-001. README and
  package metadata state that the project is unofficial and not affiliated
  with or endorsed by MEGA. The M0 bootstrap commit was rewritten to the final
  name before the first push.
- **Consequences:** Worktrees are named `meganz-api-rs-<slug>`. Publication
  stays human-gated; crates.io author metadata remains open in Q-001.

## D-013 - Public facade contract and finalized API names

- **Status:** accepted (2026-12-29)
- **Context:** D-002 deferred the final method names to T-117. Until T-117 the
  crate exposed the internal `crypto`, `protocol` and `transport` modules, so
  wire DTOs and unredacted crypto helpers were reachable as public API, and
  HTTP-client injection required naming the internal transport type.
- **Decision:** The public modules are `client`, `model`, `error`, `options`
  and `util`; `crypto`, `protocol` and `transport` are private implementation
  layers. `MegaClient` is constructed with `MegaClient::new(ClientOptions)` or
  `MegaClient::with_http_client(ClientOptions, reqwest::Client)` (tests and
  custom HTTP clients); the transport-based constructor is crate-private.
  Crate-root re-exports are `MegaClient`, `DownloadTarget`, `PublicNode`,
  `AccountInfo`, `AuthInfos`, `FileAttribute`, `FileAttributeType`,
  `LogonSessionToken`, `Node`, `NodeType`, `PublicLink`, `PublicLinkKind`,
  `SessionInfo`, `SessionStatus`, `StorageMetrics`, `ClientOptions`, `Error`,
  `TransportErrorKind`, `api_code` and `api_code_name`.
  Final method names (every async I/O method ends with
  `cancel: &CancellationToken`):
  - Session: `auth_infos(email, password, mfa_code, cancel)`,
    `login(email, password, cancel)`,
    `login_with_mfa(email, password, mfa_code, cancel)`,
    `login_with_auth(auth, cancel)`, `login_anonymous(cancel)`,
    `logout(cancel)`; synchronous local state methods `is_logged_in()`,
    `login_with_token(&LogonSessionToken)` and `recovery_key()`.
  - Account: `account_info(cancel)`, `session_history(cancel)`.
  - Nodes and mutations: `nodes(cancel)`, `children(parent, cancel)`,
    `create_folder(name, parent, cancel)`, `rename(node, new_name, cancel)`,
    `move_node(node, destination, cancel)`,
    `delete(node, move_to_trash, cancel)`.
  - Links: `download_link(node, cancel)` returns the URL string for file or
    folder nodes; `node_from_link(&PublicLink, cancel)` returns a full `Node`
    for a file link; `nodes_from_link(&PublicLink, cancel)` returns
    `Vec<PublicNode>` for a folder link (share metadata with redacted debug).
  - Downloads: `DownloadTarget::{Node(&Node), PublicNode(&PublicNode),
    FileLink(&PublicLink)}` feeds `download_to_bytes(target, cancel)`
    (in-memory buffer), `download_to_writer(target, writer, cancel)`
    (streaming `AsyncWrite`, returns plaintext bytes written) and
    `download_to_file(target, destination, cancel)` (temporary sibling file
    atomically renamed after MetaMac verification, returns plaintext bytes
    written).
  - Uploads: `upload_bytes(name, bytes, parent, modification_date, cancel)`
    and `upload_file(path, parent, cancel)` (reads the file into memory and
    derives name and modification date); non-seekable stream uploads remain
    out of scope (D-010).
  - File attributes: `download_file_attribute(node, kind, cancel)` returns
    `Option<Vec<u8>>` in memory and an 8-byte attribute handle is verified
    against the response header.
  Missing or extra behavior versus `MegaApiClient`: exceptions and events are
  replaced by typed `Error` results and cancellation tokens; there is no
  threading/progress callback model; public links are parsed into
  `PublicLink` instead of URI strings; file downloading has an in-memory
  variant plus streaming writer/atomic-file variants; uploads buffer input
  from bytes or a file and do not accept non-seekable streams. No follow-up
  board rows are required for 0.1.0.
- **Consequences:** Wire DTOs and crypto/transport internals can change
  without semver impact; the root exports and method names above are the
  stable 0.1.0 facade contract. `cargo doc` with warnings denied and
  `#![warn(missing_docs)]` keep the public surface documented, and
  `#![forbid(unsafe_code)]` enforces the unsafe-code ban crate-wide. D-016
  adds `upload_reader`, the `*_with_progress` variants and the root
  `TransferProgress` export for 0.2.0 without changing any signature above.

## D-014 - Release metadata for 0.1.0

- **Status:** accepted (2026-12-29)
- **Context:** Q-001 asked for the crates.io author strings and copyright line
  before release readiness could be completed. The repository name, crate
  name and commit identity were already fixed by D-011 and D-012.
- **Decision:** `Cargo.toml` declares `authors = ["Yukio91"]` without an
  email address. `LICENSE` keeps `Copyright (c) 2026 meganz-api-rs
  contributors` alongside the upstream gpailler attribution. Preparing
  version `0.1.0`, CI and package metadata is allowed; creating the GitHub
  repository, pushing, tagging and `cargo publish` remain owner-only actions.
- **Consequences:** Package metadata carries the owner name only; no noreply
  email is published in the author field. T-120 completes locally without
  publishing or pushing.

## D-015 - Offline-only test policy

- **Status:** accepted (2026-12-29)
- **Context:** Q-002 asked whether 0.1.0 keeps all tests offline or adds
  environment-gated live smoke tests against a dedicated account.
- **Decision:** All automated tests, gate runs and CI jobs stay strictly
  offline and deterministic. Tests use loopback HTTP servers and synthetic
  fixtures only; no live MEGA accounts, credentials or opt-in live tests are
  added to the repository.
- **Consequences:** CI requires no secrets and can run on every push and pull
  request. Any manual live validation is an owner-run activity outside the
  automated test suite.

## D-016 - 0.2.0 streaming uploads and transfer progress

- **Status:** accepted (2026-12-30)
- **Context:** 0.1.0 `upload_file` reads the whole file into memory and every
  upload retry restarts a buffered plaintext source; non-seekable inputs and
  progress reporting were excluded by D-010 and D-013. The 0.2.0 scope keeps
  every 0.1.0 method signature valid while adding bounded-memory streaming
  and additive progress variants.
- **Decision:** Keep `upload_bytes`, `upload_file`, `download_to_bytes`,
  `download_to_writer` and `download_to_file` signatures unchanged and add
  the following public contract.
  - **Reader upload.**
    `upload_reader<R: AsyncRead + Unpin>(&self, name: &str, reader: &mut R,
    size: u64, parent: &Node, cancel: &CancellationToken) -> Result<Node,
    Error>` (`tokio::io::AsyncRead`) validates the name, parent and session
    and checks cancellation before any read or request. `size` is the exact
    plaintext length. Attributes carry the name only: no
    `c` fingerprint and no modification date are derived from a non-seekable
    source. A source that ends before `size` bytes or yields any byte beyond
    `size` returns `Error::Upload` with a static message; reader I/O failures
    return `Error::Io`. A non-seekable source is never rewound: `u` and `p`
    use the normal API transport policy, but any retryable pack response
    (`-3`, `-4`, `-5`) or pack transport failure returns that error
    immediately with no upload-level retry. Before `p` is sent, any source,
    cipher, pack or cancellation failure returns without sending `p`, so no
    file node is created.
  - **Bounded memory.** `upload_reader` and `upload_file` hold at most one
    encrypted pack, one plaintext read chunk and cipher scratch space. Pack
    boundaries follow `ClientOptions::chunks_pack_size` as today; a positive
    default/configured pack size therefore bounds memory independently of
    file size. `chunks_pack_size = -1` explicitly requests one pack for the
    whole file and opts out of the bounded-memory guarantee.
  - **File upload.** `upload_file` keeps its signature, node name,
    modification date and `c` fingerprint semantics, but reads the file in
    bounded chunks through the streaming engine instead of buffering it;
    fingerprint sampling uses seeked reads. Whole-upload retries reopen or
    seek the file to byte 0 and repeat under the same attributes with fresh
    file key/IV, bounded by `max_attempts` and backoff as before. A file
    shorter or longer than its metadata size returns `Error::Upload` without
    sending `p`; metadata, open and read failures return `Error::Io`.
    `upload_bytes` remains the in-memory entry point with its existing
    retry/reopen behavior.
  - **Progress type.** `TransferProgress` lives in `model` and is re-exported
    at the crate root. It is `#[derive(Debug, Clone, Copy, PartialEq, Eq)]`
    with private fields and public `const fn transferred(&self) -> u64`,
    `total(&self) -> u64` and `is_complete(&self) -> bool` accessors; it
    carries only byte counts.
  - **Progress methods.** Additive variants place a synchronous observer
    immediately before `cancel`:
    `download_to_bytes_with_progress(target, progress, cancel)`,
    `download_to_writer_with_progress(target, writer, progress, cancel)`,
    `download_to_file_with_progress(target, destination, progress, cancel)`,
    `upload_bytes_with_progress(name, bytes, parent, modification_date,
    progress, cancel)`, `upload_file_with_progress(path, parent, progress,
    cancel)` and `upload_reader_with_progress(name, reader, size, parent,
    progress, cancel)`, where `progress: impl FnMut(TransferProgress)`.
    The observer runs inline, is never spawned, and must return promptly;
    existing methods delegate with a no-op observer.
  - **Progress semantics.** `transferred` counts plaintext bytes and `total`
    is the declared size for uploads or the `s` value from `g` for
    downloads, with `0 <= transferred <= total`. Each attempt delivers an
    initial `0/total` snapshot after validation and, for downloads, after `g`
    resolution, before data transfer begins; updates are delivered only when
    the value changes: after each successful plaintext write for downloads
    and after each accepted upload pack for uploads. Updates are
    non-decreasing within one attempt. `transferred == total` means all
    plaintext bytes were written or all packs accepted, not that verification
    or node creation succeeded: the last snapshot can precede the upload `p`
    request or the download MetaMac check, and failure afterwards emits no
    further snapshot. A zero-byte transfer delivers exactly one `0/0`
    snapshot. Whole-upload retries start the next attempt with a fresh
    `0/total` snapshot, so values may decrease between attempts; within an
    attempt the final `total/total` snapshot is delivered at most once. After
    `Error::Cancelled` or any error returns, no further snapshot is
    delivered. Progress callbacks never include names, keys, URLs or
    plaintext, and no client lock is held while invoking the observer.
- **Consequences:** D-010 and D-013 are amended only for the additive 0.2.0
  upload and progress APIs; resumable uploads, contact sharing and other
  0.1.0 exclusions remain out of scope. No new dependency is required.
  T-125..T-128 implement this contract; wire formats and crypto layouts are
  unchanged.

## D-017 - Honest MSRV and lockfile-free consumer checks

- **Status:** accepted (2026-12-30)
- **Context:** T-123 restored a Rust 1.80-compatible `Cargo.lock` and CI
  checked the locked crate on 1.80.0, but a committed lockfile does not
  constrain downstream consumers. A fresh external crate with no lockfile
  resolves the current dependency graph from crates.io, where `url`/`idna`
  select `icu_provider 2.4.0` and `icu_* 2.4.0`; those crates use edition 2024
  and declare `rust-version = 1.88`. The 2026-12-30 probe fails on Rust 1.80
  at manifest parsing (`feature edition2024 is required`) and the resolved
  graph requires Rust up to 1.88, so the 1.80 claim was wrong for real
  consumers.
- **Decision:** Declare the verified fresh-resolution minimum as
  `rust-version = "1.88"` in `Cargo.toml` and keep all active MSRV text in
  README, AGENTS.md, rustdoc and CI in agreement with it. Regenerate
  `Cargo.lock` on stable and keep the MSRV CI job on 1.88.0 using `--locked`.
  Add a CI lockfile-free downstream consumer job that creates a temporary
  crate depending on `meganz-api-rs` by path with no lockfile and runs
  `cargo check` on 1.88.0 and stable. Do not upper-pin transitive dependencies
  to preserve an older MSRV; raise `rust-version` honestly when the dependency
  graph's minimum increases.
- **Consequences:** Consumers must use Rust 1.88 or newer unless they pin
  older compatible dependency versions in their own lockfile. A locked
  checkout on 1.80 now fails early while Cargo parses `icu_provider 2.4.0`
  (edition 2024 required), and the root manifest declares
  `rust-version = "1.88"`. CI proves both the locked crate and a fresh
  lockfile-free consumer on the declared MSRV. Dependency updates that raise
  the transitive minimum require raising `rust-version` and the active MSRV
  text together.

## D-018 - Post-0.2.0 direction and review dispositions

- **Status:** accepted (2027-01-01)
- **Context:** An external review of the 0.2.0 release recommended resumable
  transfers, server-client notifications, general share management, file
  versioning, an injectable HTTP-client trait, session serialization,
  throughput/ETA in `TransferProgress`, feature-gated live tests, fuzzing,
  `SECURITY.md`, changelog/example expansion and additional CI checks. Some
  suggestions are already implemented or conflict with accepted decisions
  (D-013, D-015, D-016); others are protocol projects that need a wire and
  secret-state contract before public API work.
- **Decision:** Sequence post-0.2.0 work as follows:
  - **M8 (preparation, no public API change):** add `SECURITY.md` with private
    vulnerability reporting, add a pinned dependency advisory scan to CI,
    record accepted protocol decisions for resumable transfers and
    server-client notifications, and add examples for existing folder-link
    and MFA flows.
  - **M9 (0.3.0):** resumable transfers, uploads first. Evaluate in-session
    resume of accepted upload packs separately from persisted cross-process
    checkpoints; persisted state is secret-bearing and requires an explicit
    encryption/zeroization contract. Download resume waits for verified
    server range support and cipher/MetaMac continuation feasibility. Do not
    model in-progress upload state with a node handle (no node exists before
    `p`) or add direct `Serialize`/`Deserialize` to secret types.
  - **M10:** server-client notification stream behind its recorded decision,
    with cancellation, bounded reconnect/backoff, explicit cache-invalidation
    expectations and redacted event types. Build it after M9; it is not part
    of `MegaApiClient` parity.
  - **M11:** general share management (user/contact shares and permission
    changes) after a separate protocol decision. Password-protected folder
    links and file versioning remain later candidates pending protocol
    research.
  - **Toward 1.0:** consider an additive transport/client abstraction and fuzz
    targets for untrusted protocol and key parsing; keep existing facade
    signatures valid until a contract decision says otherwise.
- **Consequences:** M8 tasks T-133..T-137 are sliced in `docs/TASKS.md`;
  M9, M10 and M11 have no executable tasks until their decisions and task
  slices exist. Live tests stay owner-run outside the automated suite and CI
  (D-015); `TransferProgress` stays a byte-count snapshot (D-016) and any
  throughput/ETA calculation lives in consumer code or examples. Secret
  session/auth types keep no serde implementation, and replacing
  `with_http_client` is deferred. `CHANGELOG.md` already follows Keep a
  Changelog, so no process migration is required. M8 changes no public API,
  wire format, runtime behavior or version.

## D-019 - Resumable transfer contract and staging

- **Status:** accepted (2027-01-01)
- **Context:** 0.2.0 uploads and downloads still restart the whole transfer
  when an attempt fails. Resumability touches secret transfer state and
  server behavior that the current offline test suite cannot verify, so the
  scope and safety constraints must be fixed before M9 is sliced.
- **Decision:** Record the current flows and stage resumability as follows.
  - **Current upload flow.** `u` with `{"a":"u","s":size}` reserves a
    temporary upload URL (`p`), treated as secret: `UploadUrlResponse`
    redacts it in `Debug` and errors never include it. Each attempt generates
    a fresh random 16-byte file key and 8-byte IV, encrypts with the chunked
    AES-CTR file cipher, packs chunks according to `chunks_pack_size`, POSTs
    raw encrypted packs to `<upload_url>/<offset>`, accepts an empty body as
    an acknowledgement and keeps the 27-byte completion handle returned by
    the upload response. Only after all packs are accepted does `p` send the
    completion handle, encrypted attributes and master-key-encrypted full
    key (file key, IV and MetaMac) to create the file node. No node handle
    exists before `p` succeeds; an in-progress upload is never modelled with
    a `node_id`. Retryable pack codes (`-3`, `-4`, `-5`) and pack-POST
    transport errors restart `upload_bytes`/`upload_file` from byte 0 with a
    fresh URL and key material; `u` and `p` errors go through the normal
    request retry policy and then fail the attempt without a whole-upload
    restart. Reader uploads do not retry at the upload level. Progress
    snapshots reset per whole-upload attempt (D-016).
  - **Current download flow.** `g` returns a download URL and size; the
    client streams ciphertext through `FileCipher::decrypt(file_key, iv,
    size, meta_mac)`. The cipher initializes its AES-CTR block counter once
    at zero and increments it continuously for every 16-byte block across the
    whole file; at a chunk boundary the completed chunk MAC is folded into
    the file MAC and the per-chunk MAC is reseeded from the IV. MetaMac is
    verified only in `finish()`; a mismatch returns
    `Error::ChecksumMismatch`.
    `download_to_file` writes a sibling temporary file and atomically renames
    it over the destination only after EOF, MetaMac verification and flush;
    any failure or cancellation removes the temporary file and leaves the
    destination untouched. There is no Range request or resumable download
    today.
  - **Stage 1 - in-session upload resume (M9 first).** Evaluate resuming
    accepted packs within the same process and session, reusing the reserved
    upload URL, file key, IV, cipher/pack position and completion handle once
    the server confirms an accepted pack boundary. This stage needs no
    persistence format and no cross-process serialization; its public API
    and progress semantics are defined in M9 task slices after Q-004.
  - **Stage 2 - persisted upload checkpoints (M9 second, if Stage 1 is
    viable).** Evaluate cross-process checkpoints separately. A checkpoint is
    secret-bearing state: temporary upload URL, file key, IV, MetaMac or
    sufficient cipher state, completion handle once issued, accepted offset
    and pack boundaries, target parent/attributes and session identity.
    Persistence requires an explicit opt-in encrypted export/import contract
    or a consumer-supplied secret store, with authenticated encryption,
    versioning, zeroization and redaction; do not add direct
    `Serialize`/`Deserialize` to `LogonSessionToken`, `AuthInfos` or other
    secret types. A checkpoint must not fabricate a `node_id` before `p`;
    resuming after an uncertain `p` requires proven completion semantics to
    avoid duplicate nodes.
  - **Stage 3 - download resume (gated).** Do not slice download-resume
    implementation until Q-004 verifies server Range support and a safe
    cipher/MetaMac continuation design is accepted. Resume must preserve the
    exact AES-CTR block counter position (or the accumulated block count that
    determines it) and the per-chunk/file-MAC state at a chunk boundary;
    restarting at a chunk boundary alone is insufficient because the CTR
    counter does not reset there. Final MetaMac verification stays mandatory,
    and atomic destination replacement and temporary-file cleanup are
    preserved. Until then, restart downloads from byte 0.
  - **Cross-cutting constraints.** Offline deterministic tests remain
    mandatory (D-015); live probes are owner-run and never part of tests, CI
    or the gate. New state types must redact URLs, keys, MetaMacs and
    completion handles in `Debug`/errors, zeroize owned secrets and log no
    secret material. `TransferProgress` remains a pure byte-count snapshot
    (D-016; no throughput/ETA); any resume progress behavior is decided in the
    M9 task slice. Existing method signatures and whole-transfer retry
    behavior stay unchanged until that slice is accepted.
- **Reference SDK addendum (MEGA SDK master, not live-verified).** The
  following records how the MEGA SDK reference client implements transfer
  retry and resume. It is research context for Q-004 only: none of it was
  observed against a live server, and it does not change the current flows,
  staged scope or safe defaults above.
  - **Upload reservation (`u`).** The SDK sends `u` with `ssl=2`, `v=3`,
    `s=<size>` and optional `t` (target folder handles or target email); the
    response supplies one temporary URL in `p` for HTTP uploads plus `ip`
    address hints. The SDK caches that URL on the transfer and reuses it for
    every pack POST of the attempt. The crate currently sends only
    `{"a":"u","s":size}`.
  - **Pack POST format and responses.** A pack is POSTed to
    `<tempurl>/<offset>?d=<base64 of the XOR-CRC of the pack ciphertext>`
    (the CRC is computed over the encrypted pack, not the plaintext). A
    one-byte `0` body acknowledges a non-final pack; a 36-byte
    (`UPLOADTOKENLEN`) body is the final upload token used as the binary `h`
    value in `p`. Any other numeric body is an error code. There is no
    offset-query request in the SDK; the client tracks the confirmed
    position from acknowledgements. The crate currently expects a
    base64-encoded 27-byte completion handle sent as `h`; the live server's
    token encoding and length need a probe before any reuse.
  - **Pack errors, retries and restarts.** A `-14` (`API_EKEY`) pack body
    retries the same pack request after incrementing an error counter and
    hands the transfer to the normal transfer-failure path once the counter
    exceeds 4. A `-4` (`DAEMON_EFAILED`) pack body restarts the upload: the
    SDK clears the URL, chunk MACs and upload token, resets the position and
    progress to zero, requests a fresh `u` URL and keeps the transfer key
    and CTR IV, so the same ciphertext is re-sent from byte 0. Other numeric
    pack errors pass that code to the transfer failure path, which follows
    the normal retry policy. A completion token arriving with incomplete
    chunk-MAC coverage triggers the same full restart. Transport errors and
    HTTP `429`/`503` back off and retry the request; HTTP `403`/`404`
    discard the URL and restart; HTTP `509` reports overquota; status 0
    re-prepares the request.
  - **Upload URL lifetime.** The SDK discards temporary URLs after
    `TEMPURL_TIMEOUT_TS` of 172500 s (~47.9 h) without transfer activity;
    for PUT this clears chunk MACs, upload token and position, so the upload
    restarts from byte 0 with a fresh `u` URL and the same key/IV.
  - **Completion request (`p`) and errors.** The SDK sends `p` with `v=4`,
    `sm=1`, parent `t` and an `n` array entry carrying `h` (upload token),
    `t=0`, `a` (encrypted attributes) and `k` (encrypted file key). The
    response may contain an `e` field with a sparse array or object of
    per-node error codes (`[]` means success) and an optional `fh` mapping.
    The SDK does not automatically retry `p` with the same upload token. A
    `p` failure with `-9` (`API_ENOENT`, storage server unavailable) while
    no temporary URL is held and the upload fail count is below 16 defers
    the transfer and re-uploads from scratch with a fresh `u` URL. Whether
    the live server accepts a repeated `p` with the same token, whether
    completion handles expire or can be reused, and whether there is a
    duplicate-safe way to find an already created node remain open.
  - **Download ranges and URL refresh.** The SDK does not send an HTTP
    `Range` header. It requests `<tempurl>/<start>-<end>` with an inclusive
    end suffix, reuses one `g` URL for the chunks of a transfer, and
    re-issues `g` when the URL is discarded. For GET, an idle timeout of
    172500 s or a position of zero discards the URL without clearing
    position or chunk MACs, so the next request resumes from the confirmed
    position with a new `g` URL. Each response must deliver exactly the
    requested byte count; a short or long response is treated as an
    `Invalid chunk size` read error and retried. A size returned by `g` that
    differs from the known node size updates the transfer size and emits a
    node-size-mismatch event. Whether the live server supports HTTP `Range`
    and which status codes or headers it returns remain open.
  - **Cipher continuation and MetaMac.** The SDK derives the AES-CTR block
    counter from the absolute file position (`pos / 16`), not from the
    chunk start, so a resumed request can continue at any 16-byte-aligned
    position, including inside a partially downloaded chunk. Per chunk it
    keeps a MAC value, a partial byte offset and a finished flag; finished
    chunks can be condensed into a folded prefix. The chunk MAC map is
    serialized in the SDK transfer cache and the final folded MAC is
    compared with the node MetaMac, with a mismatch clearing chunk MACs and
    failing as `API_EKEY`. There is no separate whole-file hash on the wire.
    Whether the encrypted object and URL stay immutable and how the server
    treats truncated or oversized responses beyond the length check remain
    live-probe questions.
- **Consequences:** Q-004 records the wire questions blocking M9 slicing
  beyond in-session upload design; resolved answers move into this decision
  and any superseding contract. D-018 remains the milestone sequence, with
  downloads deferred behind evidence rather than assumed protocol support.
  The existing `FileCipher` module comment and `crypto.md` state that the
  block counter restarts per chunk; that description is inaccurate and needs
  a separate docs follow-up outside T-135.

## D-020 - Server-client notification contract and staging

- **Status:** accepted (2027-01-01)
- **Context:** 0.2.0 has no server-client (`sc`/`wsc`) event channel: callers
  observe remote changes only by refetching nodes. M10 will add an additive
  event stream after M9 (D-018). The protocol has session-bound long-poll
  state, opaque cursors and many event families; this decision fixes what is
  verified today, what needs an owner-run live probe, and the boundary of the
  M10 contract before any task is sliced.
- **Verified protocol facts** (MEGA SDK master and current crate behavior;
  no live probe):
  - **Session and transport.** Events require an authenticated account
    session. The SDK sends an empty POST to the API root's `wsc` endpoint
    with query parameters `sn=<cursor>`, `isn=1`, `h=1` and
    `sid=<base64(session id)>`; `h=1` requests HTTP 103 heartbeats while the
    long poll waits. A response field `w` supplies an alternate poll URL used
    for the next request until cleared; it is session-bound and treated as
    secret. The SDK reference uses a 20 s heartbeat timeout before the
    response starts, a 40 s request timeout after it starts, and retries with
    capped exponential backoff. The separate `sc?c=50` user-alert catch-up
    request is not part of this channel.
  - **Envelope.** A successful `wsc` response is a JSON object with optional
    `w` (alternate poll URL), `ir` (integer; `1` means more batches follow,
    `0` or absent means the last batch), `a` (array of action packets) and
    `sn` (new sequence cursor, guaranteed last except on the `c=50` channel).
    The cursor is an 8-byte handle encoded as base64 (`SCSN::setScsn`); `f`
    responses also carry `sn`. The current crate's `GetNodesResponse` ignores
    `sn`.
  - **Action packets.** Each packet is an object whose first field `a` is the
    event type. Optional `i` is the originating client's session id (read
    only to detect self-originating events; the SDK skips those except `d`
    and `t`); optional `st` is an opaque sequence tag used to order packets
    against in-flight request responses; `isn` is read and ignored. Observed
    node-affecting types are `t` (node addition), `u` (node update: handle
    `n`, optional owner `u`, encrypted attributes `at`, timestamp `ts`), `d`
    (node deletion) and `s`/`s2` (share addition/update/revocation). Many
    other families exist (contacts, file/user attributes, public link
    handles, pending contacts, account/payment/quota, chats, sets, pending
    keys, etc.); their payloads carry handles and encrypted strings and are
    not needed for a node-invalidation stream in M10.
  - **Errors.** An HTTP 200 body may be a bare JSON error number rather than
    an object. The SDK distinguishes `-3` (`API_EAGAIN`, retry), `-4`
    (`API_ERATELIMIT`, too many requests), `-6` (`API_ETOOMANY`, too many
    pending updates: stop the channel and reload the full node tree with
    `f`), `-15` (`API_ESID`, bad session: stop the channel) and `-16`
    (`API_EBLOCKED`, blocked: stop the channel); folder-link `-9` handling
    does not apply to account sessions. HTTP failures are retried with
    capped backoff while the channel is active; unexpected bodies or unknown
    error codes stop the channel.
- **Decision: M10 staging and contract.** M10 is an additive, opt-in event
  stream API; it is not a `MegaApiClient` parity requirement and adds no
  required behavior to existing methods. Its task slices must implement
  these boundaries:
  - **API shape.** A caller-driven stream that yields typed events from an
    authenticated session. It requires an active session
    (`Error::NotLoggedIn` before login/logout) and excludes anonymous and
    folder-link sessions until Q-005 proves they are safe; existing
    `nodes()`/`children()` remain the only way to read node data.
  - **Ownership and cancellation.** No fire-and-forget tasks: the library
    must not spawn an unowned background poller. The consumer awaits the
    next event or polls the stream inside its own task with a
    `CancellationToken`; cancellation aborts the in-flight long poll,
    releases transient state and returns `Error::Cancelled` or end-of-stream
    without leaking work. Dropping the stream must also stop polling.
  - **Cursor and reconnect.** The stream keeps the event sequence cursor in
    memory for the lifetime of the session/stream, seeded from `f`'s `sn` or
    the first poll as decided in M10 slices. Reconnects use bounded
    exponential backoff with a cap and honor cancellation; `-3`/`-4`/HTTP
    failures/transport errors retry with backoff, `-15` and `-16` stop
    permanently and surface a sanitized error, and `-6` or any detected
    cursor gap triggers a full node/user-state refetch before resuming. No
    unbounded buffering: at most a bounded current batch is held, and a
    consumer that stops reading naturally stops polling.
  - **Events and redaction.** Public event types are secret-free and
    redacted in `Debug`: only a typed kind and safe identifiers (for example
    node handles or share handles) may be exposed. Raw action packets,
    encrypted attributes, keys, session ids, the cursor, `st` tags and the
    `w` poll URL stay internal and never appear in `Debug`, errors, logs or
    public events. Unknown families map to an opaque/ignored outcome without
    echoing payloads; `i` self-originating packets may be skipped or marked
    only if Q-005 confirms the marker is reliable.
  - **Cache invalidation.** Events are invalidation hints, not a replicated
    node database. On any node or share event the client invalidates cached
    node state (`NodeCache`, including the trash root) and, for relevant
    user/keys events, the cached `^!keys` state; the consumer must re-fetch
    `nodes()`/`children()` to obtain current decoded nodes. Duplicate or
    coalesced events are harmless and idempotent. The stream must clearly
    signal when the local view may be stale (reconnect gap, `-6` reload,
    unknown family) so callers know to refetch. M10 does not mutate or
    decrypt the node cache from events unless a later task slice proves it
    from Q-005.
  - **Out of scope for M10.** User alerts (`sc?c=50`), WebSocket transport,
    chat/contact/account UI streams, persistent event history, and a full
    local tree cache with incremental apply. Offline deterministic loopback
    tests remain mandatory (D-015); live probes are owner-run, outside tests,
    CI and the gate.
- **Reference SDK addendum (MEGA SDK master, not live-verified).** The
  following adds implementation detail from the MEGA SDK reference client to
  the facts above; where it refines the summary facts (`i` as a per-session
  client-instance id and `isn` as an interim cursor), it reflects the SDK
  source. It is research context for Q-005 only and does not change the M10
  contract or safe defaults.
  - **Poll request URL and authentication.** The SDK sends an empty POST to
    `wsc?sn=<cursor>&isn=1&h=1` under the API root. Account sessions append
    `&sid=<base64(session id)>`; folder-link sessions append `&n=<public
    folder handle>` and suppress both `sid` and write auth. Password-manager
    and VPN client types additionally request partial action packets;
    ordinary account clients do not. If the previous response carried `w`,
    the SDK uses that URL as the base for the next poll request and appends
    the same query/auth suffix. Whether anonymous, MFA and business sessions
    behave the same and whether folder-link polling is safe remain open.
  - **`w` handling.** `w` overwrites the SDK's alternate poll URL; it is
    cleared on session reset, logout or catch-up switch. A response with
    HTTP 500 on the `w` URL is logged as a dedicated event and then follows
    the normal HTTP failure/backoff path. The lifetime of `w` and the
    conditions under which the server rotates or drops it are not defined
    by the SDK.
  - **Cursor stop and backoff rules.** `sn` is stored as an 8-byte handle
    encoded in base64; `f` supplies the initial cursor and each ordinary
    batch ends with `sn`. On HTTP 200 the SDK stops the channel and clears
    the cursor for `-15` (`API_ESID`), folder-link `-9` (`API_ENOENT`), `-6`
    (`API_ETOOMANY`, followed by a forced `fetchnodes(nocache=true)`), and
    an unrecognized or non-JSON body. An SSL validation failure in the
    failure state also stops the channel unless SSL retry is enabled.
    `-3`/`-4` keep the cursor and retry after backoff; `-16` reports the
    account blocked and blocks the client. HTTP failures, including 500,
    clear the request and retry with capped exponential backoff while the
    channel is active. Behavior for old, foreign or missing cursors is not
    described and remains open.
  - **Timeouts and heartbeats.** The SDK allows 20 s (200 ds) before any
    response bytes arrive and 40 s (400 ds) once a `wsc` response has
    started; any HTTP 1xx, including 103 heartbeats, refreshes the last-data
    timestamp. On timeout the request is reset and retried with backoff. The
    general request timeout is 120 s and the network timeout 600 s. The SDK
    comment mentions roughly 10 s server heartbeats, while the pre-response
    timeout constant is 20 s; the server's actual heartbeat cadence and idle
    hold time remain live-probe questions.
  - **`ir`, `st` and `isn`.** `ir:1` marks that more action-packet batches
    follow; the SDK uses it for spoonfeeding during `f` but notes that the
    mechanism is unreliable for `-6` catch-up. `st` orders action packets
    against in-flight client-server commands and can be ignored by a
    consumer that does not interleave its own commands. `isn` is an interim
    cursor: the SDK applies it only after composite operations complete (`d`
    plus `t` for a move, `s` plus `t` for a new share) and otherwise waits;
    `sn` remains the committed cursor.
  - **Self-originating packets and composite operations.** The `i` field is
    compared with the SDK's random per-session client-instance id, not the
    account session id; matching packets are skipped except `d` and `t`
    (kept for move compatibility). Node-affecting families include `t`
    (addition), `u` (update), `d` (deletion, with `m:1` marking a move
    operation) and `s`/`s2` (share changes); after `s` the SDK merges new
    share keys, and `^!keys` updates go through its key manager. A single
    logical change can span multiple packets or batches, so event consumers
    must treat the stream as coalescible invalidations.
  - **Malformed or truncated responses.** In streaming mode the SDK logs
    `Incompleted SC response` when the last transport part arrives before
    the JSON completes and `Superfluous SC response` when the JSON finishes
    before the last transport part; both clear the parser and reset the poll
    request. Malformed JSON in streaming mode also clears the parser and
    resets the request, whereas a non-JSON HTTP 200 body goes through the
    error handler above and stops the channel. The crate does not implement
    `wsc` yet.
- **Consequences:** Q-005 lists the wire unknowns that block M10 slicing
  beyond this contract. Safe default until answered: no event channel in the
  crate; consumers keep refetching nodes explicitly. Resolved answers move
  into this decision or a superseding one before implementation tasks are
  issued. D-018 keeps M10 scheduled after M9.
