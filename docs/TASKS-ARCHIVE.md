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

### T-103 - HTTP API transport core

- **Status:** done. Canon: commits `3d2c8bf` and `c53763e` on `feat/http-transport-core`; 12 new tests (10 transport, 1 error, 1 options), 74 total; gate `GATE PASSED`; version 0.0.5.
- **Milestone:** M1.
- **Blocker:** T-101, T-102, T-121.
- **Scope:** `src/transport/mod.rs`, `src/transport/http.rs`,
  `src/error.rs` (replace `Error::Http(reqwest::Error)` with sanitized
  `Error::Transport { kind, detail }` per D-005), `src/options.rs` (add
  bounded request/connect timeout fields with defaults), `src/lib.rs`
  (transport exports if needed), `Cargo.toml`/`Cargo.lock` (version bump
  and test feature/dev dependency only if needed for loopback tests),
  module tests and/or `tests/http_transport.rs`. Owns version bump 0.0.5.
- **Acceptance:**
  - `HttpTransport` is built from `ClientOptions` and supports an injectable
    reqwest client/base URL for tests; sequence `id` starts at 0, increments
    per request and wraps at `u32::MAX` (wrap covered without sending 2^32
    requests); every request appends `id`, `ak`, optional `sid` and
    per-request query args with URL-encoded values.
  - Request body is `[request]` JSON with an `application/json` content type
    via `protocol::encode_request`; responses decode through
    `protocol::decode_response`.
  - `ClientOptions` gains bounded request and connect timeout fields with
    documented defaults; the transport builds its reqwest client with those
    timeouts.
  - Status mapping: HTTP 500 `Server Too Busy` -> `Error::Api(-3)`, HTTP 402
    with `X-Hashcash` -> `Error::Api(-27)`, other non-2xx -> sanitized
    `Error::Transport`; errors never include URL, query string (`sid`),
    headers or response body in `Display`/`Debug`.
  - One request attempt enforces cancellation before send and while reading
    (`Error::Cancelled`) and maps request/connect timeouts to a typed
    `Error::Transport` timeout kind.
  - Loopback `127.0.0.1:0` tests only, deterministic without sleeps for
    synchronization, cover query params, sequence id increment/wrap, body,
    success/error forms, status mapping, timeout, cancellation and
    redaction.
- **Notes:** single-attempt transport only; retries and hashcash solving are
  added by T-122. No high-level client state or DTOs beyond envelope;
  response DTO parsing stays in `protocol`.

### T-104 - Auth and account protocol DTOs

- **Status:** done. Canon: commits `ce1c8d2` and `3447983` on `feat/auth-account-dtos`; 21 new tests, 112 total; gate `GATE PASSED`; version 0.0.7.
- **Milestone:** M2.
- **Blocker:** T-101.
- **Scope:** `src/protocol/auth.rs`, `src/protocol/account.rs`,
  `src/protocol/mod.rs`, module tests. No client state or transport. Owns
  version bump 0.0.7.
- **Acceptance:**
  - Serde DTOs with exact wire names for `us0` (prelogin: `user`; response
    `v`, `s`), `us` (login: `user`, `uh`, optional `mfa`; response `k`,
    `privk`, `csid`, optional `tsid`), `sml` logout, `up` anonymous login
    (`k`, `ts`), `uq` account info (`strg`, `xfer`, `pro`; response `mstrg`,
    `cstrg`, `cstrgn`), and `usl` session history (`x:1`; response rows).
  - Optional fields are omitted on serialize when absent and tolerated on
    deserialize where the reference allows them.
  - Unit tests serialize requests to exact JSON objects and deserialize
    synthetic fixtures, including missing-field and malformed-shape errors;
    no real credentials.
- **Notes:** DTOs stay data-only; decryption and state live in T-105/T-106.

### T-105 - Session lifecycle and credential derivation

- **Status:** done. Canon: commits `dfee196` and `362d933` on `feat/session-lifecycle`; 16 new tests, 128 total; gate `GATE PASSED`; version 0.0.8.
- **Milestone:** M2.
- **Blocker:** T-103, T-104, T-122.
- **Scope:** `src/client/mod.rs`, `src/client/session.rs`, `src/model/mod.rs`,
  `src/model/auth.rs`, `src/protocol/envelope.rs` (string payloads for `up`),
  `src/lib.rs` (exports for client/model), tests. Owns version bump 0.0.8.
- **Acceptance:**
  - `AuthInfos` / `LogonSessionToken` types redact `Debug`, zeroize owned
    secrets, and clear `Display`; derivation selects v2 when prelogin `v ==
    2` with non-empty salt, v1 for `v == 1`, `Unsupported` otherwise.
  - Login flow: prelogin -> login request with `uh` and optional `mfa` code
    -> decrypt `k` with password key -> decrypt/parse `privk` -> RSA-decrypt
    `csid` -> 43-byte base64url session id; state committed only on complete
    success.
  - `login_with_token` restores without network; `login_anonymous` performs
    `up` + `us` and marks the session anonymous; `logout` sends `sml` only
    for authenticated sessions and clears all session/key/cache state;
    `recovery_key` returns base64url master key only for authenticated
    sessions; `AlreadyLoggedIn`/`NotLoggedIn` guards enforced.
  - Loopback mock tests cover v1 and v2 derivation (with fixed synthetic
    vectors), MFA code transmission, wrong-credential API error, anonymous
    login, token restore, logout and guards; tests assert secrets absent
    from `Debug`/errors.
- **Notes:** TOTP generation is not included (D-006). Session wiring exposes
  what T-106/T-109/T-113 need.

### T-106 - Account information and session history

- **Status:** done. Canon: commit `9291c89` on `feat/account-info-session`; 8 new tests, 136 total; gate `GATE PASSED`; version 0.0.9.
- **Milestone:** M2.
- **Blocker:** T-104, T-105.
- **Scope:** `src/client/account.rs`, `src/client/mod.rs`,
  `src/model/account.rs`, `src/model/mod.rs`, tests. Owns version bump
  0.0.9.
- **Acceptance:**
  - `account_info()` sends `uq` and returns `AccountInfo` with total/used
    quota and typed storage metrics per node id (`bytes`, `files`,
    `folders`), matching `references/protocol.md`.
  - `session_history()` sends `usl` with `x:1` and returns typed session
    entries with timestamps (Unix seconds), client, IP, country, status
    flags `CURRENT`/`ACTIVE`/`EXPIRED` per reference rules; malformed rows
    return `Error::UnexpectedResponse`.
  - `SessionInfo` `Debug` redacts session id; validation of missing fields
    covered; loopback mock tests for both requests and fixture parsing.
- **Notes:** no extra endpoints (no session termination).

### T-107 - Node DTOs and key/attribute decoding

- **Status:** done. Canon: commit `eb90900` on `feat/node-dtos`; 18 new tests, 154 total; gate `GATE PASSED`; version 0.0.10.
- **Milestone:** M3.
- **Blocker:** T-101.
- **Scope:** `src/protocol/nodes.rs`, `src/protocol/mod.rs`,
  `src/model/node.rs`, `src/model/mod.rs`, module tests. Owns version bump
  0.0.10.
- **Acceptance:**
  - Raw node DTO deserializes `{f, ok}` with fields `h`, `t`, `p`, `u`, `a`,
    `k`, `ts`, `s`, `fa`, `sk`, `su`, and maps type ints to
    `File`/`Directory`/`Root`/`Inbox`/`Trash`; `ok` entries are `{h, k}`.
  - Node key selection/decryption follows `Node.cs`: multiple
    `/`-separated `k` entries, known share-key handle preference, master-key
    handle for folder links, 16/32-byte encrypted key validation, file full
    key splitting, directory key use, AES-ECB decryption with the selected
    work key, attribute decryption, `fa` parsing (`id:type*handle`, type
    0/1) and unsupported-node marking for empty/invalid keys.
  - Public node model redacts cryptographic material in `Debug`; synthetic
    fixtures cover own file/directory, shared directory/file via `ok`/`sk`,
    multi-key entries, folder-link root and unsupported nodes; decrypted
    names/fingerprints/keys asserted.
- **Notes:** share-key decryption input comes from `ok`/`sk` and `^!keys`
  (T-108/T-109). Attribute/file-attribute crypto uses existing `crypto`
  helpers; no new crypto formats.

### T-108 - `^!keys` load/update service and share-key cache

- **Status:** done. Canon: commits `913cbbb` and `4d22041` on `feat/keys-service`; 21 new tests, 175 total; gate `GATE PASSED`; version 0.0.11.
- **Milestone:** M3.
- **Blocker:** T-103, T-105.
- **Scope:** `src/protocol/keys.rs`, `src/protocol/mod.rs`,
  `src/client/keys.rs`, `src/client/mod.rs`, `src/client/session.rs`, tests.
  Owns version bump 0.0.11.
- **Acceptance:**
  - Load via `{"a":"ug","v":1}` handles missing attribute (legacy state),
    versioned `{av, v}` JSON, container decode with `KeysAttribute::parse`,
    caches version/container/generation/share keys and ignores generations
    older than the cached one; decrypt/parse failure degrades gracefully
    without failing login.
  - Update helper takes a mutation closure, copies the parsed attribute,
    applies the mutation, increments generation, serializes, sends
    `{"a":"upv","^!keys":[<container b64>, <previous version>]}` and stores
    the returned version only on success.
  - On API error `-8`, reload and re-apply the mutation on the fresh
    attribute, up to 5 attempts, then return the error; failed updates never
    mutate the cache;
  - Loopback mock tests cover legacy/missing attribute, normal load, older
    generation ignored, successful update, one or more `-8` retries,
    exhausted retries, and redacted logging of share keys;
  - Successful logout clears cached `^!keys` state.
- **Notes:** crypto container logic already exists in
  `src/crypto/keys_attribute.rs`; do not change its layout.

### T-109 - Node tree assembly and node queries

- **Status:** done. Canon: commit `f8867ef` on `feat/nodes-tree`; 10 new loopback tests, 185 total; gate `GATE PASSED`; version 0.0.12.
- **Milestone:** M3.
- **Blocker:** T-103, T-105, T-107, T-108.
- **Scope:** `src/client/nodes.rs`, `src/client/mod.rs`,
  `src/client/session.rs`, `src/model/mod.rs` (tree helpers if needed),
  tests. Owns version bump 0.0.12.
- **Acceptance:**
  - `nodes()` sends `f` with `c:1`, decodes `{f, ok}` using account master
    key and cached share keys, merges `ok` and `^!keys` share keys (with
    `^!keys` taking precedence for the same handle), and returns the flat
    list of supported nodes including root, inbox and trash.
  - If a node references a previously unseen share-key handle, reload
    `^!keys` once and re-decode the same response; repeated unknown keys or
    legacy accounts fall back to `ok`/`sk` without looping.
  - `children(parent)` filters direct children by parent id; trash node is
    cached by type; unsupported nodes (missing/invalid keys) are excluded
    without failing the call; session-required guard returns `NotLoggedIn`.
  - Loopback mock tests cover own tree, shared nodes from `ok`/`sk`,
    `^!keys` refresh trigger, unsupported node exclusion, children filtering
    and cached trash.
  - Successful logout clears cached node tree and trash state.
- **Notes:** depends on T-108 for share-key loading; keep tree derivation
  out of transport.

### T-110 - Folder creation and rename

- **Status:** done. Canon: commit `0dbdf03` on `feat/node-mutations`; 10 new tests, 195 total; gate `GATE PASSED`; version 0.0.13.
- **Milestone:** M3.
- **Blocker:** T-109.
- **Scope:** `src/protocol/mutations.rs`, `src/protocol/mod.rs`,
  `src/client/mutations.rs`, `src/client/mod.rs`, tests. Owns version bump
  0.0.13.
- **Acceptance:**
  - `create_folder(name, parent)` validates non-empty name and parent not a
    file/public node before any request; generates a random 16-byte node
    key; encrypts `{"n":name}` attributes and the key with master key; sends
    `p` with `t`, `n:[{h:"xxxxxxxx", t:1, a, k}]`; decodes created node from
    the `f` response and returns it.
  - `rename(node, new_name)` re-encrypts attributes preserving the
    fingerprint `c` with the node key, sends `a` with `n` and `attr`, and
    returns the refreshed updated node (re-fetching nodes as the reference
    does).
  - Loopback mock tests assert exact request JSON, decrypt attributes and
    keys to verify values, check rename preserves fingerprint, and verify
    validation errors make no network calls.
- **Notes:** add only mutation DTOs needed here; move/delete DTOs belong to
  T-111.

### T-111 - Move and delete (trash and permanent)

- **Status:** done. Canon: commit `a173418` on `feat/node-move-delete`; 10 new tests, 205 total; gate `GATE PASSED`; version 0.0.14.
- **Milestone:** M3.
- **Blocker:** T-110.
- **Scope:** `src/client/mutations.rs`, `src/client/mod.rs`,
  `src/protocol/mutations.rs`, tests. Owns version bump 0.0.14.
- **Acceptance:**
  - `move_node(node, destination)` validates source is file/directory and
    destination is not a file, sends `m` `{n, t}`, returns refreshed node.
  - `delete(node, move_to_trash)` defaults to move-to-trash via the cached
    trash node id, or sends `d` `{n}` for permanent delete; rejects roots,
    inbox, trash and other non-mutable nodes without network calls.
  - Loopback mock tests cover trash move, permanent delete, validation and
    `NotLoggedIn` guard.
- **Notes:** reuse node refresh helper from T-110 if present.

### T-112 - Public link parsing, file link export and resolution

- **Status:** done. Canon: commit `04d075b` on `feat/public-links`; 15 new tests, 220 total; gate `GATE PASSED`; version 0.0.15.
- **Milestone:** M4.
- **Blocker:** T-103, T-105, T-107, T-109.
- **Scope:** `src/model/link.rs`, `src/model/mod.rs`,
  `src/protocol/links.rs`, `src/protocol/mod.rs`, `src/client/links.rs`,
  `src/client/mod.rs`, tests. Owns version bump 0.0.15.
- **Acceptance:**
  - `PublicLink` parser accepts new `/file/<id>#<key>` and
    `/folder/<id>#<key>` URLs (any host/base web URL) and legacy fragment
    forms `#!<id>!<key>` / `#F!<id>!<key>`; decodes key with tolerant MEGA
    base64; rejects missing/empty id/key or bad base64 with
    `Error::InvalidUri`; `Debug` redacts key bytes.
  - `download_link(file_node)` sends `l` `{n:id}` and returns
    `<web_base_url>/file/<handle>#<base64url(full_key)>`; folder nodes are
    rejected until T-113 (or delegated there).
  - `node_from_link(file_link)` sends `g` `{g:1, p:id}`, decrypts `at`
    attributes/file attributes with the link key, returns a public node with
    type File, size, id, attributes and key parts; requires an active
    session per D-007; folder links rejected with `InvalidInput`.
  - Table-driven parser tests, mock request assertions, roundtrip export and
    secret redaction tests; no real links.
- **Notes:** download by URI is implemented in T-114 using this link type.

### T-113 - Folder export share and folder link resolution

- **Status:** done. Canon: commit `8ee1b44` on `feat/folder-links`; 24 new tests, 244 total; gate `GATE PASSED`; version 0.0.16.
- **Milestone:** M4.
- **Blocker:** T-108, T-109, T-112.
- **Scope:** `src/protocol/links.rs`, `src/client/links.rs`,
  `src/client/keys.rs`, `src/client/mod.rs`, tests. Owns version bump 0.0.16.
- **Acceptance:**
  - Folder `download_link` ensures an export share: legacy accounts (no
    `^!keys`) send `s2` with encrypted `ok`/`ha`, `s:[{r:0,u:"EXP"}]` and
    recursive `cr` share data (node + descendants, full keys encrypted with
    share key), then re-fetch nodes to read the resulting share key;
    migrated accounts add/find the share key in `^!keys` (trusted flag, new
    random 16-byte key when missing), send `s2` with base64 16-zero-byte
    `ok`/`ha` and omit `cr` when `IN_USE`, then set `IN_USE` after success.
  - Folder link URL uses `<web>/folder/<handle>#<base64url(share_key)>`.
  - `nodes_from_link(folder_link)` sends `f` with query `n=<shareId>` and
    body `{c:1, r:1}`, decodes nodes using link key and root-node handle,
    returns public nodes with types normalized (root -> Root) and share id
    attached; rejects file links and requires session.
  - Loopback mock tests for legacy and migrated export, recursive `cr`
    shape, `-8` retry path through the keys service, and folder link node
    decoding.
- **Notes:** `s2` and `cr` formats are in `references/endpoints.md`; verify
  synthetic encrypted keys roundtrip in tests.

### T-114 - Streaming download with checksum verification

- **Status:** done. Canon: commit `ea6ef13` on `feat/download-streaming`; 20 new tests, 264 total; gate `GATE PASSED`; version 0.0.17.
- **Milestone:** M4.
- **Blocker:** T-103, T-105, T-107, T-109, T-112.
- **Scope:** `src/client/download.rs`, `src/client/mod.rs`,
  `src/transport/mod.rs`, `src/transport/http.rs` (streaming GET),
  tests. Owns version bump 0.0.17.
- **Acceptance:**
  - `download_to_file`, `download_to_writer` (AsyncWrite) and stream/bytes
    variant work for owned nodes (`g` with `n`), public nodes (query `n` =
    share id) and public file links (`g` with `p`); validate node type File
    and session before requests.
  - Download URL response `{g, s}` drives `FileCipher::decrypt` streaming
    with bounded buffers; EOF verifies MetaMac and returns
    `Error::ChecksumMismatch` on mismatch; cancellation returns
    `Error::Cancelled`.
  - `download_to_file` writes a sibling temporary file and atomically renames
    on success; on checksum, transport, timeout or cancellation failure the
    destination is untouched and the temporary file is removed.
  - Loopback mock tests serve encrypted synthetic payloads crossing the
    128 KiB chunk boundaries, corrupt checksum, slow/mid-stream cancel
    cases; assert exact decrypted bytes and no partial output file.
- **Notes:** streaming GET errors sanitized per D-005; never log file
  content or keys.

### T-115 - Chunked upload and node creation

- **Status:** done. Canon: commit `0b621fd` on `feat/upload-chunked`; 31 new tests, 295 total; gate `GATE PASSED`; version 0.0.18.
- **Milestone:** M4.
- **Blocker:** T-103, T-105, T-107.
- **Scope:** `src/client/upload.rs`, `src/client/mod.rs`,
  `src/protocol/transfer.rs`, `src/protocol/mod.rs`, `src/transport/mod.rs`,
  `src/transport/http.rs` (raw upload POST), tests. Owns version bump
  0.0.18.
- **Acceptance:**
  - `upload_file(path, parent)` and `upload_bytes(name, bytes, parent,
    modification_date)` validate parent not a file/public node and session
    present before requests; file entry point reads size/metadata from the
    path.
  - Flow: `u` `{s:size}` -> upload URL; random 16-byte file key + 8-byte iv;
    `FileCipher::encrypt`; pack sizes from `chunk_pack_sizes` honoring
    `ClientOptions::chunks_pack_size`; POST each pack to
    `<url>/<chunk_start>`; empty body success, 27-byte decoded completion
    handle accepted, numeric responses treated as API errors; retry whole
    upload on `-3`/`-4`/`-5`/transport failure with bounded attempts/backoff.
  - Attributes include name and fingerprint from plaintext CRC sampling +
    optional modification date, encrypted with file key; full key built with
    `build_full_key` and encrypted with master key; create file node `p`
    with completion handle, type 0, attributes and encrypted key; decode and
    return created node.
  - Loopback mock upload server reassembles ciphertext by offsets, decrypts
    and compares plaintext and MetaMac, asserts create-node JSON fields and
    tests retry restart from byte 0 and cancellation cleanup.
- **Notes:** non-seekable stream uploads out of scope (D-010); no temp files
  left behind.

### T-116 - File attribute (thumbnail/preview) download

- **Status:** done. Canon: commit `a772425` on `feat/file-attributes`; 17 new tests, 312 total; gate `GATE PASSED`; version 0.0.19.
- **Milestone:** M4.
- **Blocker:** T-103, T-105, T-107.
- **Scope:** `src/client/attributes.rs`, `src/client/mod.rs`,
  `src/protocol/nodes.rs` (request/response DTO if placed there),
  `src/transport/mod.rs`, `src/transport/http.rs` (raw POST returning
  bytes), tests. Owns version bump 0.0.19.
- **Acceptance:**
  - `download_file_attribute(node, kind)` returns `Ok(None)` when the node
    has no attribute of that type; validates node is a file and session is
    present.
  - Sends `ufa` `{ssl:2, r:1, fah:handle}`, POSTs raw 6-byte handle to
    `<url>/0`, verifies response length >= 12, 8-byte handle matches, 4-byte
    little-endian size matches remaining bytes, and decrypts payload with
    AES-CBC zero IV using the node key (`decrypt_cbc_zero_iv`).
  - Handle/size mismatch returns `Error::UnexpectedResponse`; cancellation
    and transport errors propagate typed; loopback mock tests cover happy
    path, missing attribute, mismatches.
- **Notes:** thumbnails/previews are optional parity feature from
  `MegaApiClient`; payload remains in-memory (small by design).

### T-117 - Public `MegaClient` facade and crate exports

- **Status:** done. Canon: commit `12be4cf` on `feat/facade-exports`; 5 new tests (3 facade integration, 2 doc examples), 317 total; gate `GATE PASSED`; version 0.0.20.
- **Milestone:** M5.
- **Blocker:** T-101..T-116, T-121, T-122.
- **Scope:** `src/client/mod.rs`, `src/lib.rs`, `src/model/mod.rs`,
  `src/error.rs`, `src/options.rs`, `docs/DECISIONS.md` (only if a new
  contract decision is required; supervisor co-owns), tests and doc examples.
  Owns version bump 0.0.20.
- **Acceptance:**
  - `MegaClient` facade constructible from `ClientOptions` (and injectable
    HTTP client for tests) exposes every parity-table method: auth infos,
    login variants, anonymous, token restore, logout, recovery key, account
    info, session history, nodes/children, create/rename/move/delete, links,
    download, upload and file attributes; every public async I/O method takes
    `&CancellationToken`.
  - Crate root re-exports the documented public API; no internal protocol
    DTOs leak unintentionally; every public item has rustdoc; crate-level
    lints forbid unsafe code; rustdoc examples are compile-checked
    (`no_run` where they show network calls) and `cargo doc` is warning-free.
  - Parity table in `references/architecture.md` updated with final method
    names; missing/extra behavior recorded in `docs/DECISIONS.md` and
    reflected in task rows if follow-up work appears.
  - Unit/doc tests cover facade wiring and redaction; `cargo test` and gate
    green.
- **Notes:** final API naming is an accepted contract; record the finalized
  naming/streaming shape in D-002 or a new decision entry.

### T-118 - Offline end-to-end integration suite

- **Status:** done. Canon: commit `7827f23` on `feat/e2e-suite`; 9 new e2e mock tests, 326 total; gate `GATE PASSED`; version 0.0.20.
- **Milestone:** M5.
- **Blocker:** T-117.
- **Scope:** `tests/e2e_mock.rs`, `tests/support/**`. Tests-only: no version
  bump and no changelog entry. Any product bug found becomes a fix inside
  scope only if the supervisor approves; otherwise a new board task.
- **Acceptance:**
  - A reusable loopback mock MEGA server helper drives scripted multi-request
    scenarios with request assertions and deterministic responses.
  - End-to-end scenarios cover: prelogin v1 and v2 + login with MFA ->
    nodes with `^!keys` and shared node -> create folder -> rename -> move ->
    delete (trash and permanent) -> file link export/resolution -> folder
    link export/resolution (legacy and migrated paths) -> upload/download
    roundtrip across chunk boundaries -> hashcash 402/`-27` handshake ->
    retry after `-3` -> cancellation.
  - All tests run offline, deterministic, no sleeps for synchronization,
    no live accounts, and complete well within the gate budget.
- **Notes:** tests-only task; keep the mock helpers local to `tests/`.

### T-119 - README, usage guide and rustdoc examples

- **Status:** done. Canon: commit `955785a` on `feat/usage-docs`; 15 new compile-checked doc examples (3 README, 12 usage guide), 341 total; gate `GATE PASSED`; version 0.0.20.
- **Milestone:** M5.
- **Blocker:** T-117.
- **Scope:** `README.md`, `docs/USAGE.md`, `src/lib.rs` (rustdoc text only;
  supervisor co-owns), doc examples. Docs-only: no version bump and no
  changelog entry unless the supervisor instructs otherwise.
- **Acceptance:**
  - README explains what `meganz-api-rs` is, supported features/parity, install
    and quickstart (compile-checked `no_run` example), authentication
    (including MFA code passed as `mfa`), public links, account checker
    boundary, MSRV and license/attribution.
  - `docs/USAGE.md` documents async usage, cancellation tokens, error
    handling, link/transfer flows and security notes (redaction, secret
    handling, no logging of sensitive data).
  - No hard-coded credentials, private links, machine-local paths or claims
    not backed by code; rustdoc examples compile under `cargo test --doc`.
- **Notes:** coordinate README changes with T-120 metadata if needed.

### T-120 - CI, release metadata and 0.1.0 readiness

- **Status:** done. Canon: commits `95452a1` and `3a5364c` on `feat/release-readiness`; 341 total tests; gate `GATE PASSED`; version 0.1.0; `cargo package --list` and `cargo package --allow-dirty --offline` verification passed; README lists owner-only release steps.
- **Milestone:** M5.
- **Blocker:** T-117, T-119.
- **Scope:** `.github/workflows/ci.yml`, `Cargo.toml`, `Cargo.lock`,
  `CHANGELOG.md`, `README.md` (badges/metadata only if needed),
  `docs/DECISIONS.md`, `docs/OPEN-QUESTIONS.md`. Release readiness: version
  becomes `0.1.0`; publication itself is owner-owned.
- **Acceptance:**
  - CI workflow runs fmt, clippy (`-D warnings`), tests and rustdoc on
    Ubuntu, Windows and macOS with stable Rust, plus a Rust 1.80 MSRV check;
    all runs are offline with no secrets required.
  - `Cargo.toml` metadata is complete using Q-001 answers (repository,
    readme, license, keywords, categories, rust-version) and MSRV 1.80 is
    verified; `Cargo.lock` is committed.
  - `CHANGELOG.md` has a `0.1.0` section summarizing the accumulated
    changes from `0.0.1` (Keep a Changelog format).
  - Local verification succeeds: gate `GATE PASSED`, `cargo doc --no-deps`
    warning-free, `cargo package --list` and local `cargo package` build
    verification pass.
  - Handoff notes list the owner-only release steps (create GitHub repo,
    push `main`/tag, `cargo publish`), with no credentials in the repository.
- **Notes:** Q-001 and Q-002 are answered and recorded in D-014/D-015;
  publication, tagging and pushing remain owner-only actions. Local toolchain
  is stable; the 1.80 MSRV job is defined in CI.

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

### T-122 - Transport retries and hashcash handshake

- **Status:** done. Canon: commit `85c3453` on `feat/transport-retries`; 17 new tests, 91 total; gate `GATE PASSED`; version 0.0.6.
- **Milestone:** M1.
- **Blocker:** T-102, T-103, T-121.
- **Scope:** `src/transport/http.rs`, `src/transport/mod.rs` (exports if
  needed), `src/error.rs` only if a required variant is missing, module
  tests and/or `tests/http_transport.rs`. Owns version bump 0.0.6.
- **Acceptance:**
  - Retry loop mirrors `references/protocol.md`: API `-3` and empty/null
    responses retry after `ClientOptions::retry_delay` up to
    `max_attempts`; fatal API codes return immediately as `Error::Api`
    without retry; cancellation is honored before send, between retries and
    during backoff delays (`Error::Cancelled`).
  - `-27` and HTTP 402 `X-Hashcash` challenges are solved via
    `tokio::task::spawn_blocking` with cancellation propagated; the solution
    is sent as `X-Hashcash` on the next attempt.
  - At most `max_hashcash_attempts` (default 3) solved tokens are submitted
    per logical request; exhausting the limit returns `Error::Api(-27)`;
    after a solved challenge the normal attempt counter resets to the first
    attempt; multiple challenges in one request are handled.
  - Loopback `127.0.0.1:0` mock tests cover `-3` retries then success,
    exhausted attempts, fatal code without retry, HTTP 500 Server Too Busy,
    `-27` challenge handshake, HTTP 402 header handshake, max hashcash
    attempts, attempt-counter reset, cancellation and redacted errors; no
    realistic mining difficulty, no synchronization sleeps.
- **Notes:** depends on the T-103 single-attempt transport and the T-102
  solver; keep all HTTP I/O in the transport and never log secrets, URLs or
  bodies.

### T-123 - Restore Rust 1.80 compatible lockfile

- **Status:** done. Canon: commits `308fec0` and `d5bfda0` on
  `feat/msrv-lockfile`; 341 tests on Rust 1.80; gate `GATE PASSED`; no version
  bump, 0.1.0 lockfile fix.
- **Milestone:** M5.
- **Blocker:** T-120.
- **Scope:** Regenerate `Cargo.lock` with Rust 1.80 compatible dependency
  versions under `rust-version = "1.80"`; update the 0.1.0 changelog and task
  board only. No source, public API, `Cargo.toml`, CI or release metadata
  changes.
- **Acceptance:**
  - `Cargo.lock` resolves dependencies compatible with Rust 1.80 while
    preserving the 0.1.0 dependency set.
  - `cargo +1.80.0 check --all-targets --all-features --locked` and
    `cargo +1.80.0 test --all-features --locked` pass.
  - Stable fmt, clippy, tests and rustdoc pass and
    `scripts/gate.ps1 -BaseBranch develop` prints `GATE PASSED`.
- **Notes:** CI `ubuntu-latest / 1.80` failed because the lockfile selected
  crates requiring Rust 1.85+ and edition 2024; release tag `v0.1.0` follows
  this fix.

### T-124 - 0.2.0 streaming and progress API contract

- **Status:** done. Canon: commit `64168ec` adds D-016 and updates D-010/D-013;
  docs-only, no version bump, gate `GATE PASSED`.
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

- **Status:** done. Canon: commit `b04c8a7` adds `MegaClient::upload_reader`
  and twelve loopback tests; version 0.1.1; gate `GATE PASSED`.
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

- **Status:** done. Canon: commits `ed63403` and `07ef21f`; `upload_file`
  streams through the bounded pack engine, computes the fingerprint from
  seeked samples and retries whole uploads from byte 0 with fresh keys under
  the same attributes; 0.1.2; gate `GATE PASSED`.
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

- **Status:** done. Canon: commit `e3a5724` adds `TransferProgress` and the
  three download `_with_progress` methods with inline D-016 snapshot
  semantics; 0.1.3; gate `GATE PASSED`.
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

- **Status:** done. Canon: commit `0edafb8` adds the three upload
  `_with_progress` methods over `TransferProgress` with D-016 accepted-pack
  snapshots, retry resets and node-creation timing; 0.1.4; gate `GATE PASSED`.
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

- **Status:** done. Canon: commit `d3f80ca` raises `rust-version` to the
  verified 1.88, regenerates `Cargo.lock` on stable, records D-017, aligns
  active MSRV text, adds locked MSRV CI and a lockfile-free consumer job on
  1.88 and stable, and migrates `chunks_exact` loops to `as_chunks`; 0.1.5;
  gate `GATE PASSED`.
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

- **Status:** done. Canon: commit `e3e3db0` adds `examples/quickstart.rs`,
  `examples/upload_file.rs` and `examples/download_progress.rs`, checks
  examples in CI, updates README for crates.io `0.2` and documents streaming
  uploads and D-016 progress semantics in `docs/USAGE.md`; docs/examples only,
  no version bump; gate `GATE PASSED`.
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

- **Status:** done. Canon: commit `efff4b5` prepares 0.2.0 (version `0.2.0`
  in `Cargo.toml`/`Cargo.lock`, consolidated changelog, README/USAGE 0.2.0
  wording and owner-only handoff, M6 marked done); 402 tests passed; fmt,
  examples check, locked tests, rustdoc `-D warnings`, clippy `-D warnings`,
  `cargo package --list` and offline package build passed; gate
  `GATE PASSED`.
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

### T-132 - Remove stale dead_code allowances and archived-task comments

- **Status:** done. Canon: commit `6be69a6` removes 30 stale
  `#[allow(dead_code)]` allowances and archived-task comments, drops unused
  internal re-exports and gates test-only accessors with `#[cfg(test)]`;
  402 tests pass; gate `GATE PASSED`.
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

### T-133 - Add SECURITY.md vulnerability disclosure policy

- **Status:** done. Canon: commit `39aea50` adds `SECURITY.md` with GitHub
  Private Vulnerability Reporting, supported versions, scope and reporting
  guidance, and links it from `README.md`; gate `GATE PASSED`.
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

- **Status:** done. Canon: commit `685221b` adds `.github/workflows/audit.yml`
  with pinned cargo-audit 0.23.0 scanning `Cargo.lock` on push, pull request
  and weekly schedule; local scan of 173 dependencies with `--deny warnings`
  passed; gate `GATE PASSED`.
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

- **Status:** done. Canon: commit `6d72cbe` adds D-019 and Q-004 with the
  upload/download flow analysis, staged in-session then persisted upload
  resume, gated download resume and owner-run probe list; gate
  `GATE PASSED`.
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

- **Status:** done. Canon: commit `4a844d9` adds D-020, Q-005 and protocol
  reference notes for the server-client notification contract; gate
  `GATE PASSED`.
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

- **Status:** done. Canon: commit `5e82999` adds `examples/folder_link.rs`,
  `examples/mfa_login.rs`, consumer-side throughput/ETA in
  `examples/download_progress.rs` and README example links; examples compile
  with `cargo check --examples --all-features`; gate `GATE PASSED`.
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

### T-138 - Record SDK reference findings for transfer and event questions

- **Status:** done. Canon: commit `855176f` adds the MEGA SDK reference
  addenda to D-019 and D-020 and the SDK notes under Q-004 and Q-005; gate
  `GATE PASSED`.
- **Milestone:** M8 (post-completion docs addendum).
- **Blocker:** -.
- **Scope:** `docs/DECISIONS.md` (SDK reference addendum in D-019 and D-020),
  `docs/OPEN-QUESTIONS.md` (Q-004 and Q-005 only for references and remaining
  probe items) and `docs/ROADMAP.md` (M8 task list and completion note).
  Docs/research only; no `src/`, `tests/`, `examples/`, protocol DTOs,
  manifest, CI, skill reference, version or changelog changes. No live
  probes or network tests; repository text stays English-only and
  secret-free.
- **Acceptance:**
  - D-019 records a clearly labeled addendum of MEGA SDK reference behavior
    that is not live-verified: `u` URL reuse and lifetime, pack URL/CRC and
    response handling, retry/restart behavior, `p` error handling, download
    path ranges without HTTP Range headers, URL refresh, AES-CTR file
    position, chunk-MAC/MetaMac continuation and response length checks.
    The accepted contract, staged scope and safe defaults stay unchanged.
  - D-020 records a clearly labeled addendum of MEGA SDK reference behavior
    that is not live-verified: `wsc` URL/auth parameters and folder-link
    handling, `w` handling, cursor stop/backoff rules, heartbeat and request
    timeouts, `ir`/`st`/`isn`, self-originating `i` handling, composite
    packet operations and malformed/truncated response behavior. The
    accepted contract and safe defaults stay unchanged.
  - Q-004 and Q-005 distinguish SDK reference behavior from live-verified
    facts, keep every unresolved item as an owner-run probe question, and do
    not remove any question or change the safe default.
  - Change is docs-only and non-secret: no live URLs, tokens, keys, cursors,
    session ids, user data or machine-local paths enter the repository. fmt,
    clippy, tests, rustdoc and `scripts\gate.ps1 -BaseBranch develop` print
    `GATE PASSED`.
- **Notes:** Follow-up research record for T-135 and T-136; no code or public
  API change. The owner-run probe checklist, if prepared later, stays outside
  the repository.

### T-139 - Correct file cipher docs and SDK packet notes

- **Status:** done. Canon: commit `4dc8593` corrects the file cipher counter
  comments and SDK packet notes in the listed files; docs/comments only;
  gate `GATE PASSED`.
- **Milestone:** M8 (post-completion docs follow-up).
- **Blocker:** -.
- **Scope:** `src/crypto/file_cipher.rs` (module comment only),
  `.opencode/skills/meganz-api-rs/references/crypto.md`,
  `.opencode/skills/meganz-api-rs/references/protocol.md`,
  `docs/DECISIONS.md` (D-019 consequences note only) and `docs/ROADMAP.md`
  (M8 task list and completion note). Comments/docs only; no code behavior,
  public API, wire format, test, manifest, CI, version or changelog changes.
  No live probes or secrets.
- **Acceptance:**
  - The `file_cipher.rs` module comment and the skill `crypto.md` section
    no longer claim that the AES-CTR block counter restarts per chunk; they
    state that the counter runs continuously across the whole file while
    the per-chunk AES-ECB MAC is re-seeded at chunk boundaries and chunk
    MACs are folded into the file MAC and MetaMac. Behavior and tests stay
    unchanged.
  - `.opencode/skills/meganz-api-rs/references/protocol.md` describes `i`
    as the originating client-instance id (self-originating packets are
    skipped except `d`/`t`) and `isn` as an interim cursor applied only
    after composite move/share pairs complete, labeled as SDK reference
    behavior (not live-verified); Q-005 open questions and safe defaults
    stay unchanged.
  - D-019 no longer says the inaccurate counter wording still needs a
    follow-up; it points to this correction without changing the accepted
    contract.
  - Change is docs/comments only and non-secret; fmt, clippy, tests,
    rustdoc and `scripts\gate.ps1 -BaseBranch develop` print
    `GATE PASSED`.
- **Notes:** Follow-up to D-019 and T-138 review findings; no product code
  or API change. Live transfer and event probes remain Q-004/Q-005 owner
  actions.

### T-140 - Refresh security policy and roadmap PVR wording

- **Status:** done. Canon: commit `0c12e23` updates `SECURITY.md` and the M8
  completion note to reflect enabled GitHub Private Vulnerability Reporting;
  docs only; gate `GATE PASSED`.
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

### T-141 - Accept API_OK zero responses in envelope decoding

- **Status:** done. Canon: commit `8e4e6c9` accepts API_OK `0`/`[0]` in
  envelope decoding with logout regression tests, bumps to 0.2.1 and updates
  protocol notes; gate `GATE PASSED`.
- **Milestone:** M8 (post-completion protocol bug fix).
- **Blocker:** -.
- **Scope:** `src/protocol/envelope.rs` (treat MEGA API_OK result code `0`
  as success), `tests/session.rs` (regression tests for `sml` logout),
  `Cargo.toml` and `Cargo.lock` (version `0.2.0` -> `0.2.1`),
  `CHANGELOG.md` (top 0.2.1 section),
  `.opencode/skills/meganz-api-rs/references/protocol.md` (envelope and
  logout notes), `docs/ROADMAP.md` (M8 task list and completion note),
  `docs/TASKS.md` and `docs/TASKS-ARCHIVE.md` (T-141 row, section and archive
  entry only). No public API signature changes, no live probes, secrets or
  machine-local paths.
- **Acceptance:**
  - `decode_response` accepts scalar `0` and array `[0]` as API_OK and
    returns JSON `0`; empty/null bodies remain retryable `-3`, negative
    scalar/array codes remain `Error::Api`, and out-of-range or malformed
    shapes remain `Error::UnexpectedResponse`.
  - Authenticated `logout` succeeds against a loopback mock whose `sml`
    response is scalar `0` or `[0]`, clears the local session and preserves
    the existing failure/cancellation behavior; the regression test fails
    before the fix.
  - Version `0.2.1` and a matching `CHANGELOG.md` top section record the fix;
    protocol reference notes API_OK zero success for actions such as `sml`.
  - Change is secret-free; fmt, clippy, tests, rustdoc and
    `scripts\gate.ps1 -BaseBranch develop` print `GATE PASSED`.
- **Notes:** Owner-run probe repair showed MEGA answers `sml` success with
  scalar `0` (API_OK) while the crate rejected `0`/`[0]`. The probe kit now
  avoids crate logout, but the library bug remains for consumers. No live
  probe conclusion is recorded here; Q-004/Q-005 stay open.
