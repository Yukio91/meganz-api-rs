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

> **Gate:** M1-M5 are sliced below, but per the M0 handoff no M1 task may be
> claimed until the operator confirms the roadmap. M0 (T-001, T-002) is done
> as the bootstrap and archived.

## Board

| Task | Milestone | Title | State | Blocker |
|---|---|---|---|---|
| T-001 | M0 | Crate foundation and crypto layer | done | - |
| T-002 | M0 | Workflow canon, project skill, board and quality gate | done | T-001 |
| T-101 | M1 | Protocol envelope and error decoding | done | - |
| T-102 | M1 | Hashcash challenge parser and solver | in-progress | T-101 |
| T-121 | M1 | Retry policy classification | planned | T-102 |
| T-103 | M1 | HTTP API transport core | planned | T-101, T-102, T-121 |
| T-122 | M1 | Transport retries and hashcash handshake | planned | T-102, T-103, T-121 |
| T-104 | M2 | Auth and account protocol DTOs | planned | T-101 |
| T-105 | M2 | Session lifecycle and credential derivation | planned | T-103, T-104, T-122 |
| T-106 | M2 | Account information and session history | planned | T-104, T-105 |
| T-107 | M3 | Node DTOs and key/attribute decoding | planned | T-101 |
| T-108 | M3 | `^!keys` load/update service and share-key cache | planned | T-103, T-105 |
| T-109 | M3 | Node tree assembly and node queries | planned | T-103, T-105, T-107, T-108 |
| T-110 | M3 | Folder creation and rename | planned | T-109 |
| T-111 | M3 | Move and delete (trash and permanent) | planned | T-110 |
| T-112 | M4 | Public link parsing, file link export and resolution | planned | T-103, T-105, T-107, T-109 |
| T-113 | M4 | Folder export share and folder link resolution | planned | T-108, T-109, T-112 |
| T-114 | M4 | Streaming download with checksum verification | planned | T-103, T-105, T-107, T-109, T-112 |
| T-115 | M4 | Chunked upload and node creation | planned | T-103, T-105, T-107 |
| T-116 | M4 | File attribute (thumbnail/preview) download | planned | T-103, T-105, T-107 |
| T-117 | M5 | Public `MegaClient` facade and crate exports | planned | T-101..T-116, T-121, T-122 |
| T-118 | M5 | Offline end-to-end integration suite | planned | T-117 |
| T-119 | M5 | README, usage guide and rustdoc examples | planned | T-117 |
| T-120 | M5 | CI, release metadata and 0.1.0 readiness | planned | T-117, T-119, Q-001 |

## M0 task details

T-001 and T-002 are completed and archived in `docs/TASKS-ARCHIVE.md`.

## M1 - Protocol core and transport

### T-102 - Hashcash challenge parser and solver

- **Status:** in-progress (branch: feat/hashcash-solver).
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

- **Status:** planned (branch: -).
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

### T-103 - HTTP API transport core

- **Status:** planned (branch: -).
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

### T-122 - Transport retries and hashcash handshake

- **Status:** planned (branch: -).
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

## M2 - Session and account

### T-104 - Auth and account protocol DTOs

- **Status:** planned (branch: -).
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

- **Status:** planned (branch: -).
- **Milestone:** M2.
- **Blocker:** T-103, T-104, T-122.
- **Scope:** `src/client/mod.rs`, `src/client/session.rs`, `src/model/mod.rs`,
  `src/model/auth.rs`, `src/lib.rs` (exports for client/model), tests. Owns
  version bump 0.0.8.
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

- **Status:** planned (branch: -).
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

## M3 - Node tree and mutations

### T-107 - Node DTOs and key/attribute decoding

- **Status:** planned (branch: -).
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

- **Status:** planned (branch: -).
- **Milestone:** M3.
- **Blocker:** T-103, T-105.
- **Scope:** `src/protocol/keys.rs`, `src/protocol/mod.rs`,
  `src/client/keys.rs`, `src/client/mod.rs`, tests. Owns version bump 0.0.11.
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
    mutate the cache.
  - Loopback mock tests cover legacy/missing attribute, normal load, older
    generation ignored, successful update, one or more `-8` retries,
    exhausted retries, and redacted logging of share keys.
- **Notes:** crypto container logic already exists in
  `src/crypto/keys_attribute.rs`; do not change its layout.

### T-109 - Node tree assembly and node queries

- **Status:** planned (branch: -).
- **Milestone:** M3.
- **Blocker:** T-103, T-105, T-107, T-108.
- **Scope:** `src/client/nodes.rs`, `src/client/mod.rs`, `src/model/mod.rs`
  (tree helpers if needed), tests. Owns version bump 0.0.12.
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
- **Notes:** depends on T-108 for share-key loading; keep tree derivation
  out of transport.

### T-110 - Folder creation and rename

- **Status:** planned (branch: -).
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

- **Status:** planned (branch: -).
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

## M4 - Links and transfers

### T-112 - Public link parsing, file link export and resolution

- **Status:** planned (branch: -).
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

- **Status:** planned (branch: -).
- **Milestone:** M4.
- **Blocker:** T-108, T-109, T-112.
- **Scope:** `src/protocol/links.rs`, `src/client/links.rs`,
  `src/client/mod.rs`, tests. Owns version bump 0.0.16.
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

- **Status:** planned (branch: -).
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

- **Status:** planned (branch: -).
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

- **Status:** planned (branch: -).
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

## M5 - Facade, integration, docs and release readiness

### T-117 - Public `MegaClient` facade and crate exports

- **Status:** planned (branch: -).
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

- **Status:** planned (branch: -).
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

- **Status:** planned (branch: -).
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

- **Status:** planned (branch: -).
- **Milestone:** M5.
- **Blocker:** T-117, T-119, Q-001.
- **Scope:** `.github/workflows/ci.yml`, `Cargo.toml`, `Cargo.lock`,
  `CHANGELOG.md`, `README.md` (badges/metadata only if needed). Release
  readiness: version becomes `0.1.0`; publication itself is owner-owned.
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
- **Notes:** Q-001 must be answered before this task starts; if not, stop
  and report.
