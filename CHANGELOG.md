# Changelog

All notable changes to `meganz-api-rs` are documented in this file. The format
follows Keep a Changelog and the project uses semantic versioning.

## 0.2.1 - 2027-01-02

### Fixed

- Accept MEGA API_OK result code `0` (scalar `0` or `[0]`) in response
  envelope decoding so authenticated `logout` (`sml`) succeeds against the
  live API instead of returning `UnexpectedResponse`; zero decodes to JSON `0`
  while nonzero errors, retryable empty/null bodies and malformed shapes keep
  their existing behavior.

## 0.2.0 - 2026-12-30

Consolidates the `0.1.1`-`0.1.5` changes for release while keeping all 0.1.0
public method signatures valid, with compile-checked examples and refreshed
README and `docs/USAGE.md` documentation.

### Added

- Additive `MegaClient::upload_reader` streams encrypted packs from a
  non-seekable `tokio::io::AsyncRead + Unpin` source with a caller-declared
  exact size, bounded buffering by `chunks_pack_size`, name-only attributes
  and no upload-level retry after pack failures (D-016).
- Additive `TransferProgress` (in `model` and re-exported at the crate root)
  and `download_to_bytes_with_progress`, `download_to_writer_with_progress`
  and `download_to_file_with_progress` report plaintext progress inline with
  the D-016 snapshot and zero-byte rules; existing download methods keep their
  signatures and behavior.
- Additive `upload_bytes_with_progress`, `upload_file_with_progress` and
  `upload_reader_with_progress` report plaintext pack progress inline through
  `TransferProgress`, with retry resets, zero-byte and node-creation timing
  per D-016; existing upload methods keep their signatures and behavior.

### Changed

- `MegaClient::upload_file` now streams seekable file contents through the
  bounded-memory pack engine instead of reading the whole file into memory;
  fingerprints use seeked samples, whole-upload retries reopen at byte 0 with
  fresh keys under the same attributes, and length mismatches or I/O failures
  never create a file node (D-016).
- Declare the verified minimum supported Rust version as 1.88 instead of
  1.80, matching fresh lockfile-free dependency resolution, and align README,
  AGENTS.md and CI; add a lockfile-free downstream consumer job on 1.88 and
  stable plus `--locked` MSRV checks (D-017). Regenerate `Cargo.lock` on
  stable and migrate divided-slice loops to `as_chunks` for the MSRV-aware
  clippy lint.

## 0.1.0 - 2026-12-29

First minor release, consolidating all `0.0.1`-`0.0.20` work.

### Added

- Asynchronous MEGA client covering prelogin and password/MFA sessions,
  session restore, anonymous login, account quota and session history.
- Node and folder operations: flat listings, children, `^!keys` sharing,
  create, rename, move and trash/permanent delete.
- Public link parsing, export and resolution for files and folders.
- Streaming and in-memory downloads with MetaMac verification, atomic file
  download, chunked uploads from bytes or files and thumbnail/preview
  attribute downloads.
- Bounded transport retries with backoff, hashcash challenge support,
  request timeouts, cancellation tokens and redacted errors.
- Offline loopback integration suite, compile-checked rustdoc examples and a
  usage guide.

### Changed

- Finalized the public `MegaClient` facade and crate-root exports under
  semantic versioning; wire DTOs and internal crypto/transport modules are
  private (D-013).
- Release metadata now declares the `Yukio91` author, package readme and
  version `0.1.0`; CI checks fmt, clippy, tests and docs on Linux, Windows,
  macOS and Rust 1.80 MSRV without secrets (D-014, D-015).

### Fixed

- Regenerated `Cargo.lock` with Rust 1.80-compatible dependency versions so
  the MSRV CI job builds and tests the crate from a locked checkout.

## 0.0.20 - 2026-12-29

- Finalized the public `MegaClient` facade and crate exports: the crate root
  re-exports `MegaClient`, `DownloadTarget`, `PublicNode`, all public model
  types, `ClientOptions`, `Error`, `TransportErrorKind`, `api_code` and
  `api_code_name`; the internal `crypto`, `protocol` and `transport` modules
  are now private so wire DTOs and unredacted helpers are no longer public
  API.
- Added `MegaClient::with_http_client(ClientOptions, reqwest::Client)` for
  tests and callers with custom HTTP clients; the transport-based constructor
  is crate-private.
- Enabled `#![forbid(unsafe_code)]` and `#![warn(missing_docs)]`, documented
  all remaining public items (`api_code` constants, `Error::Api` fields and
  `ClientOptions`), refreshed crate/options docs and added a compile-checked
  crate-level example.
- Added facade tests for crate-root exports, constructor validation, injected
  loopback HTTP-client wiring with redacted session secrets and cancellation;
  updated existing integration tests to construct the client through the
  facade. Recorded the final API contract in D-013 and updated the parity
  table.

## 0.0.19 - 2026-12-29

- Added `MegaClient::download_file_attribute` for thumbnail and preview
  downloads: validates the file node, key material and session before
  requests, returns `Ok(None)` when the node has no attribute of the requested
  `FileAttributeType`, resolves the handle with `ufa`
  (`{"a":"ufa","ssl":2,"r":1,"fah":"<handle>"}`), POSTs the raw 8-byte handle
  to `<url>/0`, verifies the 8-byte handle header and little-endian payload
  size, and decrypts the payload with AES-CBC zero IV using the node key.
- Added `ufa` request/response DTOs in `src/protocol/nodes.rs` with a redacted
  URL `Debug` implementation.
- Added offline loopback tests for thumbnail and preview downloads, missing
  attributes, URL/handle/size/alignment mismatches, malformed responses,
  sanitized transport errors, validation before requests and cancellation.

## 0.0.18 - 2026-12-29

- Added `MegaClient::upload_file` and `MegaClient::upload_bytes` for chunked
  encrypted uploads with file node creation: validate the name, parent and
  session before requests, reserve a URL with `u`, encrypt with a random
  16-byte file key and 8-byte IV through `FileCipher::encrypt`, POST packs to
  `<url>/<chunk_start>` honoring `ClientOptions::chunks_pack_size`, accept
  empty or 27-byte completion-handle pack responses and retry the whole upload
  from byte 0 on `-3`/`-4`/`-5` or sanitized transport failures with bounded
  attempts and backoff.
- Encrypted attributes carry the name and plaintext fingerprint with optional
  modification date; the 32-byte full file key is encrypted with the master
  key and sent with `p` as a type 0 node whose decoded node is returned.
- Added upload protocol DTOs (`u` and `p`) in `src/protocol/transfer.rs` and a
  crate-private raw upload POST helper in `HttpTransport` with URL validation,
  per-request timeout, cancellation and sanitized errors.
- Added offline loopback tests for pack reassembly, decryption and MetaMac
  verification, attributes/fingerprint and create-node fields, retry restart
  from byte 0, backoff, malformed responses, validation before requests and
  cancellation cleanup.

## 0.0.17 - 2026-12-28

- Added `MegaClient::download_to_file`, `MegaClient::download_to_writer` and
  `MegaClient::download_to_bytes` with `DownloadTarget` for owned nodes,
  public folder-share nodes and file links, resolving `g`, streaming through
  `FileCipher::decrypt` with bounded buffers and verifying the MetaMac
  (`Error::ChecksumMismatch` on mismatch).
- `download_to_file` writes a sibling temporary file and atomically renames
  it on success; checksum, transport, timeout or cancellation failures remove
  the temporary file and leave the destination untouched.
- Added crate-private streaming GET support to `HttpTransport` with
  sanitized errors, cancellation, per-read timeouts and no total response
  deadline, while API requests keep per-attempt timeouts.
- Added offline loopback tests for payloads crossing 128 KiB chunks, slow
  transfers outliving the request timeout, corrupt checksums, timeouts,
  transport failures, mid-stream cancellation, pre-request validation and
  redacted errors.

## 0.0.16 - 2026-12-28

- Added folder link export to `MegaClient::download_link` for directory
  nodes: legacy accounts send `s2` with encrypted `ok`/`ha` and recursive
  `cr` share data then re-fetch nodes, while migrated `^!keys` accounts
  add/find the share key, send zero-filled `ok`/`ha`, omit `cr` when the
  key is already `IN_USE`, retry key updates after `-8` and mark `IN_USE`
  after success.
- Added `ShareData` and `ShareNodeRequest` protocol DTOs for the exact `cr`
  and `s2` wire shapes with redacted `Debug`.
- Added `MegaClient::nodes_from_link` and `PublicNode` to resolve folder
  links with link-key and share-root-handle node decoding, root type
  normalization and share id attachment, plus folder URL export as
  `<web>/folder/<handle>#<base64url(share_key)>`.
- Added offline loopback tests for legacy and migrated folder export,
  recursive `cr` shape, `-8` retry through the keys service, folder link
  node decoding, validation guards, cancellation and secret redaction.

## 0.0.15 - 2026-12-28

- Added `PublicLink` and `PublicLinkKind` parsing `/file/` and `/folder/`
  share URLs on any web base URL plus legacy `#!`/`#F!` fragments, with
  tolerant base64 key decoding, redacted `Debug`, zeroized keys and
  `Error::InvalidUri` rejections.
- Added `GetDownloadLinkRequest`, `GetDownloadUrlRequest` and
  `DownloadUrlResponse` protocol DTOs for `l` and `g` wire shapes.
- Added `MegaClient::download_link` for file link export and
  `MegaClient::node_from_link` to resolve file links into public nodes with
  decrypted attributes, file attributes and key parts, plus offline loopback
  tests, validation guards, anonymous-session flow and secret redaction.

## 0.0.14 - 2026-12-28

- Added `MoveNodeRequest` and `DeleteNodeRequest` protocol DTOs for `m` and
  `d` mutations.
- Added `MegaClient::move_node` with source/destination type validation,
  `m` request and refreshed-node lookup, plus `MegaClient::delete` supporting
  move-to-trash through the cached trash node id and permanent `d` deletion.
- Added offline loopback tests for move, trash and permanent delete, stale
  cache loading, validation guards, not-logged-in checks and filtered errors.

## 0.0.13 - 2026-12-28

- Added `CreateFolderRequest`, `CreateFolderNode` and `RenameRequest`
  protocol DTOs for `p` and `a` mutations.
- Added `MegaClient::create_folder` with input validation, random node key
  generation, encrypted attributes/key and created-node decoding, plus
  `MegaClient::rename` that re-encrypts attributes preserving the fingerprint
  and returns the refreshed node.
- Added offline loopback tests for exact mutation payloads, attribute/key
  decryption, validation guards and filtered error payloads.

## 0.0.12 - 2026-12-28

- Added `MegaClient::nodes` and `MegaClient::children` to load flat node
  trees via `f`, decode own and shared nodes with merged `ok`/`sk` and
  `^!keys` share keys, refresh `^!keys` once for unseen share-key handles and
  exclude unsupported nodes.
- Added trash node caching cleared on logout, direct-child filtering by
  parent id and offline loopback coverage for node loading, refresh and
  redaction behavior.

## 0.0.11 - 2026-12-28

- Added `^!keys` protocol request/response DTOs for `ug` and `upv` user
  attribute loads and versioned updates.
- Added the internal `^!keys` load/update service with a share-key cache,
  monotonic generation guard, graceful unreadable-container degradation and
  `-8` reload-and-retry handling.
- Cleared the cached `^!keys` state on successful logout and covered load,
  update, retry and redacted logging flows with offline loopback tests.

## 0.0.10 - 2026-12-28

- Added node list (`f`) protocol DTOs for `{f, ok}` responses, raw node
  fields, node type code mapping and account/share request builders.
- Added node key selection and decryption, attribute and file attribute
  decoding, share-key map building from `ok`/`sk`, and unsupported-node
  marking for empty, invalid or undecodable nodes.
- Added the public `Node`, `NodeType`, `FileAttribute` and `FileAttributeType`
  model types with redacted `Debug` output and zeroized names, fingerprints
  and key material.

## 0.0.9 - 2026-12-28

- Added `MegaClient::account_info` (`uq`) returning `AccountInfo` with total
  and used quota plus typed per-node `StorageMetrics` (`bytes`, `files`,
  `folders`).
- Added `MegaClient::session_history` (`usl`, `x:1`) returning `SessionInfo`
  entries with Unix timestamps, parsed IP address, client, country and
  `SessionStatus` flags (`CURRENT`, `ACTIVE`, `EXPIRED`); `Debug` redacts
  session ids.

## 0.0.8 - 2026-12-28

- Added the `MegaClient` session lifecycle: v1/v2 credential derivation,
  password and MFA login, anonymous login, token restore, logout and recovery
  key access, plus redacted secret model types `AuthInfos` and
  `LogonSessionToken`.
- The protocol envelope now accepts single-element string payloads, as
  returned by actions such as `up` and `l`.

## 0.0.7 - 2026-12-28

- Added transport-independent auth and account protocol DTOs for prelogin,
  login, logout, anonymous login, account information and session history,
  with exact wire serde names and synthetic unit tests.

## 0.0.6 - 2026-12-27

- Added `HttpTransport` retry loops for retryable API codes and `Server Too
  Busy`, plus the hashcash `-27`/HTTP 402 handshake solved on the blocking pool
  with cancellation, hashcash/attempt limits and sanitized errors.

## 0.0.5 - 2026-12-27

- Added the single-attempt `HttpTransport` with bounded request/connect
  timeouts, cancellation, query parameters, sequence ids and sanitized
  `Error::Transport` failures, plus `ClientOptions` timeout fields.

## 0.0.4 - 2026-12-27

- Added pure API result-code and HTTP status retry classification for the
  transport layer, including upload retry codes and hashcash challenges.

## 0.0.3 - 2026-12-27

- Added MEGA hashcash challenge parsing, overflow-safe threshold calculation
  and proof-of-work solving with cancellation support, plus `Error::Cancelled`.

## 0.0.2 - 2026-12-27

- Added the transport-independent MEGA API request/response envelope codecs
  and API error decoding (`protocol` module).

## 0.0.1 - 2026-12-27

- Initial cryptography layer: AES key wrapping and attributes, password
  derivation v1/v2, file cipher with MetaMac, RSA private key handling, file
  fingerprints and `^!keys` attributes.
- Renamed the crate to `meganz-api-rs` and flattened the repository layout.
- Added the AgentCanon-based workflow, project skill, role cards, task board
  and quality gate.
