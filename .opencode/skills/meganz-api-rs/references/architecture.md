# Architecture and parity plan

Read when choosing module placement, dependency direction, public facade
shape or mapping a C# `MegaApiClient` feature to a board task.

## Current modules

- `src/lib.rs`: crate attributes (`#![forbid(unsafe_code)]`,
  `#![warn(missing_docs)]`), module declarations and crate-root re-exports of
  the documented public API (`MegaClient`, `DownloadTarget`, `PublicNode`,
  model types, `ClientOptions`, `Error`, `TransportErrorKind`, `api_code`,
  `api_code_name`).
- Public modules: `client` (`MegaClient` facade plus `DownloadTarget` and
  `PublicNode`), `model` (public domain types), `error` (`Error` and
  `api_code` constants/names), `options` (`ClientOptions` defaults and
  `retry_delay(attempt)`) and `util` (URL-safe base64 encode/decode,
  `password_bytes`, MPI reader, compact integer codecs).
- Private modules: `crypto` (`mod.rs` AES key wrapping/CBC helpers,
  `attributes.rs`, `file_cipher.rs`, `fingerprint.rs`, `keys_attribute.rs`,
  `password.rs`, `rsa.rs`; pure functions/state machines, no I/O except
  `Read + Seek` for fingerprints), `protocol` (JSON DTOs and envelope codecs)
  and `transport` (HTTP transport, query/session parameters, retries,
  hashcash, streaming GET and raw POST).

## Module dependency rule

```
error, options, util
        ^
     crypto
        ^
    protocol        (JSON DTOs, envelope, request/response codecs; no reqwest)
        ^
    transport       (reqwest client, query params, retries, hashcash, raw GET/POST)
        ^
      client        (MegaClient facade, session state, node/tree cache, transfers)
        ^
      model         (public domain types; may depend on crypto/util only)
        ^
       lib.rs       (re-exports only)
```

- Lower modules never import upward (`crypto` must not know HTTP or client
  state; `protocol` must not open sockets; `transport` must not assemble node
  trees; `model` must not perform I/O).
- Only `client` owns mutable session state (session id, master key, RSA key,
  `^!keys` cache, sequence state lives in transport). Use composition, not
  globals or statics.
- `client` constructs transport in a single composition point
  (`MegaClient::new(options)` and `MegaClient::with_http_client(options, http)`
  for tests and custom HTTP clients).
- Public async I/O methods take `&CancellationToken` and pass it down. The
  facade owns request timeouts through `ClientOptions`; transports configure
  a bounded `reqwest::Client`.
- Modules named shared in `AGENTS.md` (`src/client/mod.rs`,
  `src/model/mod.rs`, `src/protocol/mod.rs`) are surfaced by the supervisor;
  tasks touching the same module family run in sequence.

## Public API parity target

Final method names are confirmed by T-117 and recorded in D-013; this table is
the scope checklist and naming contract. Behavior follows `MegaApiClient`
where practical, with idiomatic Rust errors instead of exceptions and no C#
event/threading model. Every async method takes
`cancel: &tokio_util::sync::CancellationToken` as its last argument.

| MegaApiClient (C#) | Final Rust method | Task |
|---|---|---|
| `GenerateAuthInfos(email, password, mfaKey)` | `auth_infos(email, password, mfa_code, cancel)` (prelogin + derivation) | T-105 |
| `Login(email, password[, mfaKey])` | `login(email, password, cancel)` / `login_with_mfa(email, password, mfa_code, cancel)` | T-105 |
| `Login(AuthInfos)` | `login_with_auth(auth, cancel)` | T-105 |
| `Login(LogonSessionToken)` | `login_with_token(&LogonSessionToken)` (sync) | T-105 |
| `Login()` / `LoginAnonymous()` | `login_anonymous(cancel)` | T-105 |
| `Logout()` | `logout(cancel)` | T-105 |
| `IsLoggedIn` | `is_logged_in()` (sync) | T-105 |
| `GetRecoveryKey()` | `recovery_key()` (sync) | T-105 |
| `GetAccountInformation()` | `account_info(cancel)` | T-106 |
| `GetSessionsHistory()` | `session_history(cancel)` | T-106 |
| `GetNodes()` / `GetNodes(parent)` | `nodes(cancel)` / `children(parent, cancel)` | T-109 |
| `CreateFolder(name, parent)` | `create_folder(name, parent, cancel)` | T-110 |
| `Rename(node, name)` | `rename(node, new_name, cancel)` | T-110 |
| `Move(node, dest)` | `move_node(node, destination, cancel)` | T-111 |
| `Delete(node, moveToTrash)` | `delete(node, move_to_trash, cancel)` | T-111 |
| `GetDownloadLink(node)` | `download_link(node, cancel)` (file + folder export URL) | T-112, T-113 |
| `GetNodeFromLink(uri)` | `node_from_link(&PublicLink, cancel)` -> `Node` | T-112 |
| `GetNodesFromLink(uri)` | `nodes_from_link(&PublicLink, cancel)` -> `Vec<PublicNode>` | T-113 |
| `DownloadFile(node/uri, path)` / `Download(node/uri)` | `download_to_file(target, destination, cancel)` / `download_to_writer(target, writer, cancel)` / `download_to_bytes(target, cancel)` with `DownloadTarget::{Node, PublicNode, FileLink}` | T-114 |
| `UploadFile(path, parent)` / `Upload(stream, name, parent, date)` | `upload_file(path, parent, cancel)` / `upload_bytes(name, bytes, parent, modification_date, cancel)` | T-115 |
| `DownloadFileAttribute(node, type)` | `download_file_attribute(node, kind, cancel)` -> `Option<Vec<u8>>` | T-116 |

Construction: `MegaClient::new(ClientOptions)` or
`MegaClient::with_http_client(ClientOptions, reqwest::Client)` (tests and
custom HTTP clients). Public modules are `client`, `model`, `error`, `options`
and `util`; `crypto`, `protocol` and `transport` are private.

Out of scope for 0.1.0: registration, payments, contact/user sharing
management, MFA secret storage or TOTP generation, browser/SSO sessions,
resumable uploads, non-seekable stream uploads (file/bytes entry points only).

## Design rules

- Model types are plain data with getters/fields; keep cryptographic material
  in dedicated secret wrapper types whose `Debug` is redacted and which
  zeroize on drop where owned. Do not expose raw keys unless the API needs
  them (link export, upload internals).
- Validation errors (`invalid input`, `not logged in`, `already logged in`,
  wrong node type) are returned before any network call.
- No catch-all `utils`/`helpers`/`models` files; one domain concept per file.
- Keep the facade thin: orchestration in `client`, wire encoding in
  `protocol`, state/retry in `transport`, formats in `crypto`.
