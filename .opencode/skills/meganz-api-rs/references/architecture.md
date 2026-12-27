# Architecture and parity plan

Read when choosing module placement, dependency direction, public facade
shape or mapping a C# `MegaApiClient` feature to a board task.

## Current modules (bootstrap)

- `src/lib.rs`: crate docs and re-exports (`crypto`, `error`, `options`,
  `util`; `Error`, `api_code`, `api_code_name`, `ClientOptions`).
- `src/error.rs`: `Error` enum and `api_code` constants/names.
- `src/options.rs`: `ClientOptions` defaults (`application_key`,
  retry/backoff values, chunk pack size, API/web base URLs, hashcash attempts,
  user agent) and `retry_delay(attempt)`.
- `src/util.rs`: URL-safe base64 encode/decode (MEGA-compatible decode),
  `password_bytes`, MPI reader, compact integer serialize/deserialize.
- `src/crypto/`: `mod.rs` (AES key wrapping and CBC helpers), `attributes.rs`,
  `file_cipher.rs`, `fingerprint.rs`, `keys_attribute.rs`, `password.rs`,
  `rsa.rs`. Pure functions/state machines, no I/O except `Read + Seek` for
  fingerprints.

## Planned modules and dependency rule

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
  (`MegaClient::new(options)` plus an injection constructor for tests).
- Public async I/O methods take `&CancellationToken` and pass it down. The
  facade owns request timeouts through `ClientOptions`; transports configure
  a bounded `reqwest::Client`.
- Modules named shared in `AGENTS.md` (`src/client/mod.rs`,
  `src/model/mod.rs`, `src/protocol/mod.rs`) are surfaced by the supervisor;
  tasks touching the same module family run in sequence.

## Public API parity target

Final method names are confirmed in T-117 (facade + docs); this table is the
scope checklist. Behavior follows `MegaApiClient` where practical, with
idiomatic Rust errors instead of exceptions and no C# event/threading model.

| MegaApiClient (C#) | Rust target (working name) | Task |
|---|---|---|
| `GenerateAuthInfos(email, password, mfaKey)` | `auth_infos(email, password, mfa_code)` (prelogin + derivation) | T-105 |
| `Login(email, password[, mfaKey])` | `login(email, password)` / `login_with_mfa(email, password, code)` | T-105 |
| `Login(AuthInfos)` | `login_with_auth(auth)` | T-105 |
| `Login(LogonSessionToken)` | `login_with_token(token)` | T-105 |
| `Login()` / `LoginAnonymous()` | `login_anonymous()` | T-105 |
| `Logout()` | `logout()` | T-105 |
| `IsLoggedIn` | `is_logged_in()` | T-105 |
| `GetRecoveryKey()` | `recovery_key()` | T-105 |
| `GetAccountInformation()` | `account_info()` | T-106 |
| `GetSessionsHistory()` | `session_history()` | T-106 |
| `GetNodes()` / `GetNodes(parent)` | `nodes()` / `children(node)` | T-109 |
| `CreateFolder(name, parent)` | `create_folder(name, parent)` | T-110 |
| `Rename(node, name)` | `rename(node, name)` | T-110 |
| `Move(node, dest)` | `move_node(node, dest)` | T-111 |
| `Delete(node, moveToTrash)` | `delete(node, move_to_trash)` | T-111 |
| `GetDownloadLink(node)` | `download_link(node)` (file + folder export) | T-112, T-113 |
| `GetNodeFromLink(uri)` | `node_from_link(link)` | T-112 |
| `GetNodesFromLink(uri)` | `nodes_from_link(link)` | T-113 |
| `DownloadFile(node/uri, path)` / `Download(node/uri)` | `download_to_file(...)` / `download_to_writer(...)` / stream variant | T-114 |
| `UploadFile(path, parent)` / `Upload(stream, name, parent, date)` | `upload_file(path, parent)` / `upload_bytes(...)` | T-115 |
| `DownloadFileAttribute(node, type)` | `download_file_attribute(node, kind)` | T-116 |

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
