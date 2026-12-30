# Usage guide

This guide covers `meganz-api-rs` 0.2.0 and requires Rust 1.88 or newer
(D-017). It shows how to use `meganz-api-rs` for authentication, tree
management, transfers, public links and error handling. For a quick overview
see [`README.md`](../README.md); the finalized public contract is recorded in
[`DECISIONS.md`](DECISIONS.md) (D-002, D-005, D-007, D-013, D-016, D-017).

All examples below are compile-checked as `no_run`: they type-check against
the public API but are not executed, so they never touch the network or the
filesystem. Credentials are read from environment variables or passed as
arguments; never hard-code real accounts or keys.

## Building a client

`MegaClient::new(ClientOptions::default())` creates a client with a configured
`reqwest` HTTP client. `MegaClient::with_http_client(options, http)` accepts a
caller-built `reqwest::Client` for custom TLS, proxy or test transport
settings. Every asynchronous I/O method takes a
`&tokio_util::sync::CancellationToken`.

Important `ClientOptions` fields and defaults:

| Field | Default | Meaning |
|---|---|---|
| `application_key` | MEGA default `ak` | Application key sent with API requests |
| `api_base_url` | `https://g.api.mega.co.nz/cs` | MEGA API endpoint |
| `web_base_url` | `https://mega.nz` | Base URL used to build exported public links |
| `max_attempts` | `17` | Maximum HTTP attempts per API request |
| `retry_delay_ms` / `retry_factor` / `max_retry_delay_ms` | `100` / `1.5` / `None` | Exponential retry backoff |
| `max_hashcash_attempts` | `3` | Hashcash challenges solved per request |
| `request_timeout_ms` / `connect_timeout_ms` | `30000` / `10000` | Request and connection timeouts |
| `chunks_pack_size` | `1048576` | Upload bytes packed per chunk pack; `-1` packs the whole upload and opts out of bounded-memory streaming |
| `user_agent` | `None` | Optional User-Agent header |

```rust,no_run
use meganz_api_rs::{ClientOptions, Error, MegaClient};

fn main() -> Result<(), Error> {
    let options = ClientOptions {
        max_attempts: 5,
        retry_delay_ms: 200,
        max_retry_delay_ms: Some(5_000),
        chunks_pack_size: 4 * 1024 * 1024,
        user_agent: Some("my-app/0.1".to_owned()),
        ..ClientOptions::default()
    };
    let _client = MegaClient::new(options)?;
    Ok(())
}
```

Injecting a custom HTTP client (for example to disable proxies or tune TLS):

```rust,no_run
use meganz_api_rs::{ClientOptions, Error, MegaClient};

fn main() -> Result<(), Error> {
    let http = reqwest::Client::builder()
        .no_proxy()
        .build()
        .map_err(|_| Error::InvalidInput("failed to build HTTP client".to_owned()))?;
    let _client = MegaClient::with_http_client(ClientOptions::default(), http)?;
    Ok(())
}
```

## Authentication and sessions

- `login(email, password, cancel)` performs prelogin (`us0`) to select password
  derivation version 1 or 2 and then logs in (`us`). It returns a
  `LogonSessionToken`.
- `login_with_mfa(email, password, mfa_code, cancel)` is the same flow with a
  one-time MFA code. The code is sent in the protocol's `mfa` field; it is not
  the TOTP shared secret. Missing MFA surfaces the MEGA API error `-26`.
- `auth_infos(email, password, mfa_code, cancel)` returns reusable `AuthInfos`
  without changing session state; `login_with_auth(&auth, cancel)` logs in
  with those derived credentials and returns a `LogonSessionToken`.
- `login_with_token(&token)` restores a session synchronously without network
  I/O. `is_logged_in()` reports whether a session is active, and
  `recovery_key()` returns the base64url master key for authenticated sessions
  (anonymous sessions return `Error::Unsupported`).
- `login_anonymous(cancel)` creates temporary anonymous credentials for public
  link operations.
- `logout(cancel)` ends the session and clears cached keys and nodes. An
  authenticated logout sends `sml`; if that request fails or is cancelled the
  local session stays active. Logging out a logged-out client returns
  `Error::NotLoggedIn`.

Deriving credentials once and reusing them for a login:

```rust,no_run
use meganz_api_rs::{ClientOptions, Error, MegaClient};
use tokio_util::sync::CancellationToken;

#[tokio::main]
async fn main() -> Result<(), Error> {
    let email = std::env::var("MEGA_EMAIL")
        .map_err(|_| Error::InvalidInput("MEGA_EMAIL is not set".to_owned()))?;
    let password = std::env::var("MEGA_PASSWORD")
        .map_err(|_| Error::InvalidInput("MEGA_PASSWORD is not set".to_owned()))?;
    let mfa_code = std::env::var("MEGA_MFA_CODE").ok();

    let client = MegaClient::new(ClientOptions::default())?;
    let cancel = CancellationToken::new();
    let auth = client
        .auth_infos(&email, &password, mfa_code.as_deref(), &cancel)
        .await?;
    let _session = client.login_with_auth(&auth, &cancel).await?;
    client.logout(&cancel).await?;
    Ok(())
}
```

Restoring a persisted session token (synchronous, no request):

```rust,no_run
use meganz_api_rs::{ClientOptions, Error, LogonSessionToken, MegaClient};

fn restore(token: &LogonSessionToken) -> Result<MegaClient, Error> {
    let client = MegaClient::new(ClientOptions::default())?;
    client.login_with_token(token)?;
    Ok(client)
}
```

`AuthInfos` and `LogonSessionToken` own secret material: they redact `Debug`
and zeroize their data when dropped. Treat them like passwords and do not log
them (see [Security notes](#security-notes)).

## Nodes and mutations

`nodes(cancel)` fetches the flat node list from `f` and decodes owned and
shared nodes, including shared keys from `^!keys`, `ok` and `sk`.
`children(parent, cancel)` fetches the same list and filters direct children
of `parent`. Unsupported or undecodable nodes are omitted. The first trash
node is cached so `delete(..., true, cancel)` can move nodes to trash; if no
list has been fetched yet, it fetches nodes once to find the trash root.

- `create_folder(name, parent, cancel)` creates a directory under `parent`
  (which must not be a file).
- `rename(node, new_name, cancel)` renames a file or directory, preserving the
  node fingerprint, and returns the refreshed node.
- `move_node(node, destination, cancel)` moves a file or directory under
  `destination` and returns the refreshed node.
- `delete(node, move_to_trash, cancel)` moves a file or directory to trash
  when `move_to_trash` is `true`, or deletes it permanently when `false`.

```rust,no_run
use meganz_api_rs::{ClientOptions, Error, MegaClient, NodeType};
use tokio_util::sync::CancellationToken;

#[tokio::main]
async fn main() -> Result<(), Error> {
    let email = std::env::var("MEGA_EMAIL")
        .map_err(|_| Error::InvalidInput("MEGA_EMAIL is not set".to_owned()))?;
    let password = std::env::var("MEGA_PASSWORD")
        .map_err(|_| Error::InvalidInput("MEGA_PASSWORD is not set".to_owned()))?;

    let client = MegaClient::new(ClientOptions::default())?;
    let cancel = CancellationToken::new();
    let _session = client.login(&email, &password, &cancel).await?;

    let nodes = client.nodes(&cancel).await?;
    let root = nodes
        .iter()
        .find(|node| node.node_type() == NodeType::Root)
        .ok_or_else(|| Error::UnexpectedResponse("root node not found".to_owned()))?;
    let folder = client.create_folder("Reports", root, &cancel).await?;
    let renamed = client.rename(&folder, "Archive", &cancel).await?;
    let destination = client.create_folder("Destination", root, &cancel).await?;
    let moved = client.move_node(&renamed, &destination, &cancel).await?;
    let children = client.children(&destination, &cancel).await?;
    let _ = children.len();
    client.delete(&moved, true, &cancel).await?;
    client.delete(&destination, false, &cancel).await?;

    client.logout(&cancel).await?;
    Ok(())
}
```

Validation errors (empty names, file parents, root/inbox/trash mutations,
missing key material) return `Error::InvalidInput` before any request. A
logged-out client returns `Error::NotLoggedIn`.

## Downloads and uploads

Downloads take a `DownloadTarget`:

- `DownloadTarget::Node(&node)` for an owned file node.
- `DownloadTarget::PublicNode(&public_node)` for a file node returned by
  `nodes_from_link`.
- `DownloadTarget::FileLink(&link)` for a parsed public file link.

`download_to_bytes(target, cancel)` returns the plaintext in memory.
`download_to_writer(target, writer, cancel)` streams plaintext into any
`tokio::io::AsyncWrite + Unpin` and returns the number of bytes written; the
MetaMac checksum is verified only at end of stream, so a mismatch is reported
after plaintext may already have been written. For all-or-nothing output use
`download_to_file(target, destination, cancel)`: it writes to a temporary
sibling file, verifies the MetaMac, and atomically renames it over
`destination`. On failure the destination is left untouched.

Additive `download_to_bytes_with_progress(target, progress, cancel)`,
`download_to_writer_with_progress(target, writer, progress, cancel)` and
`download_to_file_with_progress(target, destination, progress, cancel)` behave
the same and invoke `progress: impl FnMut(TransferProgress)` inline as
plaintext is written (D-016). The legacy download methods keep their
signatures and pass a no-op observer.

Uploads:

- `upload_bytes(name, bytes, parent, modification_date, cancel)` uploads
  in-memory bytes as a new file node; `Some(seconds)` stores a fingerprint
  with that Unix modification date, `None` stores only the name. Retryable
  pack failures restart the whole upload from byte 0 with fresh key material
  under the same attributes, bounded by the client retry options.
- `upload_file(path, parent, cancel)` uploads the file at `path` using the
  final UTF-8 path component as the node name and the file's modification
  time for the fingerprint. It no longer reads the whole file into memory:
  plaintext is streamed through bounded buffers (at most one encrypted pack,
  one plaintext read chunk and cipher scratch), and the fingerprint is
  computed from seeked samples without retaining file bytes. Whole-upload
  retries reopen the file at byte 0 with fresh key/IV and the same
  attributes. Metadata/open/read failures return `Error::Io`; a file shorter
  or longer than its metadata size returns `Error::Upload` without sending the
  node-creating `p` request; cancellation returns `Error::Cancelled`.
- `upload_reader(name, reader, size, parent, cancel)` streams exactly `size`
  plaintext bytes from any `tokio::io::AsyncRead + Unpin` source with
  name-only attributes (no fingerprint and no modification date). It never
  rewinds a non-seekable source: `u` and `p` follow the normal API transport
  policy, but retryable pack codes `-3`, `-4`, `-5` or a pack transport
  failure return immediately without an upload-level retry. A source shorter
  or longer than `size` returns `Error::Upload`, reader I/O failures return
  `Error::Io`, and a declared size above `i64::MAX` is rejected before
  reading. Any validation, read, cipher, pack or cancellation failure before
  `p` is sent returns without sending `p`, so no file node is created.
- `upload_bytes_with_progress(name, bytes, parent, modification_date, progress,
  cancel)`, `upload_file_with_progress(path, parent, progress, cancel)` and
  `upload_reader_with_progress(name, reader, size, parent, progress, cancel)`
  insert `progress: impl FnMut(TransferProgress)` immediately before `cancel`
  and report plaintext progress (D-016). The legacy upload methods keep their
  signatures and pass a no-op observer.

Uploads are not resumable; only whole-upload retries for seekable/in-memory
sources are supported. `chunks_pack_size` bounds streaming memory: a positive
configured value caps each encrypted pack independently of total size, while
`-1` explicitly requests one pack for the whole upload and opts out of the
bounded-memory guarantee.

`TransferProgress` lives in `model` and is re-exported at the crate root. Its
`transferred()`, `total()` and `is_complete()` accessors carry only byte
counts; `Display` formats `transferred/total`, and neither `Debug` nor
`Display` includes names, keys, URLs or plaintext.

Progress semantics (D-016):

- `total` is the declared size for uploads and the `s` value resolved from
  `g` for downloads; every snapshot satisfies `0 <= transferred <= total`.
- Each attempt delivers an initial `0/total` snapshot after validation (and,
  for downloads, after `g` resolution) before data transfer begins. A
  zero-byte transfer delivers exactly one `0/0` snapshot.
- `transferred` counts plaintext bytes: for downloads after each successful
  plaintext write, and for uploads after each accepted upload pack. Updates
  are delivered only when the value changes and are non-decreasing within one
  attempt.
- Whole-upload retries start the next attempt with a fresh `0/total` snapshot,
  so values may decrease between attempts; `total/total` is delivered at most
  once per attempt.
- `transferred == total` means all plaintext bytes were written (downloads)
  or accepted in packs (uploads), not that MetaMac verification, flush/rename
  or `p` node creation succeeded. The final snapshot may precede the download
  MetaMac check or upload `p` request, and a failure afterwards emits no
  further snapshot.
- No snapshot is delivered after `Error::Cancelled` or any other error
  returns; failures before data transfer invoke no observer.
- The observer runs synchronously and inline on the calling task, is never
  spawned, and runs without any client lock held. Keep callbacks prompt and
  never block the async runtime.

```rust,no_run
use meganz_api_rs::{
    ClientOptions, DownloadTarget, Error, MegaClient, NodeType, TransferProgress,
};
use tokio_util::sync::CancellationToken;

#[tokio::main]
async fn main() -> Result<(), Error> {
    let email = std::env::var("MEGA_EMAIL")
        .map_err(|_| Error::InvalidInput("MEGA_EMAIL is not set".to_owned()))?;
    let password = std::env::var("MEGA_PASSWORD")
        .map_err(|_| Error::InvalidInput("MEGA_PASSWORD is not set".to_owned()))?;

    let client = MegaClient::new(ClientOptions::default())?;
    let cancel = CancellationToken::new();
    let _session = client.login(&email, &password, &cancel).await?;

    let nodes = client.nodes(&cancel).await?;
    let root = nodes
        .iter()
        .find(|node| node.node_type() == NodeType::Root)
        .ok_or_else(|| Error::UnexpectedResponse("root node not found".to_owned()))?;
    let uploaded = client
        .upload_bytes(
            "report.bin",
            b"synthetic bytes",
            root,
            Some(1_700_000_000),
            &cancel,
        )
        .await?;
    let _from_disk = client
        .upload_file_with_progress("local.bin", root, |progress: TransferProgress| {
            println!("upload {progress}");
        }, &cancel)
        .await?;
    let mut reader: &[u8] = b"synthetic stream";
    let _streamed = client
        .upload_reader("stream.bin", &mut reader, 16, root, &cancel)
        .await?;
    let written = client
        .download_to_file_with_progress(
            DownloadTarget::Node(&uploaded),
            "report.bin",
            |progress| println!("download {progress}"),
            &cancel,
        )
        .await?;
    let _ = written;

    client.logout(&cancel).await?;
    Ok(())
}
```

Upload entry points validate name, parent and session before doing local I/O
or network work. See D-016 for the full streaming and progress contract and
D-017 for the MSRV policy.

## Public links

Public link operations require an active session, authenticated or anonymous.
For link-only use, call `login_anonymous(&cancel)` first; otherwise the client
returns `Error::NotLoggedIn` before any request.

- `download_link(&node, &cancel)` exports a public link for a file or directory
  node. File links embed the full file key; folder links ensure the export
  share and embed the share key. Legacy and migrated `^!keys` accounts are
  handled automatically. Directory roots, inbox, trash and nodes without key
  material are rejected with `Error::InvalidInput`. The returned URL contains
  secret key material and must be handled accordingly.
- `PublicLink::parse(text)` accepts public file and folder URLs (including
  legacy `#!` / `#F!` fragments) and returns `Error::InvalidUri` for malformed
  links. `link.kind()`, `link.is_file()`, `link.is_folder()`, `link.id()` and
  `link.key()` expose the parsed link.
- `node_from_link(&link, &cancel)` resolves a public file link into a `Node`
  with decrypted attributes (`name`, `fingerprint`, `modification_date`), size
  and file attributes. Parent and owner are `None`.
- `nodes_from_link(&link, &cancel)` resolves a public folder link into
  `Vec<PublicNode>`. The share root is normalized to `NodeType::Root` with no
  parent; every `PublicNode` exposes `share_id()` and the node getters.

Exporting a link (the URL is secret):

```rust,no_run
use meganz_api_rs::{ClientOptions, Error, MegaClient, NodeType};
use tokio_util::sync::CancellationToken;

#[tokio::main]
async fn main() -> Result<(), Error> {
    let email = std::env::var("MEGA_EMAIL")
        .map_err(|_| Error::InvalidInput("MEGA_EMAIL is not set".to_owned()))?;
    let password = std::env::var("MEGA_PASSWORD")
        .map_err(|_| Error::InvalidInput("MEGA_PASSWORD is not set".to_owned()))?;

    let client = MegaClient::new(ClientOptions::default())?;
    let cancel = CancellationToken::new();
    let _session = client.login(&email, &password, &cancel).await?;
    let nodes = client.nodes(&cancel).await?;
    let directory = nodes
        .iter()
        .find(|node| node.node_type() == NodeType::Directory)
        .ok_or_else(|| Error::UnexpectedResponse("directory not found".to_owned()))?;
    let url = client.download_link(directory, &cancel).await?;
    let _ = url.len();

    client.logout(&cancel).await?;
    Ok(())
}
```

Downloading a public file link with an anonymous session:

```rust,no_run
use meganz_api_rs::{ClientOptions, DownloadTarget, Error, MegaClient, PublicLink};
use tokio_util::sync::CancellationToken;

#[tokio::main]
async fn main() -> Result<(), Error> {
    let link = PublicLink::parse(
        "https://mega.nz/file/EXAMPLE1#AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    )?;
    let client = MegaClient::new(ClientOptions::default())?;
    let cancel = CancellationToken::new();
    client.login_anonymous(&cancel).await?;

    let node = client.node_from_link(&link, &cancel).await?;
    let _ = node.size();
    let bytes = client
        .download_to_bytes(DownloadTarget::FileLink(&link), &cancel)
        .await?;
    let _ = bytes.len();

    client.logout(&cancel).await?;
    Ok(())
}
```

Resolving and downloading files from a public folder link:

```rust,no_run
use meganz_api_rs::{ClientOptions, DownloadTarget, Error, MegaClient, NodeType, PublicLink};
use tokio_util::sync::CancellationToken;

#[tokio::main]
async fn main() -> Result<(), Error> {
    let link = PublicLink::parse(
        "https://mega.nz/folder/Qy51yRAR#AAAAAAAAAAAAAAAAAAAAAA",
    )?;
    let client = MegaClient::new(ClientOptions::default())?;
    let cancel = CancellationToken::new();
    client.login_anonymous(&cancel).await?;

    let nodes = client.nodes_from_link(&link, &cancel).await?;
    for node in &nodes {
        if node.node_type() == NodeType::File {
            let bytes = client
                .download_to_bytes(DownloadTarget::PublicNode(node), &cancel)
                .await?;
            let _ = bytes.len();
        }
    }

    client.logout(&cancel).await?;
    Ok(())
}
```

`PublicLink` and `PublicNode` redact key material in `Debug`; the parsed key
bytes are still available through `PublicLink::key()` for callers that need
them, so never log them.

## Account information and file attributes

`account_info(cancel)` returns quota, used space and per-node storage metrics.
`session_history(cancel)` returns session rows with client, IP, country,
timestamps and `SessionStatus` flags; `SessionInfo` redacts its session id in
`Debug`. `download_file_attribute(&file_node, kind, cancel)` downloads a
thumbnail or preview and returns `Ok(None)` without a request when the node
has no attribute of that kind.

```rust,no_run
use meganz_api_rs::{ClientOptions, Error, FileAttributeType, MegaClient, NodeType};
use tokio_util::sync::CancellationToken;

#[tokio::main]
async fn main() -> Result<(), Error> {
    let email = std::env::var("MEGA_EMAIL")
        .map_err(|_| Error::InvalidInput("MEGA_EMAIL is not set".to_owned()))?;
    let password = std::env::var("MEGA_PASSWORD")
        .map_err(|_| Error::InvalidInput("MEGA_PASSWORD is not set".to_owned()))?;

    let client = MegaClient::new(ClientOptions::default())?;
    let cancel = CancellationToken::new();
    let _session = client.login(&email, &password, &cancel).await?;

    let info = client.account_info(&cancel).await?;
    let _ = (info.total_quota(), info.used_quota(), info.metrics().len());
    let sessions = client.session_history(&cancel).await?;
    let _ = sessions.len();

    let nodes = client.nodes(&cancel).await?;
    if let Some(file) = nodes.iter().find(|node| node.node_type() == NodeType::File) {
        let thumbnail = client
            .download_file_attribute(file, FileAttributeType::Thumbnail, &cancel)
            .await?;
        let _ = thumbnail.map(|bytes| bytes.len());
    }

    client.logout(&cancel).await?;
    Ok(())
}
```

## Cancellation tokens

Every asynchronous I/O method accepts `&CancellationToken` and passes it down
to the HTTP transport, retry/hashcash waiters and streaming loops. Cloning a
token is cheap and safe; keep one token per operation group or shutdown scope,
pass `&token` to each call, and call `cancel()` from a shutdown handler, UI
action or deadline task. The client returns `Error::Cancelled` promptly and
drops in-flight requests or streams; no polling is required.

```rust,no_run
use std::time::Duration;

use meganz_api_rs::{ClientOptions, Error, MegaClient};
use tokio_util::sync::CancellationToken;

#[tokio::main]
async fn main() -> Result<(), Error> {
    let email = std::env::var("MEGA_EMAIL")
        .map_err(|_| Error::InvalidInput("MEGA_EMAIL is not set".to_owned()))?;
    let password = std::env::var("MEGA_PASSWORD")
        .map_err(|_| Error::InvalidInput("MEGA_PASSWORD is not set".to_owned()))?;

    let client = MegaClient::new(ClientOptions::default())?;
    let cancel = CancellationToken::new();
    let timeout = cancel.clone();
    let deadline = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(30)).await;
        timeout.cancel();
    });

    let result = client.login(&email, &password, &cancel).await;
    deadline.abort();
    match result {
        Ok(_session) => println!("logged in"),
        Err(Error::Cancelled) => println!("login cancelled"),
        Err(error) => return Err(error),
    }
    Ok(())
}
```

Cancellation before a request returns `Error::Cancelled` without sending
anything. A cancelled `logout` leaves the local session active.

## Error handling

All fallible operations return `Error`:

- `Error::Api { code, name }` preserves a MEGA API error code and its static
  name. Use `error.api_code()` to extract the numeric code from any error and
  `api_code_name(code)` to map a code to its static name. Retry and hashcash
  handling happens inside the transport and is bounded by `ClientOptions`;
  callers only see the final error.
- `Error::Transport { kind, detail }` is a sanitized transport failure
  (`Timeout`, `Connect`, `Request` or `HttpStatus(status)`) with a static,
  redacted detail. It never contains URLs, query strings, session ids or
  response bodies.
- `Error::Cancelled`, `Error::NotLoggedIn`, `Error::AlreadyLoggedIn`,
  `Error::InvalidInput`, `Error::InvalidUri`, `Error::Unsupported` and
  `Error::UnexpectedResponse` describe local, session and response failures.
- `Error::ChecksumMismatch` reports a download whose MetaMac did not match.
  `Error::Crypto`, `Error::Upload`, `Error::Io` and `Error::Json` wrap the
  remaining cryptographic, upload, filesystem and serialization failures.

```rust,no_run
use meganz_api_rs::{api_code_name, Error};

fn describe(error: &Error) -> String {
    match error {
        Error::Api { code, name } => format!("MEGA API error {code} ({name})"),
        Error::Transport { kind, detail } => format!("transport error ({kind}): {detail}"),
        Error::Cancelled => "cancelled".to_owned(),
        Error::ChecksumMismatch => "file checksum mismatch".to_owned(),
        Error::NotLoggedIn => "not logged in".to_owned(),
        Error::InvalidInput(message) => format!("invalid input: {message}"),
        other => other.to_string(),
    }
}

fn name_for(error: &Error) -> Option<&'static str> {
    error.api_code().map(api_code_name)
}
```

Match on the variants you can handle and propagate the rest with `?`. Do not
log raw API payloads, request URLs or credentials while handling errors; the
crate already keeps secrets out of its own error and tracing output.

## Security notes

- **Redaction:** secret-bearing public types redact their secret fields in
  `Debug`. `AuthInfos` hides the login hash, password key and MFA code (email
  remains visible); `LogonSessionToken` hides the session id and master key;
  `PublicLink` hides the key; `Node` and `PublicNode` hide decrypted names and
  fingerprints; `SessionInfo` hides its session id. `PublicLink::key()`
  intentionally returns raw key bytes for callers that need them, and
  `recovery_key()` returns the secret recovery key, so treat their return
  values as secrets.
- **Zeroization:** `AuthInfos`, `LogonSessionToken`, the client's session
  state, cached keys and other owned secret buffers are zeroized when dropped
  or replaced. Zeroization limits accidental retention in memory; it does not
  protect secrets you print, serialize or persist yourself.
- **Do not log sensitive data:** never log passwords, password hashes, MFA
  codes or TOTP secrets, session ids, master or recovery keys, node/share
  keys, decrypted node names or attributes, file contents, or exported public
  link URLs (they embed link keys). This applies to debug prints, tracing
  spans, crash reports and telemetry. The library's own `tracing` events and
  errors are sanitized, but caller-supplied values are your responsibility.
- **MFA codes:** the crate accepts a one-time MFA code for the `mfa` login
  field. TOTP secret storage and code generation belong to the consuming
  application, not this crate.
- **Public links:** link operations still need an active session, so use
  `login_anonymous` for link-only consumers. Anonymous sessions use temporary
  credentials that are cleared by `logout`.
- **Endpoints and tests:** default options target MEGA's production API. The
  crate's test suite is offline and uses loopback mocks with synthetic values
  only; never point tests or examples at live accounts or real user data.
