# meganz-api-rs

Standalone, asynchronous Rust client library for the MEGA cloud storage API.

`meganz-api-rs` is an independent, unofficial implementation of the protocol
used by MEGA's web client and SDK. It is not affiliated with, sponsored by or
endorsed by MEGA. Its public feature set follows the MIT-licensed C# package
[`MegaApiClient`](https://github.com/gpailler/MegaApiClient) by gpailler; see
`LICENSE` for attribution.

## Features and parity

- **Authentication and sessions:** prelogin v1/v2 key derivation, password
  login, one-time MFA codes, reusable `AuthInfos`, session restore from
  `LogonSessionToken`, anonymous sessions, recovery key export and logout.
- **Account:** quota and storage metrics plus session history.
- **Nodes:** flat node listings and children, shared nodes decrypted through
  `^!keys`, `ok` and `sk`, folder creation, rename with fingerprint
  preservation, move and delete (trash or permanent).
- **Public links:** export file and folder links (legacy and migrated
  `^!keys` accounts), parse file and folder links, resolve file metadata and
  folder trees, and download linked files.
- **Transfers:** chunked uploads from bytes, bounded-memory file streaming or
  any non-seekable `AsyncRead` source, streaming downloads to writers, atomic
  file downloads and in-memory downloads with MetaMac verification, inline
  plaintext progress reporting via `TransferProgress`, plus thumbnail/preview
  attribute downloads.
- **Transport and safety:** bounded retries with exponential backoff, hashcash
  challenges, request/connect timeouts, cancellation tokens on every async I/O
  call, redacted errors and tracing.

| Area | Public methods |
|---|---|
| Sessions | `auth_infos`, `login`, `login_with_mfa`, `login_with_auth`, `login_with_token`, `login_anonymous`, `logout`, `is_logged_in`, `recovery_key` |
| Account | `account_info`, `session_history` |
| Nodes | `nodes`, `children`, `create_folder`, `rename`, `move_node`, `delete` |
| Links | `download_link`, `PublicLink::parse`, `node_from_link`, `nodes_from_link` |
| Downloads | `download_to_bytes`, `download_to_writer`, `download_to_file`, `download_to_bytes_with_progress`, `download_to_writer_with_progress`, `download_to_file_with_progress`, `download_file_attribute` |
| Uploads | `upload_bytes`, `upload_file`, `upload_reader`, `upload_bytes_with_progress`, `upload_file_with_progress`, `upload_reader_with_progress` |
| Progress | `TransferProgress` |

The finalized method names are recorded in
[`docs/DECISIONS.md`](docs/DECISIONS.md) (D-013, D-016). Compared with the C#
`MegaApiClient`, exceptions, events and progress callbacks are replaced by
typed `Error` results, cancellation tokens, explicit `PublicLink` values and
inline `TransferProgress` observers; uploads accept bytes, file paths or
non-seekable `AsyncRead` streams (D-010, D-016). The full usage guide lives in
[`docs/USAGE.md`](docs/USAGE.md).

## Installation

The current release is **0.2.0**. Add the crate from crates.io to `Cargo.toml`:

```toml
[dependencies]
meganz-api-rs = "0.2"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
tokio-util = { version = "0.7", features = ["rt"] }
```

Minimum supported Rust version: **1.88** (edition 2021).

## Quickstart

The example matches [`examples/quickstart.rs`](examples/quickstart.rs): it
reads credentials from environment variables, logs in, lists the root folder's
children and logs out.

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
    for child in client.children(root, &cancel).await? {
        let _ = child.name();
    }

    client.logout(&cancel).await?;
    Ok(())
}
```

See [`examples/upload_file.rs`](examples/upload_file.rs) for a bounded-memory
upload with progress and [`examples/download_progress.rs`](examples/download_progress.rs)
for a public-link download with consumer-side throughput and ETA estimates.
[`examples/folder_link.rs`](examples/folder_link.rs) exports a folder link from
an authenticated session and resolves a folder link anonymously;
[`examples/mfa_login.rs`](examples/mfa_login.rs) logs in with a one-time MFA
code. Examples are compiled in CI but are not run against live accounts;
credentials, links and codes are read only from arguments or environment
variables.

## Authentication and MFA

`login(email, password, cancel)` performs prelogin and password derivation
(version 1 or 2, selected by the server) in one call, or use `auth_infos` to
derive reusable `AuthInfos` once and `login_with_auth` to start sessions later.
MFA codes are one-time codes generated by the caller: the crate neither stores
TOTP secrets nor generates codes. Pass the current code to `login_with_mfa`,
or to `auth_infos(..., Some(code), ...)`; the login request sends it in the
protocol's `mfa` field. A missing MFA code surfaces the MEGA API error `-26`.

```rust,no_run
use meganz_api_rs::{ClientOptions, Error, MegaClient};
use tokio_util::sync::CancellationToken;

#[tokio::main]
async fn main() -> Result<(), Error> {
    let email = std::env::var("MEGA_EMAIL")
        .map_err(|_| Error::InvalidInput("MEGA_EMAIL is not set".to_owned()))?;
    let password = std::env::var("MEGA_PASSWORD")
        .map_err(|_| Error::InvalidInput("MEGA_PASSWORD is not set".to_owned()))?;
    let mfa_code = std::env::var("MEGA_MFA_CODE")
        .map_err(|_| Error::InvalidInput("MEGA_MFA_CODE is not set".to_owned()))?;

    let client = MegaClient::new(ClientOptions::default())?;
    let cancel = CancellationToken::new();
    let _session = client
        .login_with_mfa(&email, &password, &mfa_code, &cancel)
        .await?;
    client.logout(&cancel).await?;
    Ok(())
}
```

`login` and `login_with_mfa` return a secret `LogonSessionToken` that can
restore a session later with `login_with_token(&token)` without any network
I/O. `is_logged_in` reports session state and `recovery_key()` returns the
base64url master key for authenticated sessions. `logout` clears all local
session state and caches.

## Public links

Public link operations require an active session, authenticated or anonymous.
Call `login_anonymous(&cancel)` for link-only use; otherwise the client
returns `Error::NotLoggedIn` before any request (D-007).

Export a file or folder link with `download_link(&node, &cancel)`. The returned
URL embeds secret key material, so handle it like a password. Parse links with
`PublicLink::parse` and download a file link directly, or resolve file metadata
with `node_from_link`. Folder links resolve to `Vec<PublicNode>` through
`nodes_from_link`; download file nodes with `DownloadTarget::PublicNode`.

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

    let bytes = client
        .download_to_bytes(DownloadTarget::FileLink(&link), &cancel)
        .await?;
    let _ = bytes.len();

    client.logout(&cancel).await?;
    Ok(())
}
```

See [`docs/USAGE.md`](docs/USAGE.md) for upload, download, folder-link,
cancellation, error-handling and security details.

## Account checker boundary

`meganz-api-rs` is a protocol and API client library only. It intentionally
excludes SQLite storage, account scheduling, checker policies, TOTP secret
storage and code generation, and CLI concerns; those belong to the separate
account checker that consumes this crate (D-010). Keep checker-specific logic
out of this repository.

## Development

```sh
cargo fmt --check
cargo check --examples --all-features
cargo clippy --all-targets --all-features -- -D warnings
cargo test
cargo doc --no-deps
```

The test suite is offline and deterministic: protocol behaviour is exercised
against loopback mocks and synthetic values, never live MEGA accounts. See
[`docs/USAGE.md`](docs/USAGE.md) for the API guide and
[`docs/TASKS.md`](docs/TASKS.md) for the task board.

Quality gate and worktree helper (Windows PowerShell 5.1+):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\gate.ps1 -BaseBranch develop
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\new-worktree.ps1 -Name <task-slug> -Base develop
```

## Release handoff (owner-only)

Preparing a release in the repository does not publish it. The owner performs
these steps with their own credentials; no tokens or credentials belong in the
repository or CI:

1. Land and merge the release changes, then push `develop` and `main`.
2. Tag the release commit with `v0.2.0` and push the tag.
3. Run `cargo publish` from an authenticated crates.io environment.
4. Verify the crates.io and docs.rs pages and the GitHub release/tag after
   propagation.

## Security

Report security vulnerabilities privately through GitHub Private Vulnerability
Reporting as described in [`SECURITY.md`](SECURITY.md). Do not open a public
issue for security problems, and do not include real credentials, session ids
or private links with keys in reports.

## Contributing workflow

The repository is developed with a task board and three agent roles:
supervisor, developer and reviewer. Read [`AGENTS.md`](AGENTS.md) for the
always-on rules, [`docs/DECISIONS.md`](docs/DECISIONS.md) for accepted
contract decisions and [`docs/TASKS.md`](docs/TASKS.md) for the board. Tasks
are sliced with scope and acceptance criteria before any work starts.

## License

MIT. Portions of the protocol behavior follow the MIT-licensed
[`MegaApiClient`](https://github.com/gpailler/MegaApiClient) by gpailler; see
`LICENSE`.
