# meganz-api-rs

Standalone, asynchronous Rust client library for the MEGA cloud storage API.

`meganz-api-rs` is an independent, unofficial implementation of the protocol
used by MEGA's web client and SDK. It is not affiliated with, sponsored by or
endorsed by MEGA. Its public feature set follows the MIT-licensed C#
[`MegaApiClient`](https://github.com/gpailler/MegaApiClient) by gpailler; see
`LICENSE` for attribution.

## Status

Early work in progress. The current milestone provides the cryptography layer:

- AES helpers (ECB key wrapping, CBC zero-IV attributes)
- password derivation v1 (`PrepareKey` / `GenerateHash`) and v2
  (PBKDF2-HMAC-SHA512)
- file content cipher (AES-CTR variant with chunk MACs and MetaMac)
- RSA private key parsing and session id decryption
- file fingerprints and node attributes
- `^!keys` attribute (HKDF-SHA256 + AES-128-GCM)

The HTTP transport, API client, file operations and releases are sliced on the
task board in [`docs/TASKS.md`](docs/TASKS.md) and tracked by milestone in
[`docs/ROADMAP.md`](docs/ROADMAP.md).

## Development

```sh
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
```

Quality gate and worktree helper (Windows PowerShell 5.1+):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\gate.ps1 -BaseBranch develop
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\new-worktree.ps1 -Name <task-slug> -Base develop
```

## Contributing workflow

The repository is developed with a task board and three agent roles:
supervisor, developer and reviewer. Read [`AGENTS.md`](AGENTS.md) for the
always-on rules and [`docs/TASKS.md`](docs/TASKS.md) for the board. Tasks are
sliced with scope and acceptance criteria before any work starts.

## License

MIT. Portions of the protocol behavior follow the MIT-licensed
[`MegaApiClient`](https://github.com/gpailler/MegaApiClient) by gpailler; see
`LICENSE`.
