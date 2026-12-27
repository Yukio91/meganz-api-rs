# Meganz

Rust rewrite of the MEGA tooling previously built around the C#
`MegaApiClient` library:

- **`megaz`** (`crates/megaz`) — standalone, reusable async client library for
  the MEGA cloud storage API.
- **`mega-account-checker`** (`crates/mega-account-checker`, planned) — CLI
  service that checks MEGA accounts on a schedule and stores their folder and
  file trees with sizes.

## Status

Early work in progress. The workspace currently contains the `megaz` crate
with the completed cryptography layer:

- AES helpers (ECB key wrapping, CBC zero-IV attributes)
- password derivation v1 (`PrepareKey` / `GenerateHash`) and v2
  (PBKDF2-HMAC-SHA512)
- file content cipher (AES-CTR variant with chunk MACs and MetaMac)
- RSA private key parsing and session id decryption
- file fingerprints and node attributes
- `^!keys` attribute (HKDF-SHA256 + AES-128-GCM)

The HTTP/API client, the checker CLI and deployment files are not implemented
yet.

## Development

```sh
cargo test -p megaz
```

## License

MIT. Portions of the protocol behavior follow the MIT-licensed
[`MegaApiClient`](https://github.com/gpailler/MegaApiClient) by gpailler; see
`LICENSE`.
