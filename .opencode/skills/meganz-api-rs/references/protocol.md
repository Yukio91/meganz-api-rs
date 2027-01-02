# MEGA protocol: transport, auth and account

Read when implementing the transport, request envelope, retries, hashcash,
login/session lifecycle, account info, session history, `^!keys` flow or
server-client events.
Endpoint payloads for nodes, links and transfers live in
[endpoints.md](endpoints.md).

## API envelope and query parameters

- Default API base: `https://g.api.mega.co.nz/cs`; POST JSON body is a
  single-element array: `[{"a":"<action>", ...fields}]`.
- Query parameters: `id` (u32 request sequence starting at 0, incremented per
  request and wrapped), `ak` (application key, default from `ClientOptions`),
  `sid` (session id after login), plus request-specific args (e.g. `n` for
  folder-link node fetch). Query values must be URL-encoded.
- Success: `[{"...": ...}]` -> first element is the typed response payload.
  API_OK `0` (scalar `0` or `[0]`, e.g. `sml` success) is also success and
  decodes to JSON `0`; typed callers that expect an object reject it as an
  unexpected response. Error: `[<code>]` or scalar `<code>` ->
  `Error::Api { code, name }`. An empty body or JSON null is treated as
  retryable `-3`. Malformed shapes and unexpected types are
  `Error::UnexpectedResponse`; do not echo raw bodies.
- HTTP error mapping mirroring `WebClient_HttpClient`:
  - HTTP 500 with reason phrase `Server Too Busy` -> synthetic `-3`.
  - HTTP 402 with `X-Hashcash` header -> synthetic `[-27, "<challenge>"]`.
  - Other non-2xx HTTP status is a transport error (sanitized, no URL/sid in
    `Display` or `Debug`).
- Retries (`ClientOptions` defaults: 17 attempts, 100 ms first delay, factor
  1.5, integer truncated, optional cap):
  - API code `-3` (RequestFailedRetry), empty body: wait `retry_delay` and
    retry up to `max_attempts`.
  - `-27` (HashcashRequired): solve the challenge and retry with
    `X-Hashcash` header; at most `max_hashcash_attempts` (default 3) solved
    tokens per request, then return `Error::Api(-27)`. Solving resets the
    normal attempt counter to the first attempt (mirrors the reference).
  - Other API errors are returned immediately preserving their code.
  - Upload retries add `-4` and `-5` (see endpoints).
- Transport requests enforce a bounded timeout from `ClientOptions` (fields
  added in T-103) and honor the caller's cancellation token before sending,
  between retries and while streaming bodies.

## Hashcash (`X-Hashcash`)

- Challenge format: `version:easiness:param:token` (at least 4 `:`-separated
  parts). Version must be `1`; `token` is MEGA base64 decoding to at least 48
  bytes (use 48).
- Threshold: `(((easiness & 63) << 1) + 1) << (((easiness >> 6) * 7) + 3)`
  (use wide math to avoid overflow).
- Precompute a 4-byte prefix buffer followed by 262144 copies of the 48-byte
  token (total 12,582,916 bytes). Loop: SHA-256 the whole buffer; take the
  first 4 hash bytes as a big-endian u32; accept when `value <= threshold`.
  Otherwise increment the 4-byte prefix as a little-endian unsigned counter
  and repeat.
- Response header value: `1:<token-string-from-challenge>:<base64url(4-byte prefix)>`.
- Run the search on the blocking pool from async code, check cancellation
  between iterations, and keep the pure search/solver separate from HTTP.
  Tests must not mine a realistic difficulty; test parsing/threshold/format
  with controlled internals.

## Authentication and session

- Prelogin: `{"a":"us0","user":"<email>"}` -> `{"v":1|2,"s":"<salt>"}`.
  - v2 when `v == 2` and salt is non-empty: `derive_key_v2` ->
    `password_key[0..16]`, login hash = base64url(bytes 16..32).
  - v1 when `v == 1` (or v2 without salt fallback is not used by reference;
    decide strictly: v2+salt else v1, other versions -> `Unsupported`).
    Password key = `prepare_key_v1`, login hash = `generate_hash_v1(email)`
    with lowercased email.
- Auth infos are reusable credentials: email, login hash, password key (16
  bytes), optional MFA code. Zeroize/redact in memory and `Debug`.
- Login: `{"a":"us","user":"<email>","uh":"<login hash>"}` plus `"mfa":"<6-digit
  code>"` when supplied. The `mfa` field is the current one-time code; the
  TOTP secret and code generation belong to the caller/checker. Response:
  - `k`: base64url AES-ECB-encrypted 16-byte master key; decrypt with the
    password key.
  - `privk`: base64url RSA private key (padded, ECB-decrypted with master
    key); used only to decrypt `csid`.
  - `csid`: base64url MPI; RSA-decrypt and take the first 43 bytes, base64url
    -> session id. `tsid` is the temporary session id for anonymous login.
- Session token = session id + master key; restoring it requires no request.
  `login` with an active session returns `Error::AlreadyLoggedIn`; operations
  requiring a session return `Error::NotLoggedIn`.
- Anonymous login:
  1. Generate random 16-byte master key, 16-byte password key, 16-byte
     challenge. `k` = AES-ECB encrypt master key with password key; `ts` =
     challenge || AES-ECB encrypt challenge with master key.
  2. `{"a":"up","k":"<k>","ts":"<ts>"}` -> user handle string.
  3. `{"a":"us","user":"<handle>"}` -> `tsid`; use it as session id with the
     random master key. Mark session as anonymous/not authenticated.
- Logout: authenticated sessions send `{"a":"sml"}` then clear state and
  cached `^!keys`; anonymous sessions only clear local state. `sml` success
  may be API_OK `0` (scalar or `[0]`). Clear session id, master key, RSA key,
  cached node/trash/keys state.
- Recovery key: base64url of the master key, only for authenticated
  sessions; anonymous -> `Error::Unsupported`.

## Account information and session history

- Account info: `{"a":"uq","strg":1,"xfer":0,"pro":0}` -> `{mstrg, cstrg,
  cstrgn}`. `mstrg` total quota, `cstrg` used quota, `cstrgn` map node id ->
  `[bytes_used, files_count, folders_count]`. Expose typed `AccountInfo` and
  storage metrics; missing fields fail as `UnexpectedResponse`.
- Session history: `{"a":"usl","x":1}` -> JSON array of row arrays:
  `[0]` login time epoch secs, `[1]` last seen epoch, `[2]` client string,
  `[3]` ip string, `[4]` country, `[5]` current flag (`1`), `[6]` session id,
  `[7]` active flag (`1`). Status: set `CURRENT` when `[5] == 1`, `ACTIVE`
  when `[7] == 1`, and `EXPIRED` when neither bit is set. Malformed rows -> 
  `UnexpectedResponse` (no fake entries, no panic). Session ids are redacted
  in `Debug`/logs.

## `^!keys` user attribute flow

- Fetch: `{"a":"ug","v":1}` -> `{"^!keys":{"av":"<base64 container>","v":"<version>"}}`.
  Missing/empty `^!keys` marks a legacy account (share keys can still come
  from `ok`/`sk` in the `f` response).
- Parse container with `KeysAttribute::parse(container, master_key)`; cache
  `generation`, share keys, raw container and version. Ignore a parsed
  generation older than the cached generation; keep version for updates.
- Update: copy current parsed attribute, apply mutation, increment
  generation, serialize with master key, then send
  `{"a":"upv","^!keys":["<base64 container>","<previous version>"]}` ->
  `{"^!keys":"<new version>"}`. On `-8` (ResourceExpired) reload via `ug`,
  re-apply the mutation to the fresh attribute, and retry up to 5 attempts;
  after 5 failures return the error. Commit the cache only after success.
- Parsing/decryption failure of `^!keys` does not block login or nodes that
  do not need unknown share keys; node decoding falls back to share keys
  returned in `ok`/`sk`.

## Server-client events (`sc`/`wsc`)

SDK reference behavior behind D-020 and Q-005 (not live-verified); not
implemented in 0.2.0.

- Requires an authenticated account session. The SDK long-polls with an
  empty POST to the API root's `wsc?sn=<cursor>&isn=1&h=1&sid=<session id>`;
  `h=1` requests HTTP 103 heartbeats while waiting. A response `w` supplies
  the next poll URL instead of the default; treat it as a session-bound
  secret. The SDK reference uses a 20 s pre-response heartbeat timeout, a
  40 s response timeout and capped exponential backoff.
- Response object: `w` (alternate poll URL), `ir` (`1` = more batches
  follow), `a` (action packet array), `sn` (new cursor, base64 8-byte
  handle, last field). `f` responses also carry `sn`, which the current
  `GetNodesResponse` ignores. The `sc?c=50` user-alert channel is separate.
- Action packet: `a` (type) first; optional `i` originating client-instance
  id (the SDK matches it against a random per-session client id, not the
  account session id, and skips self-originating packets except `d`/`t`),
  optional `isn` interim cursor (the SDK applies it only after composite
  move `d`+`t` or new-share `s`+`t` pairs complete) and `st` opaque sequence
  tag ordering packets against in-flight client commands. Node/share
  families: `t` add node, `u` update node (`n` handle, optional `u` owner,
  `at` encrypted attributes, `ts` timestamp), `d` delete node, `s`/`s2`
  share change. Other families carry contacts, attributes, links, account,
  chat and set data; payloads include handles and encrypted strings.
- An HTTP 200 body may instead be a bare error code: `-3` retry, `-4` rate
  limit, `-6` too many pending updates (SDK reloads nodes with `f`), `-15`
  bad session (stop), `-16` blocked (stop). HTTP failures are retried by the
  SDK with backoff while the channel is active; unexpected bodies or unknown
  error codes stop the channel.
- Open wire questions are tracked in Q-005; no live endpoint or secret
  enters tests or examples.
