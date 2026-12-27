# MEGA protocol: nodes, links and transfers

Read when implementing or testing node DTOs, node tree assembly, CRUD
mutations, public links, download/upload or file attributes. Envelope,
retry and auth conventions are in [protocol.md](protocol.md).

## Node list (`f`)

- Request: `{"a":"f","c":1}`. Folder link: query `n=<shareId>` and body
  `{"a":"f","c":1,"r":1}`.
- Response: `{"f":[<node>...],"ok":[{"h":"<handle>","k":"<b64 enc key>"}]}`.
  `ok` may be absent; `f` contains root, inbox, trash and all nodes.
- Raw node fields:

| Field | Type | Meaning |
|---|---|---|
| `h` | string (8 chars) | node handle |
| `t` | int | 0 file, 1 directory, 2 root, 3 inbox, 4 trash |
| `p` | string | parent handle (absent/empty on roots) |
| `u` | string | owner handle |
| `a` | string | base64url encrypted `MEGA{json}` attributes |
| `k` | string | `"handle:b64key"` entries separated by `/` |
| `ts` | int | creation time, Unix seconds |
| `s` | int | file size in bytes (files) |
| `fa` | string | file attributes `id:type*handle/...` (optional) |
| `sk` | string | incoming share key encrypted with account master key |
| `su` | string | sharing id (optional, not needed for decoding) |

- Key selection (`Node.cs` semantics; implement in T-107/T-109):
  - Share keys are 16-byte raw keys. `ok[].k` and node `sk` arrive encrypted
    with the account master key: decrypt with `decrypt_key` once. `^!keys`
    stores raw 16-byte keys; they replace `ok` entries for the same handle.
  - `k` may contain several `/`-separated entries. Pick one whose handle is
    a known share key when available (first entry otherwise). For folder
    links the root id (a node whose `h` is not any node's `p`) is the
    master-key handle and the matching entry must be chosen.
  - Split entry as `handle:base64key`; decode key (must be 16 or 32 bytes).
    If handle matches a known share key, decrypt that share key with the
    master key and use it as the work key for this node; otherwise use the
    account master key. `full_key = decrypt_key(encrypted_key, work_key)`.
  - File: `split_full_key(full_key)` -> file key, iv, meta_mac. Directory:
    `full_key` is the 16-byte node key. Decrypt `a` with the node key.
  - Missing/empty/invalid `k` or undecodable attributes mark the node
    unsupported: exclude it from normal results without failing the whole
    call; never panic on partially shared nodes.
- `^!keys` refresh: if the `f` response references a share-key handle never
  seen before, reload `^!keys` once and re-decode the same response (T-109).
- `nodes()` returns the flat list of supported nodes (roots and children).
  `children(parent)` filters by `parent_id`; the trash node is cached by type
  for delete-to-trash.

## CRUD mutations

- Create folder: `{"a":"p","t":"<parentId>","n":[{"h":"xxxxxxxx","t":1,
  "a":"<b64 attrs>","k":"<b64 enc key>"}]}`. Generate random 16-byte node key;
  attributes = `MEGA{"n":"<name>"}` encrypted with node key; `k` = node key
  encrypted with account master key (AES-ECB). Parent must not be a file.
  Response is a node list (`f`) containing the created node (decode with
  master key).
- Rename: `{"a":"a","n":"<nodeId>","attr":"<b64 attrs>"}`. Re-encrypt
  attributes with the node key preserving the fingerprint (`c`) field.
  Returns the updated node.
- Move: `{"a":"m","n":"<nodeId>","t":"<destinationParentId>"}`. Source must be
  file/directory; destination must not be a file.
- Delete: move to trash = move to the account Trash node id; permanent
  delete = `{"a":"d","n":"<nodeId>"}`. Reject roots/trash/inbox as source.
- Validation failures return typed input errors before any network call.

## Public links

- Link formats:
  - New: `<web>/file/<id>#<key>` and `<web>/folder/<id>#<key>` (web base
    default from `ClientOptions`).
  - Legacy fragment: `#!<id>!<key>` (file) and `#F!<id>!<key>` (folder).
  - Key is MEGA base64; decode with tolerant `util::base64_decode`; reject
    missing/empty id or key and undecodable keys as `Error::InvalidUri`.
- Export file link: `{"a":"l","n":"<nodeId>"}` -> handle string; URL =
  `<web>/file/<handle>#<base64url(32-byte full_key)>`.
- Export folder link: see export share below; URL keys are 16-byte share keys.
- Resolve file link (`node_from_link`): require file link; request
  `{"a":"g","g":1,"p":"<id>"}` -> `{g:url, s:size, at:<b64 attrs>,
  fa:<file attrs>}`; decrypt `at` with the link's file key; return a public
  node (type File, id, size, attributes, file attributes, key parts).
- Public link operations require an active session (authenticated or
  anonymous), matching the reference (`LoginAnonymous` + link API).

## Folder export share (`s2` / `^!keys`)

- To create a folder download link, ensure an export share key for the node:
  - Legacy account (no `^!keys`): if the node has no existing shared key,
    generate a random 16-byte share key and send
    `{"a":"s2","n":"<nodeId>","ha":"<b64 enc>","s":[{"r":0,"u":"EXP"}],
    "cr":<share data>,"ok":"<b64 enc>"}` where `ok` = share key encrypted with
    master key, `ha` = `(nodeId+nodeId)` bytes encrypted with master key, and
    `cr` contains the node plus all recursive descendants: each full key is
    encrypted with the share key. `cr` is serialized by ShareData as
    `[[rootId], [itemIds...], [0, idx, encKey, 0, idx, encKey, ...]]`.
    Re-fetch nodes afterwards to read the new shared key.
  - Migrated account (`^!keys` present): find the node's share key; if absent
    add a new random 16-byte key with `TRUSTED` flag via the `^!keys` update
    flow (T-108). Send `s2` with `ok` and `ha` = base64 of 16 zero bytes
    (fields still required), and include `cr` only when the share key does
    not yet have `IN_USE`. After success set `IN_USE` on the share key via
    `^!keys` update (if trusted). Return the share key.
- Folder link resolution (`nodes_from_link`): require folder link; request
  `f` with query `n=<shareId>` and body `{c:1, r:1}`; decode nodes using the
  link key as master key and root-id handle as in the key-selection rules;
  return public nodes (root type mapped to Root, share id attached).

## Download

- Owned node: `{"a":"g","g":1,"n":"<nodeId>"}`; public node adds query
  `n=<shareId>`; link id uses `{"a":"g","g":1,"p":"<id>"}`. Response:
  `{g:url, s:size, at:attrs, fa:file_attrs}`.
- GET the URL as a byte stream; decrypt with `FileCipher::decrypt(file_key,
  iv, size, meta_mac)`. Verify MetaMac at EOF; mismatch ->
  `Error::ChecksumMismatch`. Stream with bounded buffers and cancellation;
  file output must not leave a partial destination on error/cancel (write to
  a sibling temp file and rename on success, remove on failure).
- Node/file attribute crypto: `at` and node `a` decrypt with node/file key.

## Upload

- Entry points: file path and in-memory bytes (non-seekable streams out of
  scope). Validate parent is not a file and not public.
- Request upload URL: `{"a":"u","s":<size>}` -> `{"p":"<upload_url>"}`.
- Encrypt with `FileCipher::encrypt` using random 16-byte file key and
  8-byte iv; pack chunks with `chunk_pack_sizes(chunk_positions(size),
  size, options.chunks_pack_size)`. For each pack, POST raw encrypted bytes
  to `<upload_url>/<chunk_start_position>` (content type raw/octet-stream).
  - Empty response body = success; otherwise body is either a 27-byte
    completion handle (MEGA base64; C# accepts when `FromBase64().Length ==
    27`) or a numeric API error code. Keep the final completion handle.
  - Retry whole upload from byte 0 on `-3`, `-4`, `-5` or transport errors
    with server-side retry delay/backoff, bounded by `max_attempts`.
- Attributes: `MEGA{"n":"<name>","c":"<fingerprint>"}` where fingerprint
  comes from plaintext CRC sampling plus modification date (if provided);
  encrypted with the file key. Full key = `build_full_key(file_key, iv,
  meta_mac)`; encrypt 32-byte full key with master key (AES-ECB).
- Create file node: `{"a":"p","t":"<parentId>","n":[{"h":"<completion
  handle>","t":0,"a":"<b64 attrs>","k":"<b64 enc full key>"}]}` -> `f` list
  with the created node; decode with master key and return it.

## File attributes (thumbnail/preview)

- Node `fa` entries parse as `id:type*handle` (split `/`), type 0 thumbnail,
  1 preview; invalid entries are ignored.
- Download: `{"a":"ufa","ssl":2,"r":1,"fah":"<handle>"}` -> `{"p":"<url>"}`;
  POST raw 6-byte handle to `<url>/0`. Response layout: 8-byte handle +
  4-byte little-endian data size + encrypted data. Verify handle and size
  match, then decrypt with AES-CBC zero IV using the node key
  (`decrypt_cbc_zero_iv`). Missing attribute -> `Ok(None)`; checksum/length
  mismatch -> `UnexpectedResponse`.
