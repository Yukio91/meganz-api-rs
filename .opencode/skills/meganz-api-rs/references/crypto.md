# MEGA cryptography formats

Read when touching or consuming `src/crypto/`, key/attribute encoding, file
cipher, fingerprints, RSA session decryption or `^!keys`.

All current implementations mirror `MegaApiClient` and already carry golden
tests. New behavior needs a fixed vector from the reference or an
independent implementation; never derive vectors from a real account.

## Encoding conventions

- MEGA "base64" is URL-safe without padding (`util::base64_url_encode`).
  Decoding accepts URL-safe or standard alphabet, optional padding and commas
  (`util::base64_decode`).
- Keys and handles are raw bytes; API JSON carries base64url strings.
- `util::serialize_long` is MEGA's compact length-prefixed little-endian
  integer (1 length byte + N LE bytes); `deserialize_long` mirrors
  `DeserializeToLong`.

## Key wrapping (AES-ECB blocks)

`crypto::{decrypt_key, encrypt_key}` apply AES-ECB to every 16-byte block
(AES-128/192/256). The C# name "AES key decryption" is ECB block-wise mode;
do not replace it with a KDF. Data length must be a multiple of 16.

Node keys on the wire (`k` field): `"<handle>:<base64(encrypted key)>"`, where
the encrypted key is 16 bytes (directories) or 32 bytes (files) encrypted
with the account master key or the matching share key. File full key layout:

```
bytes 0..16  : file_key XOR iv
bytes 16..24 : iv
bytes 8..16  : file_key[8..16] XOR meta_mac
bytes 24..32 : meta_mac
```

`file_cipher::build_full_key` / `split_full_key` implement this.

## Node attributes

`crypto::attributes::Attributes`:
- Plaintext = `b"MEGA"` + JSON (`{"n":"name","c":"fingerprint"}`, optional
  fields skipped). Unknown JSON fields are ignored.
- Padding: always append `16 - (len % 16)` zero bytes (a full zero block when
  aligned), then AES-CBC with zero IV and no further padding
  (`encrypt_cbc_zero_iv` / `decrypt_cbc_zero_iv`).
- `modification_date()` decodes the `c` fingerprint and reads the compact
  integer starting at offset 16.

## Password derivation and login hash

- `util::password_bytes`: pack UTF-16 code units, keep only the low byte of
  each, zero-pad to a 4-byte multiple (matches C# `ToBytesPassword`; ASCII
  equals UTF-8).
- v1 (`password::prepare_key_v1`): start with the fixed 16-byte key, 65536
  iterations; each iteration encrypts the running key (AES-ECB) with every
  zero-padded 16-byte chunk of password bytes as key.
- v1 login hash (`generate_hash_v1`): lowercase email bytes XOR-folded into
  16 bytes, 16384 AES-ECB encryptions with the password key, keep bytes 0..4
  and 8..12 (8 bytes), base64url.
- v2 (`password::derive_key_v2`): PBKDF2-HMAC-SHA512 over `password_bytes`
  and the prelogin salt, 100000 iterations, 32 bytes out: bytes 0..16 are
  the password key for decrypting the master key, bytes 16..32 are the login
  hash (base64url) sent as `uh`.

## File content cipher

`crypto::file_cipher`:
- Chunk starts: start at 0; for `idx = 1..=8`, add `idx * 131072` while
  `chunk_start < size - idx * 131072`; then add `1048576` while
  `chunk_start + 1048576 < size`.
- The AES-CTR-like block counter runs continuously across the whole file
  (counter block = 8-byte `iv` followed by the big-endian 64-bit block
  position starting at 1), using the 16-byte `file_key`. At each chunk
  boundary the per-chunk AES-ECB MAC state is re-seeded from `iv` and the
  finished chunk MAC is folded into the file MAC; the counter does not
  reset at chunk boundaries. Chunk MACs cover plaintext/ciphertext blocks
  as in the reference.
- Chunk MACs are condensed into the 8-byte `meta_mac`; decrypt `finish()`
  verifies it and returns `Error::ChecksumMismatch`.
- `FileCipher::update` accepts arbitrary slice sizes; call `finish()` once
  after all bytes. `chunk_pack_sizes(positions, total_len, pack_size)` computes
  upload fragment sizes; `pack_size == -1` packs all chunks.

## Fingerprints

`crypto::fingerprint`:
- `<= 16` bytes: raw bytes zero-padded to 16.
- `<= 8192` bytes: four CRC32 (reflected polynomial `0xEDB88320`, seed
  `0xFFFF_FFFF`) over four contiguous equal quarters.
- Larger files: four crc values; each chains 32 sparse 64-byte samples across
  the file (`offset = (len - 64) * index / 127`), next seed is the bitwise
  complement of the previous CRC.
- Serialized fingerprint = 16 CRC bytes + `serialize_long(mtime_secs)`,
  base64url (`fingerprint_bytes`, `fingerprint_from_reader`).

## RSA private key and session id

`crypto::rsa::RsaPrivateKey`:
- `parse(encrypted_privk, master_key)`: zero-pad ciphertext to a 16-byte
  multiple, decrypt with AES-ECB using master key, parse four MPIs
  (`p, q, d, u`).
- `decrypt` computes `m^d mod (p*q)` without CRT; `decrypt_session_id`
  decrypts an MPI-encoded `csid` and returns the first 43 decrypted bytes as
  base64url (the session id). Minimum valid length is 43 bytes.
- `Debug` is redacted; decrypted buffers are zeroized.

## `^!keys` user attribute

`crypto::keys_attribute`:
- Container: byte 0 = version 20, byte 1 = 0, bytes 2..14 = 12-byte nonce,
  bytes 14.. = AES-128-GCM ciphertext + 16-byte tag (no AAD).
- Key = HKDF-SHA256(ikm = account master key, salt = empty, info = `[1]`, 16
  bytes).
- Plaintext records: `tag (1) | length (3, big-endian) | value`, order
  preserved. Known tags: `4` = generation (u32 BE), `48` = share keys. Each
  share key = 6-byte handle + 16-byte raw key + flags byte
  (`TRUSTED=0x01`, `IN_USE=0x02`). Unknown records are preserved on
  serialize; missing share-key record is appended. Nonce is random per
  serialize; caller increments generation before saving (see T-108).
