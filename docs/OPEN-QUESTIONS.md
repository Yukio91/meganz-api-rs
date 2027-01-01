# Open questions

Decisions that need the project owner or an external check. Each question
names what is blocked and the safe default while it stays open. Resolved
answers move to `docs/DECISIONS.md`.

| ID | Question | Blocks | Safe default |
|---|---|---|---|
| Q-003 | Checker DB contract: schema and status semantics of the production checker SQLite DB | Downstream checker project only | Do not touch production DB; inspect a read-only copy before slicing checker tasks |
| Q-004 | Resumable transfer wire behavior: upload URL reuse/expiry, pack retry/offset semantics, `p` idempotency, download Range and cipher continuation | M9 upload/download task slicing | Keep whole-transfer retries; no persisted checkpoints or download resume until probed |
| Q-005 | Server-client event wire behavior: `wsc` parameters/auth, cursor seeding and expiry, batching/heartbeats, action payloads and error semantics | M10 notification stream implementation slices | No event channel; consumers refetch nodes explicitly; owner-run probes only |

## Q-003 - Checker database contract

The downstream account checker must preserve the behavior of the existing C#
checker against its SQLite data: enabled accounts due for check, status
updates, TOTP handling and optional TOTP/KeePass imports. The production
database schema has not been inspected yet. Before slicing that separate
project, inspect a read-only copy (never the live file) and record the exact
tables, columns and update semantics in the checker repository. This does not
block `meganz-api-rs` M1-M5.

## Q-004 - Resumable transfer wire behavior

D-019 stages resumable transfers but does not settle server behavior that the
current implementation and offline tests cannot verify. Answer these with
owner-run probes against disposable synthetic data, outside the automated
tests, CI and gate, and record only sanitized conclusions; never commit live
upload/download URLs, file keys, completion handles, session ids or user data.

- **Upload URL lifetime and reuse:** How long does a temporary `u` URL remain
  valid, is it bound to the declared size and session, and can a later attempt
  resume at a pack boundary with the same URL and ciphertext? If the URL
  expires, can a fresh `u` URL continue the same cipher state and uploaded
  bytes, or must the upload restart from byte 0?
- **Pack retry and offset semantics:** What does the upload endpoint return
  when an already accepted pack is re-posted, when an offset is skipped or
  when the final pack is re-sent? Is a pack POST idempotent, when exactly is
  the completion handle issued, and which numeric errors mean "re-query
  offset" versus "restart" or "fail"?
- **Completion and `p` idempotency:** What happens if `p` is retried after a
  lost response with the same completion handle, and can a completion handle
  be reused or does it expire? Is there a safe way to discover whether the
  file node was already created without creating duplicates?
- **Download Range support:** Does a download URL accept HTTP `Range`
  requests, which forms (`bytes=start-`, `bytes=start-end`) and status codes
  (`206`, `200`, `416`) are returned, and what headers (`Content-Range`,
  `Accept-Ranges`, entity validators) accompany them? Is a download URL
  reusable across requests, how long does it live, and must resume first
  re-issue `g`?
- **Cipher and MetaMac continuation:** Can a resumed download start only at
  cipher chunk boundaries, and how should the client carry or recompute the
  per-chunk MAC and folded file MAC before the final MetaMac check? Is the
  encrypted object immutable for the lifetime of the node and URL, and how
  are truncated or oversized range responses detected?

Safe default until answered: keep the existing whole-transfer retry
semantics, do not add persisted checkpoints and do not slice download-resume
implementation tasks.

## Q-005 - Server-client event wire behavior

D-020 fixes the verified `sc`/`wsc` facts and the additive M10 contract but
not the live wire behavior that only a server can settle. Answer these with
owner-run probes using disposable synthetic accounts/data, outside the
automated tests, CI and gate, and record only sanitized conclusions; never
commit live `w` poll URLs, session ids, cursors, keys, encrypted attributes or
user data. Treat `w`, `sn` and raw packets as sensitive while probing.

- **Endpoint, auth and transport:** Does `wsc` accept the empty POST with
  `sid`, `sn`, `isn=1` and `h=1` as observed in the SDK, or are `id`/`ak`/
  language parameters required? Do anonymous, MFA and business sessions work,
  and is folder-link access ever allowed? Is `w` always returned, how long do
  it and the cursor live, and must it be dropped on session change?
- **Cursor seeding and gaps:** Is `f`'s `sn` a base64 8-byte handle usable
  directly as the first `sn`? What happens with no `sn`, an old cursor, a
  cursor from another session, or after logout/login? Which response/error
  means "cursor too old" and forces a full refetch, and is `sn` ever absent
  from a batch?
- **Long-poll timing and batching:** How long does the server hold an idle
  long poll, what is the exact HTTP 103 heartbeat cadence, and what status or
  body signals a normal timeout? What is the maximum batch/payload size, how
  does `ir:1` interact with `sn`, and are `st`/`isn` ever required for a
  consumer that does not interleave client-server commands?
- **Action packet payloads:** What exact fields accompany `t`, `u`, `d` and
  `s`/`s2`, and can a node addition/update require fetching new share keys or
  `^!keys`? Are self-originating `i` packets always marked and safe to skip?
  Can a single logical change span multiple packets or batches, and which
  families must trigger node vs `^!keys` invalidation?
- **Error handling:** Which errors appear as bare `-3`, `-4`, `-6`, `-15`,
  `-16` or other codes on HTTP 200, and which advise a retry delay? Does `-6`
  really require `f` reload with `nocache`, and how is permanent session
  invalidation distinguished from transient throttling? What should a client
  do on malformed JSON, truncated streams or HTTP 500?

Safe default until answered: no event channel in the crate; consumers keep
explicit node refetches and M10 implementation tasks are not sliced beyond
the D-020 contract.
