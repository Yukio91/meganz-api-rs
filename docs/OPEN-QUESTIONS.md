# Open questions

Decisions that need the project owner or an external check. Each question
names what is blocked and the safe default while it stays open. Resolved
answers move to `docs/DECISIONS.md`.

| ID | Question | Blocks | Safe default |
|---|---|---|---|
| Q-001 | Release metadata for crates.io: author strings and copyright line (GitHub owner, crate name and repository URL fixed by D-011/D-012) | T-120 (M5) | Use placeholder author metadata until answered; do not publish |
| Q-002 | Live smoke test policy: keep all tests strictly offline, or allow opt-in env-gated live tests against a dedicated test account? | T-118/T-120 finalization | Strictly offline; no live account tests |
| Q-003 | Checker DB contract: schema and status semantics of the production checker SQLite DB | Downstream checker project only | Do not touch production DB; inspect a read-only copy before slicing checker tasks |

## Q-001 - Release metadata

The GitHub repository and crate name are settled: `Yukio91/meganz-api-rs`
(`https://github.com/Yukio91/meganz-api-rs`), crate `meganz-api-rs` with
import name `meganz_api_rs` (D-012), and commit identity
`Yukio91 <20688341+Yukio91@users.noreply.github.com>` (D-011). Still open for
crates.io publication: the author string(s) and copyright line (`LICENSE`
currently says `meganz-api-rs contributors`) and whether the crates.io author
field should repeat the noreply address. Provide them before T-120; until then
nothing is published.

## Q-002 - Live smoke test policy

All tests currently run offline. The gate and CI must stay deterministic.
The owner should confirm whether 0.1.0 keeps tests strictly offline (safe
default, recommended) or whether opt-in `#[ignore]` live smoke tests against
a dedicated test account should be added later. No live credentials go into
the repository either way.

## Q-003 - Checker database contract

The downstream account checker must preserve the behavior of the existing C#
checker against its SQLite data: enabled accounts due for check, status
updates, TOTP handling and optional TOTP/KeePass imports. The production
database schema has not been inspected yet. Before slicing that separate
project, inspect a read-only copy (never the live file) and record the exact
tables, columns and update semantics in the checker repository. This does not
block `meganz-api-rs` M1-M5.
