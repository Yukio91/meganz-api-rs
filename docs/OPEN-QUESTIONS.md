# Open questions

Decisions that need the project owner or an external check. Each question
names what is blocked and the safe default while it stays open. Resolved
answers move to `docs/DECISIONS.md`.

| ID | Question | Blocks | Safe default |
|---|---|---|---|
| Q-003 | Checker DB contract: schema and status semantics of the production checker SQLite DB | Downstream checker project only | Do not touch production DB; inspect a read-only copy before slicing checker tasks |

## Q-003 - Checker database contract

The downstream account checker must preserve the behavior of the existing C#
checker against its SQLite data: enabled accounts due for check, status
updates, TOTP handling and optional TOTP/KeePass imports. The production
database schema has not been inspected yet. Before slicing that separate
project, inspect a read-only copy (never the live file) and record the exact
tables, columns and update semantics in the checker repository. This does not
block `meganz-api-rs` M1-M5.
