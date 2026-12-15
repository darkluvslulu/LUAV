# ADR-0011: Persistence

- Status: Accepted (design); implementation M3
- Date: 2026-12-15

## Decision
- SQLite via `Microsoft.Data.Sqlite` (MIT), only in `LUAV.Storage`, only in the service process.
- `%ProgramData%\LUAV\` ACL'd to SYSTEM + Administrators; WAL mode.
- Separate databases: events (size-capped ring, roll-off), findings/alerts (retained), audit (append-only,
  each row hashes the previous row), config.
- Evidence events referenced by findings are pinned against roll-off.
- Batched writes off the hot path; storage failure degrades to "evidence not persisted" (pipeline stage 8).
- No ORM initially (hand-written SQL with parameters) to keep dependencies and allocations low.

## Alternatives
LiteDB/RocksDB (less ubiquitous tooling); flat files (no query, harder integrity); ETW .etl retention
(huge, not queryable).

## Consequences / verify
Native SQLite binary bundled by `SQLitePCLRaw` — check version/CVE status at adoption.
