# Run Local Temporal via Native start-dev and SQLite

We will run the dedicated local Temporal Server on the Mac Studio using native `temporal server start-dev` with SQLite file persistence (`--db-filename`), isolated localhost ports (`127.0.0.1:7333` gRPC, `8333` Web UI, `9333` metrics), a dedicated `factory` namespace (30-day retention), a user `launchd` LaunchAgent (`ProcessType=Standard`, `ExitTimeOut=30`), and `envconfig` (`[profile.factory]` in `temporal.toml`). Because `start-dev` does not enable WAL or macOS `F_FULLFSYNC` by default and does not run incremental SQLite schema migrations across server upgrades, we explicitly pass `--sqlite-pragma` durability flags (`journal_mode=WAL`, `synchronous=FULL`, `fullfsync=ON`, `busy_timeout=5000`), pin Homebrew updates (`brew pin temporal`), take automated daily hot backups via `sqlite3 ... "VACUUM INTO ..."`, and ship idempotent setup/backup/upgrade scripts for clean upgrades and machine migrations.

## Considered Options

- **Docker Compose + PostgreSQL 16 (`temporalio/samples-server/compose/`)**: Supports in-place schema migrations via `temporal-sql-tool` and production-DB parity, but makes the Linux container VM a hard runtime dependency for the **Orchestrator** itself and consumes higher baseline RAM on the Mac Studio.

## Consequences

- Zero container dependency for the **Orchestrator** control plane and complete port/profile isolation from ad-hoc default `7233`/`8233` Temporal dev servers.
- Major Temporal CLI/Server upgrades require a scripted drain → `VACUUM INTO` backup → unpin/upgrade/re-pin → DB rotation workflow rather than in-place SQLite migrations.
- Migrating later to local PostgreSQL or Temporal Cloud requires zero code changes thanks to `envconfig`.
