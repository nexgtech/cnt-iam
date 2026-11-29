"""Apply DDL scripts with a checksummed history (DDD §11). ``python -m app.ops.migrate``.

Scripts are ``migrations/NNN_name.sql``, applied in numeric order. Each run:

* skips scripts already recorded in ``central_iam.schema_migrations`` whose
  SHA-256 still matches;
* refuses to continue if a recorded script was edited (checksum mismatch),
  if a recorded script is missing from disk, if a new script is numbered
  below one already applied, or if the schema exists with no history;
* applies new scripts and records each one immediately after it succeeds.

Each script manages its own transaction (``BEGIN``/``COMMIT``). ``000_roles.sql``
(cluster roles) and ``013_audit_search.sql`` (role membership, ADR-037) must run
as a superuser/DBA; the rest run as the
schema owner via ``SET LOCAL ROLE``, so the connecting user must be a
superuser or a member of ``central_iam_owner`` (i.e. ``central_iam_migrator``).
"""

import argparse
import hashlib
import sys
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated, Any, Self

import psycopg
from pydantic import Field, SecretStr, ValidationError, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.core.config import Environment, PostgresSslMode, build_conninfo, describe_validation_error

DEFAULT_MIGRATIONS_DIR = Path(__file__).resolve().parents[2] / "migrations"
_SCRIPT_GLOB = "[0-9][0-9][0-9]_*.sql"


class MigrationError(RuntimeError):
    """Migrations cannot be applied safely. The message is safe to print."""


@dataclass(frozen=True)
class Script:
    path: Path
    checksum: str

    @property
    def name(self) -> str:
        return self.path.name

    @classmethod
    def load(cls, path: Path) -> "Script":
        return cls(path=path, checksum=hashlib.sha256(path.read_bytes()).hexdigest())


@dataclass
class MigrationResult:
    applied: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)


def discover(directory: Path) -> list[Script]:
    """All scripts in numeric order. Duplicate numbers are refused."""
    scripts = [Script.load(p) for p in sorted(directory.glob(_SCRIPT_GLOB))]
    numbers = [s.name[:3] for s in scripts]
    duplicates = sorted({n for n in numbers if numbers.count(n) > 1})
    if duplicates:
        raise MigrationError(f"duplicate script numbers: {', '.join(duplicates)}")
    if not scripts:
        raise MigrationError(f"no migration scripts found in {directory}")
    return scripts


def _has_history_table(conn: psycopg.Connection[Any]) -> bool:
    row = conn.execute("SELECT to_regclass('central_iam.schema_migrations') IS NOT NULL").fetchone()
    return bool(row and row[0])


def _schema_exists(conn: psycopg.Connection[Any]) -> bool:
    row = conn.execute("SELECT to_regnamespace('central_iam') IS NOT NULL").fetchone()
    return bool(row and row[0])


def _record(conn: psycopg.Connection[Any], script: Script) -> None:
    conn.execute(
        "INSERT INTO central_iam.schema_migrations (filename, checksum_sha256) VALUES (%s, %s)",
        (script.name, script.checksum),
    )


def apply_migrations(conn: psycopg.Connection[Any], directory: Path) -> MigrationResult:
    """Apply pending scripts from ``directory``. ``conn`` must be in autocommit mode.

    Raises:
        MigrationError: If the history and the scripts on disk disagree.
    """
    scripts = discover(directory)
    on_disk = {s.name: s for s in scripts}

    if _has_history_table(conn):
        history = dict(
            conn.execute(
                "SELECT filename, checksum_sha256 FROM central_iam.schema_migrations"
            ).fetchall()
        )
    elif _schema_exists(conn):
        raise MigrationError(
            "schema central_iam exists but has no migration history (created before "
            "migration tracking). Reset the database and apply again."
        )
    else:
        history = {}

    missing = sorted(set(history) - set(on_disk))
    if missing:
        raise MigrationError(f"applied scripts missing from disk: {', '.join(missing)}")
    for name, recorded in history.items():
        if on_disk[name].checksum != recorded.strip():
            raise MigrationError(
                f"{name} was edited after it was applied (checksum mismatch). Never edit an "
                "applied script; add a new forward script instead."
            )
    latest_applied = max(history, default="")
    pending = [s for s in scripts if s.name not in history]
    out_of_order = [s.name for s in pending if s.name < latest_applied]
    if out_of_order:
        raise MigrationError(
            f"scripts numbered below already-applied {latest_applied}: {', '.join(out_of_order)}"
        )

    result = MigrationResult(skipped=sorted(history))
    unrecorded: list[Script] = []
    for script in pending:
        try:
            conn.execute(script.path.read_bytes())  # the script runs its own transaction
        except psycopg.Error:
            # A failure inside the script's BEGIN..COMMIT leaves that transaction
            # aborted; end it so nothing from the failed script persists.
            conn.execute("ROLLBACK")
            raise
        unrecorded.append(script)
        # The history table is created by 001; record everything applied so far.
        if _has_history_table(conn):
            for done in unrecorded:
                _record(conn, done)
            unrecorded.clear()
        result.applied.append(script.name)
    if unrecorded:
        raise MigrationError("scripts applied but the history table was never created")
    return result


class MigrateSettings(BaseSettings):
    """Connection for the migration job (a DBA/migrator login, never the runtime role)."""

    model_config = SettingsConfigDict(env_file=None, extra="ignore", frozen=True)

    environment: Environment
    postgres_host: str
    postgres_port: Annotated[int, Field(ge=1, le=65535)] = 5432
    postgres_db: str = "central_iam"
    postgres_sslmode: PostgresSslMode = "verify-full"
    migrate_db_user: str = "central_iam_migrator"
    migrate_db_password: SecretStr

    @model_validator(mode="after")
    def _guard(self) -> Self:
        if self.migrate_db_user == "central_iam_runtime":
            raise ValueError("MIGRATE_DB_USER must not be the runtime role")
        if self.environment is not Environment.LOCAL and self.postgres_sslmode != "verify-full":
            raise ValueError(f"POSTGRES_SSLMODE must be 'verify-full' in {self.environment.value}")
        return self

    def conninfo(self) -> str:
        """libpq connection string. Contains the password: never log it."""
        return build_conninfo(
            host=self.postgres_host,
            port=self.postgres_port,
            dbname=self.postgres_db,
            user=self.migrate_db_user,
            password=self.migrate_db_password.get_secret_value(),
            sslmode=self.postgres_sslmode,
            connect_timeout=10,
            application_name="central-iam-migrate",
        )


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point."""
    parser = argparse.ArgumentParser(prog="migrate", description="Apply Central IAM DDL scripts")
    parser.add_argument("--dir", type=Path, default=DEFAULT_MIGRATIONS_DIR)
    args = parser.parse_args(argv)
    try:
        settings = MigrateSettings()
    except ValidationError as exc:
        print(f"migrate: {describe_validation_error(exc)}", file=sys.stderr)  # noqa: T201
        return 2
    try:
        with psycopg.connect(settings.conninfo(), autocommit=True) as conn:
            result = apply_migrations(conn, args.dir)
    except MigrationError as exc:
        print(f"migrate: {exc}", file=sys.stderr)  # noqa: T201
        return 1
    except psycopg.Error as exc:
        print(f"migrate: database error: {type(exc).__name__}: {exc}", file=sys.stderr)  # noqa: T201
        return 1
    for name in result.applied:
        print(f"applied  {name}")  # noqa: T201
    print(f"{len(result.applied)} applied, {len(result.skipped)} already up to date")  # noqa: T201
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
