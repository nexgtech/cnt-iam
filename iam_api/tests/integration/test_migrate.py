"""The migration runner: history, checksums and every refusal path (DDD §11)."""

import shutil
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from uuid import uuid4

import psycopg
import pytest
from psycopg import sql

from app.core.config import build_conninfo
from app.ops.migrate import MigrationError, apply_migrations, discover
from tests.integration.conftest import MIGRATIONS, PgInfo

pytestmark = pytest.mark.integration


@pytest.fixture
def empty_db(pg: PgInfo, superuser: psycopg.Connection[Any]) -> Iterator[psycopg.Connection[Any]]:
    name = f"migrate_{uuid4().hex[:10]}"
    superuser.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    conninfo = build_conninfo(
        host=pg.host,
        port=pg.port,
        dbname=name,
        user=pg.superuser,
        password=pg.superuser_password,
        sslmode="disable",
    )
    with psycopg.connect(conninfo, autocommit=True) as conn:
        yield conn
    superuser.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(name)))


@pytest.fixture
def scripts_dir(tmp_path: Path) -> Path:
    target = tmp_path / "migrations"
    shutil.copytree(MIGRATIONS, target)
    return target


def history(conn: psycopg.Connection[Any]) -> dict[str, str]:
    rows = conn.execute(
        "SELECT filename, checksum_sha256 FROM central_iam.schema_migrations"
    ).fetchall()
    return dict(rows)


def test_fresh_apply_records_every_script(empty_db: psycopg.Connection[Any]) -> None:
    result = apply_migrations(empty_db, MIGRATIONS)
    expected = [s.name for s in discover(MIGRATIONS)]
    assert result.applied == expected
    assert result.skipped == []
    recorded = history(empty_db)
    assert sorted(recorded) == expected  # including 000, applied before the table existed
    assert all(recorded[s.name] == s.checksum for s in discover(MIGRATIONS))


def test_rerun_is_a_no_op(empty_db: psycopg.Connection[Any]) -> None:
    apply_migrations(empty_db, MIGRATIONS)
    again = apply_migrations(empty_db, MIGRATIONS)
    assert again.applied == []
    assert len(again.skipped) == len(discover(MIGRATIONS))


def test_new_forward_script_is_applied(
    empty_db: psycopg.Connection[Any], scripts_dir: Path
) -> None:
    apply_migrations(empty_db, scripts_dir)
    (scripts_dir / "011_example_forward.sql").write_text(
        "BEGIN;\nSET LOCAL ROLE central_iam_owner;\n"
        "CREATE TABLE central_iam.example_forward (id int PRIMARY KEY);\nCOMMIT;\n"
    )
    result = apply_migrations(empty_db, scripts_dir)
    assert result.applied == ["011_example_forward.sql"]
    assert "011_example_forward.sql" in history(empty_db)


def test_edited_applied_script_is_refused(
    empty_db: psycopg.Connection[Any], scripts_dir: Path
) -> None:
    apply_migrations(empty_db, scripts_dir)
    target = scripts_dir / "005_api_catalog_grants.sql"
    target.write_text(target.read_text() + "\n-- sneaky edit\n")
    with pytest.raises(MigrationError, match=r"005_api_catalog_grants\.sql was edited"):
        apply_migrations(empty_db, scripts_dir)


def test_missing_applied_script_is_refused(
    empty_db: psycopg.Connection[Any], scripts_dir: Path
) -> None:
    apply_migrations(empty_db, scripts_dir)
    (scripts_dir / "010_functions_and_grants.sql").unlink()
    with pytest.raises(MigrationError, match="missing from disk"):
        apply_migrations(empty_db, scripts_dir)


def test_out_of_order_script_is_refused(
    empty_db: psycopg.Connection[Any], scripts_dir: Path
) -> None:
    (scripts_dir / "012_applied_first.sql").write_text("SELECT 1;\n")
    apply_migrations(empty_db, scripts_dir)
    (scripts_dir / "011_late_addition.sql").write_text("SELECT 1;\n")
    with pytest.raises(MigrationError, match="numbered below already-applied 012_applied_first"):
        apply_migrations(empty_db, scripts_dir)


def test_duplicate_numbers_are_refused(scripts_dir: Path) -> None:
    (scripts_dir / "003_duplicate.sql").write_text("SELECT 1;\n")
    with pytest.raises(MigrationError, match=r"duplicate script numbers: 003"):
        discover(scripts_dir)


def test_schema_without_history_is_refused(empty_db: psycopg.Connection[Any]) -> None:
    empty_db.execute("CREATE SCHEMA central_iam")
    with pytest.raises(MigrationError, match="no migration history"):
        apply_migrations(empty_db, MIGRATIONS)


def test_history_is_append_only(empty_db: psycopg.Connection[Any]) -> None:
    apply_migrations(empty_db, MIGRATIONS)
    with pytest.raises(psycopg.errors.InsufficientPrivilege, match="append-only"):
        empty_db.execute(
            "UPDATE central_iam.schema_migrations SET checksum_sha256 = repeat('0', 64)"
        )


def test_failed_script_stops_the_run(empty_db: psycopg.Connection[Any], scripts_dir: Path) -> None:
    apply_migrations(empty_db, scripts_dir)
    (scripts_dir / "011_broken.sql").write_text("BEGIN;\nSELECT no_such_function();\nCOMMIT;\n")
    (scripts_dir / "012_after.sql").write_text("SELECT 1;\n")
    with pytest.raises(psycopg.errors.UndefinedFunction):
        apply_migrations(empty_db, scripts_dir)
    recorded = history(empty_db)
    assert "011_broken.sql" not in recorded
    assert "012_after.sql" not in recorded
