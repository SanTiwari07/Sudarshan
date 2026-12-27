"""Pytest hooks for backend/tests (fixture modules live alongside tests)."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import os  # noqa: E402
import uuid  # noqa: E402

import pytest  # noqa: E402
import pytest_asyncio  # noqa: E402


@pytest_asyncio.fixture(
    params=[
        "sqlite",
        pytest.param(
            "postgres",
            marks=pytest.mark.skipif(
                not os.getenv("SUDARSHAN_TEST_POSTGRES_URL"),
                reason="set SUDARSHAN_TEST_POSTGRES_URL to a server where databases may be created",
            ),
        ),
    ],
    loop_scope="session",
)
async def fresh_database(request, tmp_path, monkeypatch):
    """
    An empty database, migrated the way the service does it at startup.

    Docker Compose runs the service on PostgreSQL while the tests only ever used
    SQLite, so a migration that could not work there went unnoticed.
    """
    from app.db import database, pool

    if request.param == "sqlite":
        monkeypatch.delenv("DATABASE_URL", raising=False)
        monkeypatch.setenv("SUDARSHAN_DB_PATH", str(tmp_path / "fresh.db"))
        await database.init_db()
        yield database
        return

    import asyncpg

    server = os.environ["SUDARSHAN_TEST_POSTGRES_URL"]
    name = f"sudarshan_test_{uuid.uuid4().hex[:12]}"
    admin = await asyncpg.connect(server)
    await admin.execute(f"CREATE DATABASE {name}")
    monkeypatch.setenv("DATABASE_URL", server.rsplit("/", 1)[0] + f"/{name}")
    monkeypatch.setenv("DB_POOL_MIN", "1")
    try:
        await database.init_db()
        yield database
    finally:
        monkeypatch.delenv("DATABASE_URL")
        await pool.init_pool()  # closes this pool and goes back to SQLite
        await admin.execute(f"DROP DATABASE {name} WITH (FORCE)")
        await admin.close()
