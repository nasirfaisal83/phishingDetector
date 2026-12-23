"""Versioned SQL migrations and the restricted runtime role.

Run this with an admin identity only: the local Compose `migrate` job, or the AWS operator
helper (scripts/db_init.py) through an SSM tunnel. The application nodes never run it.

    python -m app.migrate        # reads DB_* and ADMIN_* / APP_DB_* settings from the environment

It is idempotent: applied versions are recorded in schema_migrations, the role is created or
its password reconciled, and the grants are re-applied every time.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import psycopg
from psycopg import sql

MIGRATIONS_DIR = Path(os.environ.get("MIGRATIONS_DIR", Path(__file__).resolve().parents[1] / "migrations"))


def migration_files(directory: Path = MIGRATIONS_DIR) -> list[tuple[str, Path]]:
    files = sorted(directory.glob("[0-9][0-9][0-9]_*.sql"))
    return [(f.name.split("_", 1)[0], f) for f in files]


def latest_version(directory: Path = MIGRATIONS_DIR) -> str:
    files = migration_files(directory)
    return files[-1][0] if files else "000"


def apply_migrations(conn: psycopg.Connection, directory: Path = MIGRATIONS_DIR) -> list[str]:
    """Apply pending migrations, each in its own transaction. Returns the versions applied."""
    conn.execute(
        "CREATE TABLE IF NOT EXISTS schema_migrations ("
        " version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())"
    )
    conn.commit()
    applied = {row[0] for row in conn.execute("SELECT version FROM schema_migrations")}
    done: list[str] = []
    for version, path in migration_files(directory):
        if version in applied:
            continue
        with conn.transaction():
            conn.execute(path.read_text(encoding="utf-8"))  # type: ignore[arg-type]  # trusted, versioned file
            conn.execute("INSERT INTO schema_migrations (version) VALUES (%s)", (version,))
        done.append(version)
    return done


def ensure_runtime_role(conn: psycopg.Connection, role: str, password: str) -> None:
    """Create the app login, or reset its password, and grant it only SELECT and INSERT."""
    if not role.replace("_", "").isalnum():
        raise ValueError("role name must be alphanumeric/underscore")
    exists = conn.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role,)).fetchone()
    verb = "ALTER" if exists else "CREATE"
    with conn.transaction():
        conn.execute(
            sql.SQL(
                verb + " ROLE {} WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE CONNECTION LIMIT 40 PASSWORD {}"
            ).format(sql.Identifier(role), sql.Literal(password))
        )
        db = conn.info.dbname
        conn.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(sql.Identifier(db), sql.Identifier(role)))
        conn.execute(sql.SQL("REVOKE CREATE ON SCHEMA public FROM PUBLIC"))
        conn.execute(sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(sql.Identifier(role)))
        conn.execute(sql.SQL("REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {}").format(sql.Identifier(role)))
        conn.execute(sql.SQL("GRANT SELECT, INSERT ON scans TO {}").format(sql.Identifier(role)))
        conn.execute(sql.SQL("GRANT SELECT ON schema_migrations TO {}").format(sql.Identifier(role)))
        conn.execute(sql.SQL("ALTER ROLE {} SET statement_timeout = '5s'").format(sql.Identifier(role)))


def _read(path_var: str, value_var: str) -> str:
    path = os.environ.get(path_var)
    if path:
        return Path(path).read_text(encoding="utf-8").strip()
    return os.environ.get(value_var, "")


def main() -> int:
    conninfo = psycopg.conninfo.make_conninfo(
        host=os.environ.get("DB_HOST", "localhost"),
        hostaddr=os.environ.get("DB_HOSTADDR") or None,
        port=os.environ.get("DB_PORT", "5432"),
        dbname=os.environ.get("DB_NAME", "phishing"),
        user=os.environ.get("ADMIN_DB_USER", "phishing_admin"),
        password=_read("ADMIN_DB_PASSWORD_FILE", "ADMIN_DB_PASSWORD"),
        sslmode=os.environ.get("DB_SSLMODE", "prefer"),
        sslrootcert=os.environ.get("DB_SSLROOTCERT") or None,
        connect_timeout="10",
        application_name="phishing-migrate",
    )
    app_role = os.environ.get("APP_DB_USER", "phishing_app")
    app_password = _read("APP_DB_PASSWORD_FILE", "APP_DB_PASSWORD")
    if not app_password:
        print("migrate: APP_DB_PASSWORD_FILE or APP_DB_PASSWORD is required", file=sys.stderr)
        return 2
    try:
        with psycopg.connect(conninfo) as conn:
            applied = apply_migrations(conn)
            ensure_runtime_role(conn, app_role, app_password)
    except psycopg.Error as exc:
        # Redacted: report the error class and SQLSTATE only, never connection details or SQL text.
        print(f"migrate: failed ({type(exc).__name__}, sqlstate={getattr(exc, 'sqlstate', None)})", file=sys.stderr)
        return 1
    print(f"migrate: ok (applied={applied or 'none'}, latest={latest_version()}, runtime role={app_role})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
