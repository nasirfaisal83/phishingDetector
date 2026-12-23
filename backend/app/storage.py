"""PostgreSQL history with a small, bounded, lazily opened connection pool.

Design:
- The app starts and serves /health without a database. The pool opens in the background, and
  failed connections are retried by the pool, so history recovers without an app restart.
- Every call is bounded: pool wait, connect timeout and statement timeout are all short.
- All functions are synchronous and run in FastAPI's threadpool, never on the event loop.
- Connections are always returned to the pool by context managers, including on errors.
- SQL is parameterized. Only sanitized summaries are written.
"""

from __future__ import annotations

import threading
import time
import uuid
from datetime import datetime
from typing import Any

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool

from .migrate import latest_version
from .settings import Settings


class HistoryUnavailable(Exception):
    """History storage cannot be reached or is misconfigured. Carries a safe code."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


_SUMMARY_COLUMNS = "scan_id, created_at, score, verdict, rules_version, reputation_status, node_id"


class Storage:
    def __init__(self, settings: Settings):
        self._settings = settings
        self._pool: ConnectionPool | None = None
        self._lock = threading.Lock()
        self.expected_schema = latest_version()
        self._last_ok = time.monotonic()
        self._last_reset = 0.0

    @property
    def enabled(self) -> bool:
        return self._settings.history_enabled

    def _conninfo(self) -> str:
        s = self._settings
        try:
            password = s.read_secret_file(s.db_password_file)
        except OSError:
            raise HistoryUnavailable("db_secret_unreadable") from None
        return psycopg.conninfo.make_conninfo(
            host=s.db_host,
            port=str(s.db_port),
            dbname=s.db_name,
            user=s.db_user,
            password=password or None,
            sslmode=s.db_sslmode,
            sslrootcert=str(s.db_sslrootcert) if s.db_sslrootcert else None,
            connect_timeout=str(s.db_connect_timeout_s),
            application_name=f"phishing-{s.node_id}"[:63],
            options=f"-c statement_timeout={s.db_statement_timeout_ms}",
        )

    def _get_pool(self) -> ConnectionPool:
        if not self.enabled:
            raise HistoryUnavailable("history_disabled")
        if self._pool is None:
            with self._lock:
                if self._pool is None:
                    s = self._settings
                    pool = ConnectionPool(
                        self._conninfo(),
                        min_size=s.db_pool_min,
                        max_size=max(s.db_pool_max, s.db_pool_min, 1),
                        timeout=s.db_pool_timeout_s,
                        open=False,
                        check=ConnectionPool.check_connection,  # drop dead connections after a DB restart
                        reconnect_timeout=30,
                        max_idle=120,
                        name="history",
                    )
                    pool.open(wait=False)
                    self._pool = pool
        return self._pool

    # A pool that has failed to reconnect for a while backs off exponentially (up to ~16 s between attempts),
    # which would delay recovery long after the database is back. If no call has succeeded for
    # RESET_AFTER_S, discard the pool (rate-limited) so the next request builds a fresh one that connects
    # at once. A merely busy pool still has recent successes, so it is never reset.
    RESET_AFTER_S = 5.0

    def _maybe_reset(self, failed_pool: ConnectionPool | None) -> None:
        now = time.monotonic()
        if (
            failed_pool is None
            or now - self._last_ok < self.RESET_AFTER_S
            or now - self._last_reset < self.RESET_AFTER_S
        ):
            return
        with self._lock:
            if self._pool is failed_pool:
                self._pool = None
                self._last_reset = now
                threading.Thread(target=failed_pool.close, kwargs={"timeout": 1}, daemon=True).start()

    def _run(self, fn):
        pool: ConnectionPool | None = None
        try:
            pool = self._get_pool()
            with pool.connection() as conn:
                result = fn(conn)
            self._last_ok = time.monotonic()
            return result
        except HistoryUnavailable:
            raise
        except psycopg.errors.UndefinedTable:
            raise HistoryUnavailable("schema_missing") from None
        except psycopg.errors.InsufficientPrivilege:
            raise HistoryUnavailable("db_permission_denied") from None
        except psycopg.errors.QueryCanceled:
            raise HistoryUnavailable("db_statement_timeout") from None
        except Exception as exc:  # PoolTimeout, OperationalError, network errors
            name = type(exc).__name__
            code = "db_pool_timeout" if name == "PoolTimeout" else "db_unavailable"
            self._maybe_reset(pool)
            raise HistoryUnavailable(code) from None

    # ------------------------------------------------------------------ writes

    def insert_scan(self, row: dict[str, Any]) -> None:
        def _insert(conn: psycopg.Connection) -> None:
            conn.execute(
                "INSERT INTO scans (scan_id, created_at, request_id, action, input_format, score, verdict,"
                " rules_version, findings, breakdown, reputation_status, warning_codes, partial_coverage,"
                " duration_ms, node_id, auth_status)"
                " VALUES (%(scan_id)s, %(created_at)s, %(request_id)s, 'scan', %(input_format)s, %(score)s,"
                " %(verdict)s, %(rules_version)s, %(findings)s, %(breakdown)s, %(reputation_status)s,"
                " %(warning_codes)s, %(partial_coverage)s, %(duration_ms)s, %(node_id)s, %(auth_status)s)",
                {**row, "findings": Jsonb(row["findings"]), "breakdown": Jsonb(row["breakdown"])},
            )
            conn.commit()

        self._run(_insert)

    # ------------------------------------------------------------------ reads

    def list_scans(self, limit: int) -> list[dict[str, Any]]:
        def _list(conn: psycopg.Connection):
            with conn.cursor(row_factory=dict_row) as cur:
                cur.execute(
                    f"SELECT {_SUMMARY_COLUMNS} FROM scans ORDER BY created_at DESC, scan_id DESC LIMIT %s",  # noqa: S608
                    (limit,),
                )
                return cur.fetchall()

        return self._run(_list)

    def get_scan(self, scan_id: uuid.UUID) -> dict[str, Any] | None:
        def _get(conn: psycopg.Connection):
            with conn.cursor(row_factory=dict_row) as cur:
                cur.execute(
                    f"SELECT {_SUMMARY_COLUMNS}, request_id, input_format, findings, breakdown, warning_codes,"  # noqa: S608
                    " partial_coverage, duration_ms, auth_status FROM scans WHERE scan_id = %s",
                    (scan_id,),
                )
                return cur.fetchone()

        return self._run(_get)

    def ready_check(self) -> str:
        """Bounded query proving connectivity, grants and the expected schema version."""

        def _check(conn: psycopg.Connection) -> str:
            row = conn.execute("SELECT max(version) FROM schema_migrations").fetchone()
            conn.execute("SELECT 1 FROM scans LIMIT 1")
            return row[0] if row and row[0] else "none"

        version = self._run(_check)
        if version != self.expected_schema:
            raise HistoryUnavailable("schema_version_mismatch")
        return version

    def close(self) -> None:
        if self._pool is not None:
            self._pool.close(timeout=2)


def utc_now() -> datetime:
    from datetime import UTC

    return datetime.now(UTC)
