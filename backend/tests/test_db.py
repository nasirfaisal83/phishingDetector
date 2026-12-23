"""Integration tests against a real PostgreSQL 17 (the Compose `testdb` service, tmpfs, loopback port).

    make test-db      # starts testdb, runs `pytest -m db`, stops it

The runtime role is created exactly as in production (app.migrate.ensure_runtime_role), and the
tests prove it can only SELECT and INSERT.
"""

import json
import os
import time
import uuid
from datetime import UTC, datetime

import psycopg
import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from app.migrate import apply_migrations, ensure_runtime_role, latest_version
from app.settings import Settings
from app.storage import HistoryUnavailable, Storage

from .conftest import SAMPLES

pytestmark = pytest.mark.db

HOST = os.environ.get("TEST_DB_HOST", "127.0.0.1")
PORT = int(os.environ.get("TEST_DB_PORT", "55432"))
ADMIN = f"host={HOST} port={PORT} dbname=phishing_test user=test_admin password=test-only-not-secret connect_timeout=3"
ROLE = "phishing_app_test"
ROLE_PASSWORD = "role-test-password"  # noqa: S105 - throwaway test database only


@pytest.fixture(scope="module")
def admin():
    try:
        conn = psycopg.connect(ADMIN, autocommit=False)
    except psycopg.OperationalError:
        pytest.fail("testdb is not reachable; run `make test-db` (it starts the Compose testdb service)")
    conn.execute("DROP TABLE IF EXISTS scans, schema_migrations")
    conn.commit()
    apply_migrations(conn)
    ensure_runtime_role(conn, ROLE, ROLE_PASSWORD)
    yield conn
    conn.close()


@pytest.fixture
def clean(admin):
    admin.execute("TRUNCATE scans")
    admin.commit()


@pytest.fixture
def settings(tmp_path, admin):
    secret = tmp_path / "db_password"
    secret.write_text(ROLE_PASSWORD)
    return Settings(
        db_host=HOST,
        db_port=PORT,
        db_name="phishing_test",
        db_user=ROLE,
        db_password_file=secret,
        db_sslmode="disable",
        node_id="node-db-test",
    )


@pytest.fixture
def storage(settings):
    s = Storage(settings)
    yield s
    s.close()


def runtime_conn():
    return psycopg.connect(
        f"host={HOST} port={PORT} dbname=phishing_test user={ROLE} password={ROLE_PASSWORD} connect_timeout=3"
    )


def row(score=70, created_at=None, scan_id=None):
    return {
        "scan_id": scan_id or uuid.uuid4(),
        "created_at": created_at or datetime.now(UTC),
        "request_id": uuid.uuid4(),
        "input_format": "txt",
        "score": score,
        "verdict": "likely_phishing" if score >= 60 else "low_risk",
        "rules_version": "1",
        "findings": [{"id": "LINK_IP", "category": "links", "points": 20, "reason": "r", "evidence": [], "count": 1}],
        "breakdown": {"categories": [], "sum_after_caps": score, "total": score, "adjustments": []},
        "reputation_status": "disabled",
        "warning_codes": [],
        "partial_coverage": False,
        "duration_ms": 3,
        "node_id": "node-db-test",
        "auth_status": "disabled",
    }


def test_migrations_are_repeatable(admin):
    assert apply_migrations(admin) == []
    ensure_runtime_role(admin, ROLE, ROLE_PASSWORD)  # reconcile is idempotent too


def test_ready_check_reports_expected_schema(storage):
    assert storage.ready_check() == latest_version() == "002"


def test_insert_and_read_back(storage, clean):
    r = row()
    storage.insert_scan(r)
    got = storage.get_scan(r["scan_id"])
    assert got["score"] == 70 and got["findings"][0]["id"] == "LINK_IP"
    assert storage.get_scan(uuid.uuid4()) is None


def test_list_is_newest_first_with_stable_tie_breaker(storage, clean):
    same_time = datetime(2026, 1, 1, tzinfo=UTC)
    ids = sorted((uuid.uuid4() for _ in range(3)), key=str)
    for scan_id in ids:
        storage.insert_scan(row(created_at=same_time, scan_id=scan_id))
    newer = row(created_at=datetime(2026, 1, 2, tzinfo=UTC))
    storage.insert_scan(newer)
    listed = [r["scan_id"] for r in storage.list_scans(10)]
    assert listed[0] == newer["scan_id"]
    assert listed[1:] == sorted(ids, key=lambda u: u.hex, reverse=True)
    assert len(storage.list_scans(2)) == 2


def test_check_constraint_rejects_out_of_range_score(storage, clean):
    with pytest.raises(HistoryUnavailable):
        storage.insert_scan(row(score=101))


def test_verified_safe_verdict_and_auth_status_round_trip(storage, clean):
    r = {**row(score=0), "verdict": "verified_safe", "auth_status": "verified"}
    storage.insert_scan(r)
    got = storage.get_scan(r["scan_id"])
    assert got["verdict"] == "verified_safe"
    assert got["auth_status"] == "verified"


@pytest.mark.parametrize("field,value", [("verdict", "safe"), ("auth_status", "trusted")])
def test_check_constraints_reject_unknown_codes(storage, clean, field, value):
    bad = {**row(score=0), field: value}
    with pytest.raises(HistoryUnavailable):
        storage.insert_scan(bad)


@pytest.mark.parametrize(
    "statement",
    [
        "DROP TABLE scans",
        "DELETE FROM scans",
        "UPDATE scans SET score = 0",
        "TRUNCATE scans",
        "CREATE TABLE sneaky (id int)",
        "ALTER TABLE scans ADD COLUMN x int",
    ],
)
def test_runtime_role_cannot_modify_schema_or_data(statement):
    with runtime_conn() as conn, pytest.raises(psycopg.errors.InsufficientPrivilege):
        conn.execute(statement)


def test_unreachable_database_fails_fast_and_safely(tmp_path):
    secret = tmp_path / "pw"
    secret.write_text("x")
    s = Storage(Settings(db_host="127.0.0.1", db_port=1, db_password_file=secret, db_pool_timeout_s=1.0))
    start = time.monotonic()
    with pytest.raises(HistoryUnavailable) as err:
        s.insert_scan(row())
    assert time.monotonic() - start < 5
    assert err.value.code in ("db_pool_timeout", "db_unavailable")
    s.close()


def test_api_end_to_end_with_real_database(settings, storage, clean, admin):
    marker = "OKAPI-MARKER-55d1"
    email = f"From: {marker} <help@examp1e.org>\nSubject: act now {marker}\n\nconfirm your password http://192.0.2.9/{marker}\n"
    with TestClient(create_app(settings, storage)) as client:
        assert client.get("/ready").json()["status"] == "ready"
        saved = client.post("/api/scans", files={"file": (f"{marker}.txt", email.encode(), "text/plain")}).json()
        assert saved["history_saved"] is True and saved["score"] == 70
        for name in ("neutral.txt", "medium.txt"):
            client.post("/api/scans", files={"file": (name, (SAMPLES / name).read_bytes(), "text/plain")})
        listing = client.get("/api/scans?limit=10").json()["items"]
        assert [i["score"] for i in listing] == [25, 0, 70]
        detail = client.get(f"/api/scans/{saved['scan_id']}").json()
        assert detail["request_id"] == saved["request_id"] and detail["node_id"] == "node-db-test"

    dump = admin.execute("SELECT row_to_json(s)::text FROM scans s").fetchall()
    admin.commit()
    assert dump and all(marker not in r[0] for r in dump)
    assert "192.0.2.9" not in json.dumps(dump)  # only the defanged form may be stored
