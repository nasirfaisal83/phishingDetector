"""Unit tests for the stale-pool reset that makes history recover promptly after a long DB outage.

Found in the local outage drill on 2026-12-18: after a 45 s outage psycopg's pool backed off
exponentially between reconnect attempts, so saves stayed intermittent after the DB returned.
"""

import threading
import time

import pytest

from app.settings import Settings
from app.storage import HistoryUnavailable, Storage


class FailingPool:
    def __init__(self):
        self.closed = threading.Event()

    def connection(self):
        raise RuntimeError("connection refused")

    def close(self, timeout=None):
        self.closed.set()


def make_storage() -> Storage:
    return Storage(Settings(db_host="127.0.0.1"))


def test_long_failing_pool_is_discarded_and_closed():
    storage = make_storage()
    pool = FailingPool()
    storage._pool = pool
    storage._last_ok = time.monotonic() - 60  # no success for a minute

    with pytest.raises(HistoryUnavailable) as err:
        storage._run(lambda conn: None)

    assert err.value.code == "db_unavailable"
    assert storage._pool is None  # next request builds a fresh pool that connects immediately
    assert pool.closed.wait(2)


def test_recently_healthy_pool_is_kept():
    """A pool with a recent success is just busy or briefly blipping: keep it."""
    storage = make_storage()
    pool = FailingPool()
    storage._pool = pool
    storage._last_ok = time.monotonic()

    with pytest.raises(HistoryUnavailable):
        storage._run(lambda conn: None)

    assert storage._pool is pool
    assert not pool.closed.is_set()


def test_resets_are_rate_limited():
    storage = make_storage()
    storage._last_ok = time.monotonic() - 60
    storage._last_reset = time.monotonic()  # just reset
    pool = FailingPool()
    storage._pool = pool

    with pytest.raises(HistoryUnavailable):
        storage._run(lambda conn: None)

    assert storage._pool is pool


def test_success_records_last_ok():
    class OkPool:
        def connection(self):
            class Ctx:
                def __enter__(self):
                    return "conn"

                def __exit__(self, *a):
                    return False

            return Ctx()

    storage = make_storage()
    storage._pool = OkPool()
    storage._last_ok = 0.0
    assert storage._run(lambda conn: conn) == "conn"
    assert storage._last_ok > 0.0
