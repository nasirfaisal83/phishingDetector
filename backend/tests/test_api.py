import json
import logging
import uuid

import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from app.reputation import FakeReputation
from app.scanner.rules import RULES_VERSION
from app.settings import Settings
from app.storage import HistoryUnavailable

from .conftest import SAMPLES


class FakeStorage:
    """In-memory stand-in for Storage with switchable failures."""

    expected_schema = "001"

    def __init__(self):
        self.rows: dict[uuid.UUID, dict] = {}
        self.fail_insert = False
        self.fail_read = False

    enabled = True

    def insert_scan(self, row):
        if self.fail_insert:
            raise HistoryUnavailable("db_unavailable")
        self.rows[row["scan_id"]] = dict(row)

    def list_scans(self, limit):
        if self.fail_read:
            raise HistoryUnavailable("db_unavailable")
        rows = sorted(self.rows.values(), key=lambda r: (r["created_at"], str(r["scan_id"])), reverse=True)
        return rows[:limit]

    def get_scan(self, scan_id):
        if self.fail_read:
            raise HistoryUnavailable("db_unavailable")
        return self.rows.get(scan_id)

    def ready_check(self):
        if self.fail_read:
            raise HistoryUnavailable("db_unavailable")
        return "001"

    def close(self):
        pass


@pytest.fixture
def storage():
    return FakeStorage()


@pytest.fixture
def client(storage):
    settings = Settings(node_id="node-test", release="test", max_upload_bytes=4096)
    with TestClient(create_app(settings, storage)) as c:
        yield c


def upload(client, name="high-risk.txt", content=None, field="file"):
    data = content if content is not None else (SAMPLES / name).read_bytes()
    return client.post("/api/scans", files={field: (name, data, "text/plain")})


# ------------------------------------------------------------------ happy path


def test_health_is_fast_and_dependency_free(client, storage):
    storage.fail_read = True
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok", "node_id": "node-test", "release": "test", "rules_version": RULES_VERSION}
    assert r.headers["X-Demo-Node"] == "node-test"


def test_scan_returns_result_and_saves_history(client, storage):
    r = upload(client)
    assert r.status_code == 200
    body = r.json()
    assert body["score"] == 70 and body["verdict"] == "likely_phishing"
    assert body["history_saved"] is True and body["warnings"] == []
    assert [f["id"] for f in body["findings"]] == ["SENDER_LOOKALIKE", "LINK_IP", "URGENCY", "CREDENTIALS"]
    assert r.headers["X-Request-ID"] == body["request_id"]
    assert uuid.UUID(body["scan_id"]) in storage.rows


def test_cli_and_api_agree(client):
    from app.scanner.analyze import analyze

    for name in ("neutral.txt", "medium.txt", "high-risk.txt", "html-mismatch.eml", "invoice-attachment.eml"):
        api = upload(client, name).json()
        local = analyze((SAMPLES / name).read_bytes(), name)
        assert api["score"] == local.score
        assert [f["id"] for f in api["findings"]] == [f.id for f in local.findings]


def test_detail_and_list_round_trip(client):
    scan_ids = [upload(client, n).json()["scan_id"] for n in ("neutral.txt", "medium.txt", "high-risk.txt")]
    listing = client.get("/api/scans?limit=2").json()
    assert listing["limit"] == 2
    assert [i["scan_id"] for i in listing["items"]] == scan_ids[::-1][:2]  # newest first
    detail = client.get(f"/api/scans/{scan_ids[2]}").json()
    assert detail["score"] == 70 and detail["findings"][0]["id"] == "SENDER_LOOKALIKE"
    assert "email" not in json.dumps(detail).lower() or "examp1e[.]org" in json.dumps(detail)


def test_request_ids_are_server_generated_and_not_echoed(client):
    r = client.get("/health", headers={"X-Request-ID": "attacker-chosen"})
    assert r.headers["X-Request-ID"] != "attacker-chosen"
    uuid.UUID(r.headers["X-Request-ID"])


# ------------------------------------------------------------------ validation


@pytest.mark.parametrize(
    ("kwargs", "status", "code"),
    [
        ({"content": b""}, 400, "empty_file"),
        ({"content": b"\x00\x01binary"}, 400, "binary_content"),
        ({"content": b"x" * 5000}, 413, "file_too_large"),
        ({"name": "mail.pdf", "content": b"%PDF-1.4"}, 415, "unsupported_format"),
        ({"field": "other", "content": b"hello"}, 422, "unexpected_fields"),
    ],
)
def test_invalid_uploads_return_envelope(client, kwargs, status, code):
    r = upload(client, **kwargs)
    assert r.status_code == status
    err = r.json()["error"]
    assert err["code"] == code
    assert err["request_id"] == r.headers["X-Request-ID"]


def test_missing_file_field(client):
    r = client.post("/api/scans", data={"note": "x"}, files={})
    assert r.status_code in (415, 422)


def test_non_multipart_is_rejected(client):
    r = client.post("/api/scans", content=b"From: a@example.org\n\nhi", headers={"content-type": "text/plain"})
    assert r.status_code == 415 and r.json()["error"]["code"] == "expected_multipart"


def test_two_files_are_rejected(client):
    r = client.post(
        "/api/scans", files=[("file", ("a.txt", b"hi a", "text/plain")), ("file", ("b.txt", b"b", "text/plain"))]
    )
    assert r.status_code == 422 and r.json()["error"]["code"] == "unexpected_fields"


def test_size_limit_is_enforced_without_content_length(client):
    body = (
        b'--XyZ\r\nContent-Disposition: form-data; name="file"; filename="a.txt"\r\n\r\n'
        + b"a" * 30000
        + b"\r\n--XyZ--\r\n"
    )

    def chunks():
        for i in range(0, len(body), 1000):
            yield body[i : i + 1000]

    r = client.post("/api/scans", content=chunks(), headers={"content-type": "multipart/form-data; boundary=XyZ"})
    assert r.status_code == 413


@pytest.mark.parametrize("limit", ["0", "101", "abc"])
def test_list_limit_validation(client, limit):
    r = client.get(f"/api/scans?limit={limit}")
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "invalid_parameters"
    assert limit not in r.json()["error"]["message"] or limit == "0"


def test_unknown_scan_is_404(client):
    r = client.get(f"/api/scans/{uuid.uuid4()}")
    assert r.status_code == 404 and r.json()["error"]["code"] == "scan_not_found"


def test_malformed_scan_id_is_422(client):
    assert client.get("/api/scans/not-a-uuid").status_code == 422


def test_unknown_api_route_is_404_envelope(client):
    r = client.get("/api/nope")
    assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"


# ------------------------------------------------------------------ degraded behavior


def test_failed_insert_returns_result_with_unsaved_warning(client, storage, caplog):
    storage.fail_insert = True
    with caplog.at_level(logging.INFO):
        r = upload(client)
    body = r.json()
    assert r.status_code == 200
    assert body["score"] == 70
    assert body["history_saved"] is False
    assert body["warnings"][-1]["code"] == "history_write_failed"
    events = [getattr(rec, "fields", {}) for rec in caplog.records]
    assert any(e.get("event") == "history_write_failed" and e.get("scan_id") == body["scan_id"] for e in events)
    assert storage.rows == {}  # never shown as saved


def test_failed_read_is_503_not_empty(client, storage):
    storage.fail_read = True
    r = client.get("/api/scans")
    assert r.status_code == 503 and r.json()["error"]["code"] == "history_unavailable"
    assert client.get("/ready").status_code == 503
    assert client.get("/health").status_code == 200


def test_recovery_after_storage_returns(client, storage):
    storage.fail_insert = storage.fail_read = True
    assert upload(client).json()["history_saved"] is False
    storage.fail_insert = storage.fail_read = False
    assert upload(client).json()["history_saved"] is True
    assert client.get("/ready").json()["status"] == "ready"
    assert len(client.get("/api/scans").json()["items"]) == 1


def test_history_disabled_without_db(tmp_path):
    from app.storage import Storage

    settings = Settings(db_host=None)
    with TestClient(create_app(settings, Storage(settings))) as c:
        body = upload(c).json()
        assert body["history_saved"] is False and body["warnings"][-1]["code"] == "history_disabled"
        assert c.get("/api/scans").status_code == 503
        assert c.get("/ready").json()["history"] == "history_disabled"


def test_reputation_failure_still_returns_local_result(storage):
    settings = Settings(reputation_mode="fake", reputation_approved_hosts=("malicious.test",))
    fake = FakeReputation({"https://malicious.test/": TimeoutError()})
    with TestClient(create_app(settings, storage, fake)) as c:
        body = c.post("/api/scans", files={"file": ("m.txt", b"Act now https://malicious.test/", "text/plain")}).json()
    assert body["reputation_status"] == "unavailable" and body["score"] == 10


def test_unexpected_error_is_sanitized(storage, monkeypatch):
    import app.main as main_mod

    def boom(*a, **k):
        raise RuntimeError("internal secret hostname db.internal")

    # analyze also runs the startup self-test, so build the app before patching it.
    app = create_app(Settings(), storage)
    monkeypatch.setattr(main_mod, "analyze", boom)
    with TestClient(app, raise_server_exceptions=False) as c:
        r = upload(c)
    assert r.status_code == 500
    assert r.json()["error"]["code"] == "internal_error"
    assert "secret" not in r.text and "db.internal" not in r.text


# ------------------------------------------------------------------ privacy


def test_email_content_never_reaches_storage_or_logs(client, storage, caplog):
    marker = "ZEBRA-MARKER-7f3a91"
    email = (
        f"From: {marker} <help@examp1e.org>\nSubject: {marker} act now\n\n"
        f"Body {marker} http://192.0.2.7/{marker}?t={marker}\nAttachment: {marker}.pdf.exe\n"
    ).encode()
    with caplog.at_level(logging.DEBUG):
        r = client.post("/api/scans", files={"file": (f"{marker}.txt", email, "text/plain")})
    assert r.status_code == 200 and r.json()["history_saved"]
    assert marker not in r.text
    assert marker not in json.dumps([{k: str(v) for k, v in row.items()} for row in storage.rows.values()])
    from app.logging_setup import JsonFormatter

    formatter = JsonFormatter("node-test", "test")
    lines = [formatter.format(rec) for rec in caplog.records]
    assert any('"event":"request_completed"' in line for line in lines)  # the JSON log line was emitted
    assert all(marker not in line for line in lines)


# --------------------------------------------------------------------------- verified safe


@pytest.fixture
def verifying_client(storage):
    settings = Settings(
        node_id="node-test", release="test", max_upload_bytes=8192, dkim_test_keys_file=SAMPLES / "dkim-test-keys.json"
    )
    with TestClient(create_app(settings, storage)) as c:
        yield c


def test_verified_safe_scan_returns_evidence_and_stores_only_a_status(verifying_client, storage):
    r = upload(verifying_client, "verified.eml")
    assert r.status_code == 200
    body = r.json()
    assert body["verdict"] == "verified_safe"
    assert body["authentication"]["status"] == "verified"
    assert body["authentication"]["test_key"] is True
    assert len(body["trust_evidence"]) == 5
    assert body["verification_gaps"] == []
    stored = storage.rows[uuid.UUID(body["scan_id"])]
    assert stored["verdict"] == "verified_safe"
    assert stored["auth_status"] == "verified"
    assert b"DKIM-Signature" not in json.dumps(stored, default=str).encode()


def test_tampered_scan_is_flagged_as_spoofed(verifying_client):
    body = upload(verifying_client, "verified-tampered.eml").json()
    assert body["verdict"] == "suspicious"
    assert [f["id"] for f in body["findings"]] == ["SENDER_SPOOFED"]
    assert body["authentication"]["status"] == "failed"


def test_default_settings_never_verify(client):
    body = upload(client, "verified.eml").json()
    assert body["verdict"] == "low_risk"
    assert body["authentication"]["status"] == "disabled"
    assert body["verification_gaps"]


def test_signature_material_never_reaches_logs(verifying_client, caplog):
    caplog.set_level(logging.INFO)
    upload(verifying_client, "verified.eml")
    text = caplog.text
    assert "bh=" not in text
    assert "demo2026" not in text
    assert "northwindbank" not in text
