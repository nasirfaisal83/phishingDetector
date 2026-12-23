import socket

import httpx
import pytest
import respx

from app.reputation import (
    VT_BASE_URL,
    DisabledReputation,
    FakeReputation,
    Indicators,
    VirusTotalReputation,
    select_indicators,
)
from app.scanner.analyze import analyze
from app.scanner.parser import parse_email
from app.scanner.rules import Limits

from .conftest import SAMPLES
from .helpers import rule_ids

APPROVED = ("malicious.test", "clean.test")
URL = "https://malicious.test/"


def scan(text: str, client, approved=APPROVED, allow_hashes=False):
    return analyze(
        text.encode(), "m.txt", reputation=client, approved_reputation_hosts=approved, allow_hash_lookups=allow_hashes
    )


# --- Eligibility ---------------------------------------------------------------


def test_only_bare_approved_hosts_are_eligible():
    text = (
        "http://192.0.2.1/ https://malicious.test/path https://malicious.test/?q=1 https://u:p@malicious.test/ "
        "https://other.test/ https://malicious.test/"
    )
    ind = select_indicators(parse_email(text.encode(), "txt", Limits()), APPROVED, allow_hashes=False)
    assert ind.urls == [URL]
    assert ind.skipped == {
        "ip_host": 1,
        "path_not_eligible": 1,
        "query_or_fragment": 1,
        "user_info": 1,
        "host_not_approved": 1,
    }


def test_nothing_is_eligible_without_an_approved_list():
    ind = select_indicators(parse_email(b"https://malicious.test/", "txt", Limits()), (), allow_hashes=False)
    assert ind.urls == [] and ind.skipped == {"host_not_approved": 1}


def test_lookups_are_capped_at_one_url():
    text = b"https://malicious.test/ https://clean.test/"
    ind = select_indicators(parse_email(text, "txt", Limits()), APPROVED, allow_hashes=False)
    assert len(ind.urls) == 1 and ind.skipped == {"lookup_limit": 1}


def test_hashes_need_explicit_permission():
    raw = (SAMPLES / "invoice-attachment.eml").read_bytes()
    parsed = parse_email(raw, "eml", Limits())
    assert select_indicators(parsed, (), allow_hashes=False).hashes == []
    assert len(select_indicators(parsed, (), allow_hashes=True).hashes) == 1


# --- Fake provider outcomes --------------------------------------------------------


def test_flagged_report_adds_reputation_points():
    result = scan(URL, FakeReputation({URL: 5}))
    assert "REPUTATION" in rule_ids(result)
    assert result.reputation_status == "checked"
    assert result.score == 30


def test_report_below_threshold_adds_nothing():
    result = scan(URL, FakeReputation({URL: 1}))
    assert result.reputation_status == "checked" and result.score == 0


def test_unknown_report_is_not_clean_and_adds_nothing():
    result = scan(URL, FakeReputation({}))
    assert result.reputation_status == "unknown" and result.score == 0


def test_provider_failure_keeps_local_result():
    text = "Act now: " + URL
    result = scan(text, FakeReputation({URL: TimeoutError()}))
    assert result.reputation_status == "unavailable"
    assert result.score == 10  # local URGENCY only, no penalty or bonus for the failure
    assert any(w.code == "reputation_unavailable" for w in result.warnings)


def test_nothing_eligible_is_skipped():
    result = scan("http://192.0.2.1/x", FakeReputation({}))
    assert result.reputation_status == "skipped"


def test_disabled_mode_reports_disabled():
    assert scan(URL, DisabledReputation()).reputation_status == "disabled"


# --- VirusTotal client against mocked HTTP --------------------------------------------


def vt_stats(malicious: int) -> dict:
    return {"data": {"attributes": {"last_analysis_stats": {"malicious": malicious, "harmless": 60}}}}


def url_route(mock):
    return mock.get(f"{VT_BASE_URL}/urls/{VirusTotalReputation.url_id(URL)}")


def test_url_id_is_unpadded_urlsafe_base64():
    assert VirusTotalReputation.url_id("https://malicious.test/") == "aHR0cHM6Ly9tYWxpY2lvdXMudGVzdC8"


@respx.mock(assert_all_called=True)
def test_vt_flagged_report(respx_mock):
    route = url_route(respx_mock).mock(return_value=httpx.Response(200, json=vt_stats(3)))
    out = VirusTotalReputation("test-key").lookup(Indicators(urls=[URL]))
    assert (out.status, out.max_malicious) == ("checked", 3)
    assert route.calls.last.request.headers["x-apikey"] == "test-key"
    assert route.calls.last.request.url.host == "www.virustotal.com"


@pytest.mark.parametrize(
    ("response", "status", "code"),
    [
        (httpx.Response(404), "unknown", None),
        (httpx.Response(401), "unavailable", "auth_rejected"),
        (httpx.Response(429), "unavailable", "throttled"),
        (httpx.Response(503), "unavailable", "http_503"),
        (httpx.Response(302, headers={"location": "https://elsewhere.test/"}), "unavailable", "http_302"),
        (httpx.Response(200, text="not json"), "unavailable", "malformed_response"),
        (httpx.Response(200, json={"data": {}}), "unavailable", "malformed_response"),
    ],
)
def test_vt_error_handling(response, status, code):
    with respx.mock(assert_all_called=True) as mock:
        url_route(mock).mock(return_value=response)
        out = VirusTotalReputation("k").lookup(Indicators(urls=[URL]))
    assert (out.status, out.error_code) == (status, code)


def test_vt_timeout_is_unavailable():
    with respx.mock as mock:
        url_route(mock).mock(side_effect=httpx.ReadTimeout("slow"))
        out = VirusTotalReputation("k").lookup(Indicators(urls=[URL]))
    assert (out.status, out.error_code) == ("unavailable", "timeout")


def test_vt_redirect_is_not_followed():
    with respx.mock as mock:
        url_route(mock).mock(return_value=httpx.Response(301, headers={"location": "https://evil.test/"}))
        evil = mock.get("https://evil.test/")
        VirusTotalReputation("k").lookup(Indicators(urls=[URL]))
    assert not evil.called


def test_vt_requires_a_key():
    with pytest.raises(ValueError):
        VirusTotalReputation("")


# --- Offline guarantee ---------------------------------------------------------------


def test_offline_mode_makes_zero_network_requests(monkeypatch):
    def no_network(*args, **kwargs):
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket, "getaddrinfo", no_network)
    monkeypatch.setattr(socket.socket, "connect", no_network)
    with respx.mock(assert_all_mocked=True) as mock:
        for path in sorted(SAMPLES.glob("*.txt")) + sorted(SAMPLES.glob("*.eml")):
            analyze(path.read_bytes(), path.name, reputation=DisabledReputation())
            analyze(path.read_bytes(), path.name)
        assert mock.calls.call_count == 0
