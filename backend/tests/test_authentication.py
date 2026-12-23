"""DKIM sender authentication. No test touches the network: keys come from the committed public
test-key file or from fake lookups."""

import json

import pytest

from app.scanner.analyze import analyze
from app.scanner.authentication import Authenticator, DnsUnavailable
from app.scanner.rules import RuleConfig

from .conftest import SAMPLES
from .helpers import rule_ids

KEYS = SAMPLES / "dkim-test-keys.json"
SIGNED_FROM = b"From: Northwind Bank <alerts@northwindbank.example>"


@pytest.fixture
def auth():
    return Authenticator.from_settings("off", KEYS)


def scan(name_or_bytes, authenticator, config=None, name="mail.eml"):
    data = (SAMPLES / name_or_bytes).read_bytes() if isinstance(name_or_bytes, str) else name_or_bytes
    kwargs = {"authenticator": authenticator}
    if config is not None:
        kwargs["config"] = config
    return analyze(data, name, **kwargs)


def test_valid_aligned_signature_is_verified(auth):
    result = scan("verified.eml", auth)
    assert result.authentication.status == "verified"
    assert result.authentication.aligned is True
    assert result.authentication.test_key is True
    assert result.authentication.signing_domain == "northwindbank[.]example"
    assert result.coverage["authentication"] == "verified"


def test_body_changed_after_signing_fails_and_flags_spoofing(auth):
    result = scan("verified-tampered.eml", auth)
    assert result.authentication.status == "failed"
    assert rule_ids(result) == ["SENDER_SPOOFED"]
    assert result.score == 35
    assert result.verdict == "suspicious"


def test_changed_from_address_fails(auth):
    data = (
        (SAMPLES / "verified.eml")
        .read_bytes()
        .replace(SIGNED_FROM, b"From: Northwind Bank <security@northwindbank.example>")
    )
    result = scan(data, auth)
    assert result.authentication.status == "failed"
    assert "SENDER_SPOOFED" in rule_ids(result)


def test_signature_from_another_domain_is_unaligned_not_verified(auth):
    result = scan("verified-unaligned.eml", auth)
    assert result.authentication.status == "unaligned"
    assert result.authentication.signing_domain == "mailer[.]example"
    assert result.verdict == "low_risk"
    assert rule_ids(result) == []


def test_unsigned_message_is_none(auth):
    result = scan("verified-unsigned.eml", auth)
    assert result.authentication.status == "none"
    assert result.verdict == "low_risk"


def test_dns_timeout_is_unavailable_with_no_points():
    def timeout(_name, _t):
        raise DnsUnavailable("Timeout")

    result = scan("verified.eml", Authenticator(use_dns=True, dns_lookup=timeout))
    assert result.authentication.status == "unavailable"
    assert result.score == 0
    assert result.verdict == "low_risk"


def test_missing_key_is_unavailable_not_failed():
    result = scan("verified.eml", Authenticator(use_dns=True, dns_lookup=lambda _n, _t: None))
    assert result.authentication.status == "unavailable"
    assert rule_ids(result) == []


def test_exhausted_time_budget_is_unavailable():
    calls = []
    result = scan("verified.eml", Authenticator(use_dns=True, budget_s=0, dns_lookup=lambda n, t: calls.append(n)))
    assert result.authentication.status == "unavailable"
    assert calls == []


def test_lookup_asks_only_for_the_selector_record():
    asked = []

    def lookup(name, _t):
        asked.append(name)
        return None

    scan("verified.eml", Authenticator(use_dns=True, dns_lookup=lookup))
    assert asked == ["demo2026._domainkey.northwindbank.example"]


def test_text_files_cannot_be_verified(auth):
    result = analyze(b"From: alerts@northwindbank.example\n\nHello", "mail.txt", authenticator=auth)
    assert result.authentication.status == "none"
    assert result.verdict == "low_risk"


def test_switched_off_is_disabled_and_makes_no_lookup(monkeypatch):
    import dns.resolver

    monkeypatch.setattr(dns.resolver, "resolve", lambda *a, **k: pytest.fail("DNS used"))
    result = scan("verified.eml", None)
    assert result.authentication.status == "disabled"
    assert Authenticator.from_settings("off", None) is None


def test_settings_modes():
    assert Authenticator.from_settings("dns", None).use_dns is True
    with_keys = Authenticator.from_settings("off", KEYS)
    assert with_keys.use_dns is False
    assert "demo2026._domainkey.northwindbank.example" in with_keys.test_keys
    assert not any(k.startswith("_") for k in with_keys.test_keys)


def test_test_key_file_holds_only_public_keys():
    text = KEYS.read_text()
    assert "PRIVATE KEY" not in text
    assert all(v.startswith("v=DKIM1; k=rsa; p=") for k, v in json.loads(text).items() if not k.startswith("_"))


# --------------------------------------------------------------------------- provider reports

TRUSTED_MX = RuleConfig(trusted_authserv_ids=("mx.trusted.example",))
UNSIGNED = (SAMPLES / "verified-unsigned.eml").read_bytes()


def with_headers(*lines: str) -> bytes:
    return "".join(f"{line}\n" for line in lines).encode() + UNSIGNED


def test_topmost_trusted_report_wins_over_forged_lower_header(auth):
    data = with_headers(
        "Authentication-Results: mx.trusted.example; spf=pass smtp.mailfrom=northwindbank.example;"
        " dmarc=pass header.from=northwindbank.example",
        "Authentication-Results: mx.trusted.example; dmarc=fail header.from=northwindbank.example",
    )
    result = scan(data, auth, TRUSTED_MX)
    assert result.authentication.provider_report == "mx.trusted.example reports spf=pass dmarc=pass"
    assert rule_ids(result) == []


def test_reports_from_unlisted_servers_are_ignored(auth):
    data = with_headers("Authentication-Results: evil.example; dmarc=fail header.from=northwindbank.example")
    result = scan(data, auth, TRUSTED_MX)
    assert result.authentication.provider_report is None
    assert rule_ids(result) == []


def test_provider_pass_alone_never_verifies(auth):
    data = with_headers("Authentication-Results: mx.trusted.example; dkim=pass; dmarc=pass")
    result = scan(data, auth, TRUSTED_MX)
    assert result.authentication.status == "none"
    assert result.verdict == "low_risk"


def test_provider_dmarc_fail_for_trusted_sender_is_spoofing(auth):
    data = with_headers("Authentication-Results: mx.trusted.example; dmarc=fail header.from=northwindbank.example")
    result = scan(data, auth, TRUSTED_MX)
    assert rule_ids(result) == ["SENDER_SPOOFED"]
    assert result.score == 35


def test_spoofing_rule_needs_a_trusted_domain(auth):
    data = (SAMPLES / "verified-tampered.eml").read_bytes()
    result = scan(data, auth, RuleConfig(trusted_domains=("example.org",)))
    assert result.authentication.status == "failed"
    assert rule_ids(result) == []
