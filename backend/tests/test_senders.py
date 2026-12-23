from dataclasses import replace

import pytest

from app.scanner.rules import DEFAULT_CONFIG

from .helpers import rule_ids, scan_text


def mail(from_addr: str, reply_to: str | None = None) -> str:
    headers = f"From: Someone <{from_addr}>\n"
    if reply_to:
        headers += f"Reply-To: {reply_to}\n"
    return headers + "Subject: Notes\n\nSee you tomorrow.\n"


@pytest.mark.parametrize(
    "address",
    [
        "help@examp1e.org",  # substitution
        "help@exammple.org",  # insertion
        "help@exmple.org",  # deletion
        "alerts@northwindbamk.example",  # substitution on a longer synthetic brand
    ],
)
def test_one_edit_lookalike_triggers(address):
    assert rule_ids(scan_text(mail(address))) == ["SENDER_LOOKALIKE"]


@pytest.mark.parametrize(
    "address",
    [
        "help@example.org",  # exact trusted domain
        "noreply@mail.example.org",  # legitimate subdomain
        "a@contoso.org",  # unrelated name
        "a@example.net",  # different suffix: not compared
        "a@exampel1.org",  # two edits
    ],
)
def test_non_lookalikes_do_not_trigger(address):
    assert "SENDER_LOOKALIKE" not in rule_ids(scan_text(mail(address)))


def test_short_trusted_label_is_not_compared():
    config = replace(DEFAULT_CONFIG, trusted_domains=("acme.org",))
    assert "SENDER_LOOKALIKE" not in rule_ids(scan_text(mail("x@acne.org"), config))


def test_display_name_is_ignored_and_address_is_used():
    result = scan_text("From: example.org Support <x@unrelated.test>\n\nhi\n")
    assert "SENDER_LOOKALIKE" not in rule_ids(result)


def test_reply_to_other_domain_triggers_reply_mismatch():
    result = scan_text(mail("a@example.org", "b@collector.test"))
    assert rule_ids(result) == ["REPLY_MISMATCH"]


def test_reply_to_same_domain_or_subdomain_is_fine():
    assert rule_ids(scan_text(mail("a@example.org", "b@support.example.org"))) == []


def test_allowlisted_reply_service_is_fine():
    assert rule_ids(scan_text(mail("a@example.org", "ticket@helpdesk-replies.example"))) == []


def test_missing_from_is_unknown_with_zero_points():
    result = scan_text("Subject: hi\n\nbody\n")
    assert result.score == 0
    assert result.coverage["sender"].startswith("unknown")
