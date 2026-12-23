"""The "Verified safe" gate: every condition must hold, and each one alone can block it."""

import pytest

from app.scanner.analyze import analyze, trust_gate
from app.scanner.authentication import Authenticator
from app.scanner.models import Attachment, Authentication, Link
from app.scanner.parser import parse_email
from app.scanner.rules import DEFAULT_CONFIG, Limits, RuleConfig

from .conftest import SAMPLES

KEYS = SAMPLES / "dkim-test-keys.json"
VERIFIED = Authentication(status="verified", summary="DKIM signature verified.", aligned=True)


@pytest.fixture
def auth():
    return Authenticator.from_settings("off", KEYS)


def parsed_bank():
    return parse_email((SAMPLES / "verified-unsigned.eml").read_bytes(), "eml", Limits())


def gate(parsed, authentication=VERIFIED, config=DEFAULT_CONFIG, warnings=()):
    return trust_gate(parsed, authentication, config, list(warnings))


def test_signed_trusted_clean_email_is_verified_safe(auth):
    result = analyze((SAMPLES / "verified.eml").read_bytes(), "verified.eml", authenticator=auth)
    assert result.verdict == "verified_safe"
    assert result.verdict_label == "Verified safe"
    assert result.score == 0
    assert result.verification_gaps == []
    assert len(result.trust_evidence) == 5
    assert "compromised" in result.guidance


def test_all_conditions_pass_on_the_clean_sample():
    evidence, gaps = gate(parsed_bank())
    assert gaps == []
    assert len(evidence) == 5


@pytest.mark.parametrize("status", ["failed", "unaligned", "none", "unavailable", "disabled"])
def test_unverified_sender_blocks(status):
    _, gaps = gate(parsed_bank(), Authentication(status=status, summary="x"))
    assert gaps[0].startswith("The sender could not be verified")


def test_untrusted_sender_blocks():
    _, gaps = gate(parsed_bank(), config=RuleConfig(trusted_domains=("example.org",)))
    assert gaps == ["The sender is not on the trusted list."]


def test_trusted_individual_address_counts_as_trusted():
    config = RuleConfig(trusted_domains=("example.org",), trusted_senders=("alerts@northwindbank.example",))
    _, gaps = gate(parsed_bank(), config=config)
    assert gaps == []


@pytest.mark.parametrize(
    "url", ["https://pay.other.example/login", "http://192.0.2.10/", "https://northwindbank.example.evil.test/"]
)
def test_link_outside_trusted_domains_blocks(url):
    parsed = parsed_bank()
    parsed.links.append(Link(url=url))
    _, gaps = gate(parsed)
    assert len(gaps) == 1
    assert gaps[0].startswith("A link leads outside")


def test_link_to_another_trusted_domain_is_fine():
    parsed = parsed_bank()
    parsed.links.append(Link(url="https://www.example.org/help"))
    assert gate(parsed)[1] == []


@pytest.mark.parametrize(
    "attachment",
    [
        Attachment(filename="statement.pdf", sha256="ab", magic=None),  # claims PDF, bytes are not PDF
        Attachment(filename="statement.pdf", sha256="ab", magic="pe"),
        Attachment(filename="tool.exe", sha256="ab", magic="pe"),
        Attachment(filename="statement.pdf", sha256=None),  # a name-only hint: bytes never seen
        Attachment(filename="statement.pdf", sha256="ab", magic="pdf", had_bidi_override=True),
    ],
)
def test_risky_or_unproven_attachment_blocks(attachment):
    parsed = parsed_bank()
    parsed.attachments.append(attachment)
    _, gaps = gate(parsed)
    assert gaps == ["An attachment is not a recognizable, harmless document."]


@pytest.mark.parametrize(
    "attachment",
    [
        Attachment(filename="statement.pdf", sha256="ab", magic="pdf"),
        Attachment(filename="report.docx", sha256="ab", magic="zip"),
        Attachment(filename="notes.txt", sha256="ab", magic=None),
    ],
)
def test_matching_document_attachment_is_fine(attachment):
    parsed = parsed_bank()
    parsed.attachments.append(attachment)
    evidence, gaps = gate(parsed)
    assert gaps == []
    assert "Every attachment is a document whose contents match its type." in evidence


def test_partial_analysis_or_parser_warning_blocks():
    parsed = parsed_bank()
    parsed.partial = True
    assert gate(parsed)[1] == ["Part of the message could not be fully analyzed."]
    assert gate(parsed_bank(), warnings=["header_defects"])[1] == ["Part of the message could not be fully analyzed."]


def test_any_finding_prevents_verified_safe(auth):
    data = (SAMPLES / "verified.eml").read_bytes()
    result = analyze(data, "verified.eml", RuleConfig(unusual_hosts=("northwindbank.example",)), authenticator=auth)
    assert result.score == 5
    assert result.verdict == "low_risk"
    assert result.trust_evidence == []


def test_low_risk_guidance_explains_the_gap(auth):
    result = analyze((SAMPLES / "verified-unsigned.eml").read_bytes(), "verified-unsigned.eml", authenticator=auth)
    assert result.verdict == "low_risk"
    assert result.guidance.startswith("No warning signs found, but it is not verified safe")
    assert "no DKIM signature" in result.guidance
