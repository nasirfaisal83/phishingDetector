"""The single analysis entry point shared by the CLI and the API.

This module stays independent of HTTP, AWS and the database, so saving a scan remains the
caller's job.
"""

from __future__ import annotations

import time
from typing import TYPE_CHECKING

from .attachments import check_attachments
from .authentication import Authenticator, authenticate
from .domains import defang
from .links import check_links, link_host
from .models import AnalysisResult, Attachment, Authentication, Finding, ParsedEmail, WarningOut
from .parser import detect_format, parse_email, validate_bytes
from .rules import (
    CATEGORY_ORDER,
    DEFAULT_CONFIG,
    DOCUMENT_EXTENSIONS,
    RULE_POINTS,
    RULES_VERSION,
    VERIFIED_SAFE,
    RuleConfig,
)
from .scoring import dedupe, score, verdict_for
from .senders import check_sender, domain_of
from .wording import check_wording

if TYPE_CHECKING:
    from ..reputation import ReputationClient


def analyze(
    data: bytes,
    filename: str | None = None,
    config: RuleConfig = DEFAULT_CONFIG,
    reputation: ReputationClient | None = None,
    approved_reputation_hosts: tuple[str, ...] = (),
    allow_hash_lookups: bool = False,
    authenticator: Authenticator | None = None,
) -> AnalysisResult:
    """Validate, parse and score one email. Raises parser.InputError for unusable input."""
    started = time.monotonic()
    input_format = detect_format(filename)
    validate_bytes(data, config.limits)
    parsed = parse_email(data, input_format, config.limits)

    findings: list[Finding] = []
    findings += check_links(parsed, config)
    sender_findings, sender_coverage = check_sender(parsed, config)
    findings += sender_findings
    findings += check_wording(parsed)
    attachment_findings, attachment_coverage = check_attachments(parsed)
    findings += attachment_findings
    auth, auth_findings = authenticate(parsed, config, authenticator)
    findings += auth_findings
    parser_warnings = [w.code for w in parsed.warnings]  # before reputation adds its own notes

    reputation_status, reputation_ms = "disabled", 0
    if reputation is not None and reputation.mode != "off":
        from ..reputation import select_indicators  # local import keeps the scanner core dependency-light

        indicators = select_indicators(parsed, approved_reputation_hosts, allow_hash_lookups)
        outcome = reputation.lookup(indicators)
        reputation_status, reputation_ms = outcome.status, outcome.duration_ms
        if outcome.status == "unavailable":
            parsed.warn(
                "reputation_unavailable", "The reputation provider was unavailable; the result uses local rules only."
            )
        elif outcome.status == "skipped":
            parsed.warn("reputation_skipped", "No link or file was eligible for a reputation lookup.")
        if outcome.max_malicious >= config.reputation_threshold:
            findings.append(
                Finding(
                    id="REPUTATION",
                    category="reputation",
                    points=RULE_POINTS["REPUTATION"],
                    reason="An existing reputation report flags a link or file as malicious.",
                    evidence=[f"{outcome.max_malicious} engines flagged it"],
                )
            )

    findings = sorted(dedupe(findings), key=lambda f: CATEGORY_ORDER.index(f.category))
    breakdown = score(findings)
    verdict, label, guidance = verdict_for(breakdown.total)
    trust_evidence: list[str] = []
    verification_gaps: list[str] = []
    if breakdown.total == 0 and not findings:
        trust_evidence, verification_gaps = trust_gate(parsed, auth, config, parser_warnings)
        if not verification_gaps:
            verdict, label, guidance = VERIFIED_SAFE
        else:
            guidance = (
                "No warning signs found, but it is not verified safe: "
                + verification_gaps[0][0].lower()
                + (verification_gaps[0][1:])
            )
    if any(w.code == "url_limit" for w in parsed.warnings):
        links_coverage = "partial (link limit reached)"
    else:
        links_coverage = "checked" if parsed.links else "none found"

    return AnalysisResult(
        score=breakdown.total,
        verdict=verdict,  # type: ignore[arg-type]
        verdict_label=label,
        guidance=guidance,
        rules_version=RULES_VERSION,
        findings=findings,
        breakdown=breakdown,
        coverage={
            "links": links_coverage,
            "sender": sender_coverage,
            "wording": "checked",
            "attachments": attachment_coverage,
            "reputation": reputation_status,
            "authentication": auth.status,
        },
        authentication=auth,
        trust_evidence=trust_evidence,
        verification_gaps=verification_gaps,
        reputation_status=reputation_status,  # type: ignore[arg-type]
        warnings=[WarningOut(code=w.code, message=w.message) for w in parsed.warnings],
        partial_coverage=parsed.partial,
        input_format=input_format,  # type: ignore[arg-type]
        duration_ms=int((time.monotonic() - started) * 1000),
        reputation_ms=reputation_ms,
    )


# Expected signatures for document types whose bytes we can recognize.
_EXPECTED_MAGIC = {
    "pdf": "pdf",
    "png": "png",
    "jpg": "jpeg",
    "jpeg": "jpeg",
    "docx": "zip",
    "xlsx": "zip",
    "pptx": "zip",
}


def trust_gate(
    parsed: ParsedEmail, auth: Authentication, config: RuleConfig, parser_warnings: list[str]
) -> tuple[list[str], list[str]]:
    """Check every condition for "Verified safe". Returns (evidence that passed, reasons it did not).

    Called only when the score is 0. A result is verified safe only when the second list is empty.
    """
    evidence: list[str] = []
    gaps: list[str] = []

    if auth.status == "verified":
        evidence.append(auth.summary)
    else:
        gaps.append(f"The sender could not be verified. {auth.summary}")

    sender = domain_of(parsed.from_address)
    trusted = {i.registrable for d in config.trusted_domains if (i := domain_of(f"x@{d}")) is not None}
    trusted_addresses = {a.lower() for a in config.trusted_senders}
    if sender is not None and (sender.registrable in trusted or parsed.from_address in trusted_addresses):
        evidence.append(f"The sender {defang(sender.registrable)} is on the trusted list.")
    else:
        gaps.append("The sender is not on the trusted list.")

    allowed = set(trusted) | ({sender.registrable} if sender else set())
    off_site = []
    for link in parsed.links:
        info = link_host(link.url)
        if info is None or info.is_ip or info.registrable not in allowed:
            off_site.append(defang(info.registrable) if info else "an unreadable address")
    if off_site:
        gaps.append(f"A link leads outside the sender's and trusted domains: {', '.join(sorted(set(off_site))[:3])}.")
    elif parsed.links:
        evidence.append(f"All {len(parsed.links)} link(s) stay on the sender's or trusted domains.")
    else:
        evidence.append("The message has no links.")

    bad_files = [a.filename for a in parsed.attachments if not _plain_document(a)]
    if bad_files:
        gaps.append("An attachment is not a recognizable, harmless document.")
    elif parsed.attachments:
        evidence.append("Every attachment is a document whose contents match its type.")
    else:
        evidence.append("The message has no attachments.")

    if parsed.partial or parser_warnings:
        gaps.append("Part of the message could not be fully analyzed.")
    else:
        evidence.append("Every check completed and found no warning signs.")
    return evidence, gaps


def _plain_document(att: Attachment) -> bool:
    parts = att.filename.lower().rstrip(". ").split(".")
    final = parts[-1] if len(parts) > 1 else ""
    if att.sha256 is None or att.had_bidi_override or final not in DOCUMENT_EXTENSIONS:
        return False  # a name-only hint, or not a document type
    if att.magic in ("pe", "elf", "mz_only"):
        return False
    expected = _EXPECTED_MAGIC.get(final)
    return expected is None or att.magic == expected
