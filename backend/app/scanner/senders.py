"""Sender rules: SENDER_LOOKALIKE and REPLY_MISMATCH.

Similarity is a suspicion signal, not proof. Proof of the sender comes from a verified, aligned
DKIM signature (see authentication.py).
"""

from __future__ import annotations

from rapidfuzz.distance import Levenshtein

from .domains import HostInfo, defang, host_info
from .models import Finding, ParsedEmail
from .rules import RULE_POINTS, RuleConfig


def domain_of(address: str | None) -> HostInfo | None:
    """Registrable-domain info for an email address, or None for missing, malformed or IP-literal domains."""
    if not address or "@" not in address:
        return None
    domain = address.rsplit("@", 1)[1].strip().strip("[]")
    info = host_info(domain)
    return None if info is None or info.is_ip else info


def lookalike_of(sender: HostInfo, config: RuleConfig) -> HostInfo | None:
    """Return the trusted domain this sender imitates, or None.

    Requires: the same public suffix, a trusted label of at least N characters, and exactly
    one edit (insert, delete or substitute) in the main label. Exact matches and subdomains of a
    trusted domain share its registrable domain, so they never trigger.
    """
    for trusted_raw in config.trusted_domains:
        trusted = host_info(trusted_raw)
        if trusted is None or trusted.is_ip:
            continue
        if sender.registrable == trusted.registrable:
            return None  # the real domain or a legitimate subdomain
        if sender.suffix != trusted.suffix or len(trusted.label) < config.lookalike_min_label:
            continue
        distance = Levenshtein.distance(sender.label, trusted.label, score_cutoff=config.lookalike_max_edits)
        if 0 < distance <= config.lookalike_max_edits:
            return trusted
    return None


def check_sender(parsed: ParsedEmail, config: RuleConfig) -> tuple[list[Finding], str]:
    """Return findings and a coverage status for the sender category."""
    sender = domain_of(parsed.from_address)
    if sender is None:
        return [], "unknown (no parsable From address)"

    findings: list[Finding] = []
    trusted = lookalike_of(sender, config)
    if trusted is not None:
        findings.append(
            Finding(
                id="SENDER_LOOKALIKE",
                category="sender",
                points=RULE_POINTS["SENDER_LOOKALIKE"],
                reason="Sender differs from a trusted domain by one character.",
                evidence=[f"{defang(sender.registrable)} resembles {defang(trusted.registrable)}"],
            )
        )

    reply = domain_of(parsed.reply_to_address)
    allow = {d.lower() for d in config.reply_to_allowlist}
    if reply is not None and reply.registrable != sender.registrable and reply.registrable not in allow:
        findings.append(
            Finding(
                id="REPLY_MISMATCH",
                category="sender",
                points=RULE_POINTS["REPLY_MISMATCH"],
                reason="Replies would go to a different domain than the sender's.",
                evidence=[f"from {defang(sender.registrable)}, reply-to {defang(reply.registrable)}"],
            )
        )
    return findings, "checked"
