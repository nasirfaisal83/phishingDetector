"""Wording rules: URGENCY, CREDENTIALS, PAYMENT.

Each intent counts once per email, however often its phrases appear. Phrases match on word
boundaries after normalizing case, Unicode forms and whitespace, so "act now" never matches
"react nowhere".
"""

from __future__ import annotations

import re
import unicodedata

from .models import Finding, ParsedEmail
from .rules import CREDENTIAL_PHRASES, PAYMENT_PHRASES, RULE_POINTS, URGENCY_PHRASES

_MAX_COUNT = 20  # bound the repeat counter; it is informational only


def _compile(phrases: tuple[str, ...]) -> re.Pattern[str]:
    alternatives = sorted((r"\s+".join(map(re.escape, p.split())) for p in phrases), key=len, reverse=True)
    return re.compile(r"\b(?:" + "|".join(alternatives) + r")\b")


_INTENTS = (
    ("URGENCY", _compile(URGENCY_PHRASES), "Message pressures you to act immediately."),
    ("CREDENTIALS", _compile(CREDENTIAL_PHRASES), "Message requests a password, code or other sensitive data."),
    ("PAYMENT", _compile(PAYMENT_PHRASES), "Message requests an unusual payment method."),
)


def normalize(text: str) -> str:
    text = unicodedata.normalize("NFKC", text).casefold()
    text = text.replace("\u2019", "'").replace("\u2018", "'")
    return " ".join(text.split())


def wording_text(parsed: ParsedEmail) -> str:
    # Prefer plain text. Use HTML-derived text only when no plain-text part exists.
    body = parsed.text_body if parsed.text_body.strip() else parsed.html_text
    return normalize(f"{parsed.subject}\n{body}")


def check_wording(parsed: ParsedEmail) -> list[Finding]:
    text = wording_text(parsed)
    findings: list[Finding] = []
    for rule_id, pattern, reason in _INTENTS:
        matches = []
        for match in pattern.finditer(text):
            matches.append(match.group(0))
            if len(matches) >= _MAX_COUNT:
                break
        if matches:
            findings.append(
                Finding(
                    id=rule_id,
                    category="wording",
                    points=RULE_POINTS[rule_id],
                    reason=reason,
                    evidence=[f'"{p}"' for p in dict.fromkeys(matches)][:3],
                    count=len(matches),
                )
            )
    return findings
