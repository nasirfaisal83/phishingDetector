"""Attachment rules: ATTACH_RISK and ATTACH_DISGUISE.

This module only looks at metadata and the first bytes already decoded into memory. It never
writes, extracts, opens or executes a file. A name-only hint from a .txt file cannot reveal the
real file type or hash. Evidence shows extension patterns, never full filenames.
"""

from __future__ import annotations

from .models import Attachment, Finding, ParsedEmail
from .rules import DOCUMENT_EXTENSIONS, HARMLESS_DECLARED_TYPES, RISKY_EXTENSIONS, RULE_POINTS


def _suffixes(filename: str) -> list[str]:
    parts = filename.lower().rstrip(". ").split(".")
    return [p.strip() for p in parts[1:] if p.strip()]


def _declared_harmless(att: Attachment) -> bool:
    return bool(att.declared_type) and att.declared_type.lower().startswith(HARMLESS_DECLARED_TYPES)


def check_attachments(parsed: ParsedEmail) -> tuple[list[Finding], str]:
    if not parsed.attachments:
        return [], "none found"

    risky: list[str] = []
    disguised: list[str] = []
    for att in parsed.attachments:
        suffixes = _suffixes(att.filename)
        final = suffixes[-1] if suffixes else ""
        if final in RISKY_EXTENSIONS:
            risky.append(f".{final}")
            if len(suffixes) >= 2 and suffixes[-2] in DOCUMENT_EXTENSIONS:
                disguised.append(f"double extension .{suffixes[-2]}.{final}")
        if att.had_bidi_override:
            disguised.append("filename contains a right-to-left override character")
        if att.magic in ("pe", "elf") and _declared_harmless(att):
            disguised.append(f"declared as {att.declared_type[:60]} but contains executable code")
        elif att.magic == "mz_only" and _declared_harmless(att):
            parsed.warn(
                "weak_executable_hint",
                "An attachment starts with 'MZ' but is not a complete executable; no points added.",
            )

    findings: list[Finding] = []
    if risky:
        findings.append(
            Finding(
                id="ATTACH_RISK",
                category="attachments",
                points=RULE_POINTS["ATTACH_RISK"],
                reason="An attachment has a file type that can run code.",
                evidence=list(dict.fromkeys(risky))[:3],
                count=len(risky),
            )
        )
    if disguised:
        findings.append(
            Finding(
                id="ATTACH_DISGUISE",
                category="attachments",
                points=RULE_POINTS["ATTACH_DISGUISE"],
                reason="An attachment appears disguised as a harmless document.",
                evidence=list(dict.fromkeys(disguised))[:3],
                count=len(disguised),
            )
        )

    hint_only = all(a.source == "hint" for a in parsed.attachments)
    return findings, "name only (from a text hint)" if hint_only else "checked"
