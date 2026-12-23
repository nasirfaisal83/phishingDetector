"""Data structures shared by the parser, the rules and the scoring step.

Parsed data (ParsedEmail and friends) is internal and may hold message content. It never leaves the
process. Result models (Finding, AnalysisResult) hold only sanitized evidence, so they are safe to
return, log and store.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from pydantic import BaseModel, Field

Category = Literal["links", "sender", "wording", "attachments", "reputation"]
Verdict = Literal["verified_safe", "low_risk", "suspicious", "likely_phishing"]
ReputationStatus = Literal["disabled", "skipped", "unknown", "unavailable", "checked"]
AuthStatus = Literal["verified", "failed", "unaligned", "none", "unavailable", "disabled"]


# ---------------------------------------------------------------------------
# Internal parse output (never serialized)
# ---------------------------------------------------------------------------


@dataclass
class Link:
    url: str  # the raw URL as found; used for analysis only, never displayed or stored
    anchor_text: str | None = None  # visible text of an HTML anchor, if any
    source: Literal["text", "html_anchor", "html_text"] = "text"


@dataclass
class Attachment:
    filename: str  # sanitized for display
    declared_type: str | None = None
    size: int | None = None
    sha256: str | None = None  # only for decoded bytes actually present in the message
    magic: str | None = None  # recognized signature: pdf, png, jpeg, zip, pe, elf, mz_only
    source: Literal["mime", "hint"] = "mime"
    had_bidi_override: bool = False


@dataclass
class Warning_:
    code: str
    message: str


@dataclass
class ParsedEmail:
    input_format: Literal["txt", "eml"]
    has_headers: bool = False
    from_address: str | None = None
    from_display: str | None = None
    reply_to_address: str | None = None
    subject: str = ""
    text_body: str = ""  # plain-text parts joined
    html_text: str = ""  # visible text extracted from HTML parts (never rendered)
    links: list[Link] = field(default_factory=list)
    attachments: list[Attachment] = field(default_factory=list)
    warnings: list[Warning_] = field(default_factory=list)
    partial: bool = False  # True when a limit or parse error skipped some analysis
    raw: bytes | None = None  # .eml bytes kept in memory for DKIM verification only; never stored or logged
    auth_results_headers: list[str] = field(default_factory=list)  # Authentication-Results values, topmost first

    def warn(self, code: str, message: str, *, partial: bool = False) -> None:
        if not any(w.code == code for w in self.warnings):
            self.warnings.append(Warning_(code, message))
        if partial:
            self.partial = True


# ---------------------------------------------------------------------------
# Public results (safe to return, log and store)
# ---------------------------------------------------------------------------


class Finding(BaseModel):
    id: str
    category: Category
    points: int
    reason: str
    evidence: list[str] = Field(default_factory=list)  # inert, sanitized labels only
    count: int = 1  # repeat observations of this rule (points are applied once)


class CategoryScore(BaseModel):
    category: Category
    raw_points: int
    cap: int
    points: int  # min(raw_points, cap)


class ScoreBreakdown(BaseModel):
    categories: list[CategoryScore]
    sum_after_caps: int
    total: int  # min(sum_after_caps, 100)
    adjustments: list[str] = Field(default_factory=list)  # human-readable cap/clamp notes


class WarningOut(BaseModel):
    code: str
    message: str


class Authentication(BaseModel):
    status: AuthStatus
    summary: str
    signing_domain: str | None = None  # defanged, e.g. "northwindbank[.]example"
    aligned: bool = False
    test_key: bool = False
    provider_report: str | None = None  # e.g. "mx.google.com reports spf=pass dkim=pass dmarc=pass"


class AnalysisResult(BaseModel):
    score: int
    verdict: Verdict
    verdict_label: str
    guidance: str
    rules_version: str
    findings: list[Finding]
    breakdown: ScoreBreakdown
    coverage: dict[str, str]
    reputation_status: ReputationStatus
    warnings: list[WarningOut]
    partial_coverage: bool
    input_format: Literal["txt", "eml"]
    duration_ms: int
    reputation_ms: int = 0
    authentication: Authentication | None = None
    trust_evidence: list[str] = Field(default_factory=list)  # why it is verified safe (score 0 only)
    verification_gaps: list[str] = Field(default_factory=list)  # why a score-0 email is not verified safe
