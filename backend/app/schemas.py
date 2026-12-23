"""HTTP response models. Keep frontend/src/types.ts in sync with these."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel

from .scanner.models import Authentication, AuthStatus, Finding, ReputationStatus, ScoreBreakdown, Verdict, WarningOut


class ScanResponse(BaseModel):
    scan_id: uuid.UUID
    request_id: uuid.UUID
    created_at: datetime
    score: int
    verdict: Verdict
    verdict_label: str
    guidance: str
    rules_version: str
    findings: list[Finding]
    breakdown: ScoreBreakdown
    coverage: dict[str, str]
    reputation_status: ReputationStatus
    partial_coverage: bool
    history_saved: bool
    warnings: list[WarningOut]
    node_id: str
    duration_ms: int
    authentication: Authentication | None = None
    trust_evidence: list[str] = []
    verification_gaps: list[str] = []


class ScanSummary(BaseModel):
    scan_id: uuid.UUID
    created_at: datetime
    score: int
    verdict: Verdict
    rules_version: str
    reputation_status: str
    node_id: str


class ScanList(BaseModel):
    items: list[ScanSummary]
    limit: int


class ScanDetail(ScanSummary):
    request_id: uuid.UUID
    input_format: str
    findings: list[Finding]
    breakdown: ScoreBreakdown
    warning_codes: list[str]
    partial_coverage: bool
    duration_ms: int
    auth_status: AuthStatus = "disabled"


class Health(BaseModel):
    status: str
    node_id: str
    release: str
    rules_version: str


class Ready(BaseModel):
    status: str
    history: str
    schema_version: str | None = None


class ErrorBody(BaseModel):
    code: str
    message: str
    request_id: str | None = None


class ErrorEnvelope(BaseModel):
    error: ErrorBody
