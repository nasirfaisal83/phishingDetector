"""Combine findings into a reproducible 0–100 score.

1. Each rule ID counts at most once per email.
2. Category totals are capped (links 35, sender 35, wording 25, attachments 35, reputation 30).
3. The sum of capped categories is clamped to 100.

The score summarizes rule matches. It is not a calibrated probability.
"""

from __future__ import annotations

from .models import CategoryScore, Finding, ScoreBreakdown
from .rules import CATEGORY_CAPS, CATEGORY_ORDER, MAX_SCORE, VERDICT_BANDS


def dedupe(findings: list[Finding]) -> list[Finding]:
    """Keep the first finding per rule ID and fold later repeats into its count."""
    merged: dict[str, Finding] = {}
    for finding in findings:
        if finding.id in merged:
            merged[finding.id].count += finding.count
        else:
            merged[finding.id] = finding.model_copy()
    return list(merged.values())


def score(findings: list[Finding]) -> ScoreBreakdown:
    categories: list[CategoryScore] = []
    adjustments: list[str] = []
    for category in CATEGORY_ORDER:
        raw = sum(f.points for f in findings if f.category == category)
        cap = CATEGORY_CAPS[category]
        capped = min(raw, cap)
        if raw > cap:
            adjustments.append(f"{category} capped from {raw} to {cap}")
        categories.append(CategoryScore(category=category, raw_points=raw, cap=cap, points=capped))
    total_after_caps = sum(c.points for c in categories)
    total = min(total_after_caps, MAX_SCORE)
    if total_after_caps > MAX_SCORE:
        adjustments.append(f"total clamped from {total_after_caps} to {MAX_SCORE}")
    return ScoreBreakdown(categories=categories, sum_after_caps=total_after_caps, total=total, adjustments=adjustments)


def verdict_for(total: int) -> tuple[str, str, str]:
    for lowest, verdict, label, guidance in VERDICT_BANDS:
        if total >= lowest:
            return verdict, label, guidance
    raise ValueError(f"score out of range: {total}")
