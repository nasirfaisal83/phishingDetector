import pytest

from app.scanner.models import Finding
from app.scanner.rules import RULE_CATEGORY, RULE_POINTS
from app.scanner.scoring import dedupe, score, verdict_for

from .helpers import scan_text


def f(rule_id: str, count: int = 1) -> Finding:
    return Finding(id=rule_id, category=RULE_CATEGORY[rule_id], points=RULE_POINTS[rule_id], reason="r", count=count)


@pytest.mark.parametrize(
    ("total", "verdict"),
    [
        (0, "low_risk"),
        (24, "low_risk"),
        (25, "suspicious"),
        (59, "suspicious"),
        (60, "likely_phishing"),
        (100, "likely_phishing"),
    ],
)
def test_verdict_boundaries(total, verdict):
    assert verdict_for(total)[0] == verdict


def test_repeat_suppression_keeps_one_finding_per_rule():
    merged = dedupe([f("URGENCY", 2), f("URGENCY", 3)])
    assert len(merged) == 1 and merged[0].count == 5
    assert score(merged).total == 10


def test_category_cap_applies_and_is_explained():
    breakdown = score([f("LINK_IP"), f("LINK_MISMATCH"), f("LINK_UNUSUAL")])
    links = next(c for c in breakdown.categories if c.category == "links")
    assert (links.raw_points, links.points) == (50, 35)
    assert breakdown.total == 35
    assert breakdown.adjustments == ["links capped from 50 to 35"]


def test_total_never_exceeds_100():
    breakdown = score([f(rule) for rule in RULE_POINTS])
    assert breakdown.sum_after_caps == 35 + 35 + 25 + 35 + 30
    assert breakdown.total == 100
    assert "total clamped from 160 to 100" in breakdown.adjustments


def test_reproduce_the_70_point_example_by_hand(sample_bytes):
    from app.scanner.analyze import analyze

    result = analyze(sample_bytes("high-risk.txt"), "high-risk.txt")
    by_hand = 25 + 20 + 10 + 15  # SENDER_LOOKALIKE + LINK_IP + URGENCY + CREDENTIALS
    assert result.score == by_hand == sum(f.points for f in result.findings) == 70


def test_end_to_end_message_hits_the_ceiling():
    text = (
        "From: Support <help@examp1e.org>\nReply-To: x@collector.test\nSubject: Final notice: act now\n\n"
        "Confirm your password at http://192.0.2.1/ and https://pay.zip/ and buy gift cards.\n"
        "Attachment: invoice.pdf.exe\n"
    )
    result = scan_text(text)
    # sender 25+10=35, links 20+5=25, wording 35 capped to 25, attachments 20+15=35 -> 120, clamped to 100
    assert result.breakdown.sum_after_caps == 120
    assert result.score == 100
    assert "wording capped from 35 to 25" in result.breakdown.adjustments
    assert "total clamped from 120 to 100" in result.breakdown.adjustments
