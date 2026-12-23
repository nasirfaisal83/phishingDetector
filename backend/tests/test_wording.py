import pytest

from app.scanner.analyze import analyze

from .helpers import finding, rule_ids, scan_text


@pytest.mark.parametrize(
    ("text", "rule"),
    [
        ("Please act now to keep access.", "URGENCY"),
        ("Respond within 24 hours.", "URGENCY"),
        ("Please confirm your password here.", "CREDENTIALS"),
        ("Enter your verification code below.", "CREDENTIALS"),
        ("Buy gift cards for the client.", "PAYMENT"),
        ("Wire funds before noon.", "PAYMENT"),
    ],
)
def test_phrases_trigger_their_intent(text, rule):
    assert rule_ids(scan_text(text)) == [rule]


def test_generic_words_do_not_score():
    assert scan_text("Hello, please find the invoice for last month attached. Thanks!").score == 0


def test_word_boundaries_prevent_partial_matches():
    assert rule_ids(scan_text("The react nowhere component is ready.")) == []


def test_each_intent_counts_once_across_subject_and_body():
    result = scan_text("Subject: Act now\n\nAct now. Really, act   NOW.\n")
    urgency = finding(result, "URGENCY")
    assert urgency.points == 10 and urgency.count == 3
    assert result.score == 10


def test_unicode_forms_are_normalized():
    assert rule_ids(scan_text("ＡＣＴ ＮＯＷ please")) == ["URGENCY"]


def test_html_text_used_when_no_plain_part():
    raw = (
        b"From: a@example.org\nMIME-Version: 1.0\nContent-Type: text/html\n\n<p>Please <b>confirm your password</b></p>"
    )
    assert rule_ids(analyze(raw, "m.eml")) == ["CREDENTIALS"]


def test_training_email_is_a_documented_false_positive(sample_bytes):
    result = analyze(sample_bytes("training-quote.txt"), "training-quote.txt")
    assert result.score == 25  # quoting phishing phrases still matches; see docs/detection.md
