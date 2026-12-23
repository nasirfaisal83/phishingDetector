from app.scanner.analyze import analyze
from app.scanner.rules import DEFAULT_CONFIG


def scan_text(text: str, config=DEFAULT_CONFIG, **kwargs):
    return analyze(text.encode("utf-8"), "email.txt", config, **kwargs)


def rule_ids(result) -> list[str]:
    return [f.id for f in result.findings]


def finding(result, rule_id):
    return next(f for f in result.findings if f.id == rule_id)
