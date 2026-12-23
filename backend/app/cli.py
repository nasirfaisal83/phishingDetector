"""Command-line scanner: python -m app.cli path/to/email.txt [--json] [--no-auth]

It works fully offline by default and needs no database or API key. With SENDER_AUTH=dns it makes
one bounded DNS query per DKIM signature to fetch the signing key; --no-auth turns that off.
CLI scans are not saved to history. Action history covers web and API scans.

Exit codes: 0 means a completed scan (whatever the verdict), 2 means an input error and 1 means
an unexpected failure.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .reputation import build_client
from .scanner.analyze import analyze
from .scanner.models import AnalysisResult
from .scanner.parser import InputError
from .settings import Settings

LIMITATIONS = (
    "The score summarizes rule matches; it is not a probability, and a low score does not prove an email is safe.",
    "Sender similarity is a signal only. Only a verified DKIM signature matching the From domain proves the sender.",
    "Verified safe means the sender is proven and trusted and nothing leads elsewhere; a trusted account can still "
    "be compromised.",
    "Links and attachments are never opened, visited or executed; a name-only attachment hint "
    "cannot reveal the real file type.",
)


def _read_bounded(path: Path, max_bytes: int) -> bytes:
    with path.open("rb") as handle:
        data = handle.read(max_bytes + 1)  # read one extra byte to detect oversize without loading more
    return data


def render_text(result: AnalysisResult) -> str:
    lines = [
        f"Verdict: {result.verdict_label.upper()}  (score {result.score}/100, rules v{result.rules_version})",
        result.guidance,
        "",
    ]
    if result.findings:
        lines.append("Findings:")
        for f in result.findings:
            repeat = f" (seen {f.count}x, counted once)" if f.count > 1 else ""
            lines.append(f"  +{f.points:<3} {f.id:<17} [{f.category}] {f.reason}{repeat}")
            for item in f.evidence:
                lines.append(f"        - {item}")
    else:
        lines.append("Findings: none")
    lines.append("")
    lines.append("Score breakdown (category points, capped):")
    for c in result.breakdown.categories:
        capped = f" (raw {c.raw_points}, capped)" if c.raw_points > c.cap else ""
        lines.append(f"  {c.category:<12} {c.points:>3} / cap {c.cap}{capped}")
    lines.append(f"  {'total':<12} {result.score:>3} / 100")
    for adj in result.breakdown.adjustments:
        lines.append(f"  note: {adj}")
    lines.append("")
    lines.append("Coverage: " + ", ".join(f"{k} {v}" for k, v in result.coverage.items()))
    lines.append(f"Reputation: {result.reputation_status}")
    if result.authentication is not None:
        lines.append(f"Sender authentication: {result.authentication.status} - {result.authentication.summary}")
        if result.authentication.provider_report:
            lines.append(f"  provider: {result.authentication.provider_report}")
    if result.trust_evidence and result.verdict == "verified_safe":
        lines.append("Why it is verified safe:")
        lines.extend(f"  + {item}" for item in result.trust_evidence)
    elif result.verification_gaps:
        lines.append("Why it is not verified safe:")
        lines.extend(f"  - {item}" for item in result.verification_gaps)
    if result.warnings:
        lines.append("Warnings:")
        lines.extend(f"  - [{w.code}] {w.message}" for w in result.warnings)
    lines.append("History: not recorded (CLI scans are not saved; use the web UI or API for action history)")
    lines.append("")
    lines.append("Limitations:")
    lines.extend(f"  - {item}" for item in LIMITATIONS)
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m app.cli", description="Scan an email file for phishing indicators."
    )
    parser.add_argument("path", type=Path, help="email file (.txt or .eml), or - to read standard input")
    parser.add_argument("--json", action="store_true", help="print machine-readable JSON")
    parser.add_argument("--name", help="filename hint for standard input, e.g. mail.eml (default: stdin.txt)")
    parser.add_argument(
        "--no-auth", action="store_true", help="skip DKIM sender verification (no DNS lookups; fully offline)"
    )
    args = parser.parse_args(argv)

    try:
        settings = Settings()
        if str(args.path) == "-":
            name = args.name or "stdin.txt"
            data = sys.stdin.buffer.read(settings.max_upload_bytes + 1)
        else:
            if not args.path.is_file():
                raise InputError("file_not_found", f"File not found: {args.path}")
            name = args.path.name
            data = _read_bounded(args.path, settings.max_upload_bytes)
        reputation = build_client(settings.reputation_mode, settings.read_secret_file(settings.virustotal_api_key_file))
        result = analyze(
            data,
            name,
            settings.rule_config(),
            reputation,
            settings.reputation_approved_hosts,
            settings.reputation_allow_hashes,
            None if args.no_auth else settings.authenticator(),
        )
    except InputError as exc:
        print(f"error [{exc.code}]: {exc.message}", file=sys.stderr)
        return 2
    except Exception as exc:  # never print a stack trace or file content
        print(f"error [internal]: unexpected failure ({type(exc).__name__})", file=sys.stderr)
        return 1

    if args.json:
        payload = result.model_dump(mode="json")
        payload["history_saved"] = False
        payload["history"] = "not requested (CLI)"
        print(json.dumps(payload, indent=2))
    else:
        print(render_text(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
