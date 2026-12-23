"""Sender authentication: is the From domain proven by a valid DKIM signature?

How it works, in plain words:
- DKIM: the sending domain signs the message with a private key and publishes the public key in DNS
  at <selector>._domainkey.<domain>. This module fetches that key and checks the signature itself,
  so an edited or forged message fails even if someone also forged a "dkim=pass" header.
- Alignment (the DMARC idea): a valid signature only proves the domain that signed (d=). It counts
  as proof of the sender only when that domain matches the From address's registrable domain.
  Otherwise an attacker could sign with their own domain and put the bank in From.
- Provider report: SPF can only be checked when the mail arrives, so it is read from the
  Authentication-Results header written by a mail server the operator names in config. Only the
  topmost header from that server is used, because anyone can add fake ones lower down. It is
  supporting information and never proves the sender by itself.

Network use: only one DNS TXT query per signature (at most three), within a small time budget,
and only when sender authentication is switched on. Nothing from the message is sent anywhere
except the selector and domain needed to find the public key.
"""

from __future__ import annotations

import json
import logging
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

import dkim
from dkim.util import InvalidTagValueList, parse_tag_value

from .domains import defang
from .models import Authentication, Finding, ParsedEmail
from .rules import RULE_POINTS, RuleConfig
from .senders import domain_of

MAX_SIGNATURES = 3

# dkimpy logs key and domain details at error level. Keep them out of the application log.
_SILENT = logging.getLogger("app.dkim.silent")
_SILENT.addHandler(logging.NullHandler())
_SILENT.propagate = False


class DnsUnavailable(Exception):
    """The key could not be fetched: timeout, no resolver, server failure. Not proof of anything."""


# Returns the TXT record bytes, None when the name has no key, or raises DnsUnavailable.
TxtLookup = Callable[[str, float], bytes | None]


def dns_txt_lookup(name: str, timeout: float) -> bytes | None:
    """Fetch a DKIM key record with dnspython. One query, no retries, bounded by `timeout` seconds."""
    import dns.exception
    import dns.resolver

    try:
        answer = dns.resolver.resolve(
            name.rstrip("."), "TXT", lifetime=max(timeout, 0.1), search=False, raise_on_no_answer=False
        )
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return None
    except (dns.exception.Timeout, dns.resolver.NoNameservers, dns.resolver.NoResolverConfiguration) as exc:
        raise DnsUnavailable(type(exc).__name__) from None
    except dns.exception.DNSException as exc:
        raise DnsUnavailable(type(exc).__name__) from None
    for record in answer or []:
        return b"".join(record.strings)
    return None


@dataclass
class Authenticator:
    """Fetches DKIM keys: from an optional test-key file first, then DNS when enabled.

    The test-key file maps "<selector>._domainkey.<domain>" to a key record. It exists so the
    synthetic samples can be verified without publishing keys for reserved test domains. Results
    that used a test key say so.
    """

    use_dns: bool = True
    test_keys: dict[str, str] = field(default_factory=dict)
    budget_s: float = 2.0
    dns_lookup: TxtLookup = dns_txt_lookup

    @classmethod
    def from_settings(cls, mode: str, test_keys_file: Path | None, budget_s: float = 2.0) -> Authenticator | None:
        keys: dict[str, str] = {}
        if test_keys_file is not None:
            raw = json.loads(Path(test_keys_file).read_text(encoding="utf-8"))
            keys = {k.lower().rstrip("."): v for k, v in raw.items() if not k.startswith("_")}
        if mode == "off" and not keys:
            return None
        return cls(use_dns=mode == "dns", test_keys=keys, budget_s=budget_s)

    def lookup(self, name: str, timeout: float) -> tuple[bytes | None, bool]:
        """Return (record, from_test_key). Raises DnsUnavailable when DNS cannot answer."""
        key = name.lower().rstrip(".")
        if key in self.test_keys:
            return self.test_keys[key].encode("ascii"), True
        if not self.use_dns:
            return None, False
        return self.dns_lookup(key, timeout), False


@dataclass
class _SigResult:
    domain: str  # registrable domain of d=
    outcome: Literal["pass", "fail", "unavailable"]
    test_key: bool = False


_AR_RESULT = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)
_AR_HEADER_FROM = re.compile(r"\bheader\.from\s*=\s*([A-Za-z0-9.-]+)", re.IGNORECASE)


@dataclass
class ProviderReport:
    server: str
    results: dict[str, str]
    header_from: str | None

    def text(self) -> str:
        parts = " ".join(f"{k}={v}" for k, v in self.results.items())
        return f"{self.server} reports {parts}" if parts else f"{self.server} reports no results"


def provider_report(parsed: ParsedEmail, config: RuleConfig) -> ProviderReport | None:
    """The topmost Authentication-Results header written by a configured, trusted mail server."""
    trusted = {s.lower() for s in config.trusted_authserv_ids}
    if not trusted:
        return None
    for value in parsed.auth_results_headers:
        server = value.split(";", 1)[0].strip().split()[0].lower() if value.strip() else ""
        if server not in trusted:
            continue
        results: dict[str, str] = {}
        for method, result in _AR_RESULT.findall(value):
            results.setdefault(method.lower(), result.lower())
        match = _AR_HEADER_FROM.search(value)
        return ProviderReport(server=server, results=results, header_from=match.group(1).lower() if match else None)
    return None


def _check_signatures(raw: bytes, authenticator: Authenticator) -> list[_SigResult]:
    try:
        verifier = dkim.DKIM(raw, logger=_SILENT, minkey=1024)
    except Exception:
        return [_SigResult(domain="", outcome="fail")]
    signatures = [v for k, v in verifier.headers if k.lower() == b"dkim-signature"][:MAX_SIGNATURES]
    deadline = time.monotonic() + authenticator.budget_s
    results: list[_SigResult] = []
    for idx, header_value in enumerate(signatures):
        try:
            tags = parse_tag_value(header_value)
            d_tag = tags[b"d"].decode("ascii").strip().lower()
            selector = tags[b"s"].decode("ascii").strip().lower()
        except (InvalidTagValueList, KeyError, UnicodeDecodeError):
            results.append(_SigResult(domain="", outcome="fail"))
            continue
        info = domain_of(f"x@{d_tag}")
        domain = info.registrable if info else d_tag
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            results.append(_SigResult(domain=domain, outcome="unavailable"))
            continue
        name = f"{selector}._domainkey.{d_tag}"
        try:
            record, from_test = authenticator.lookup(name, remaining)
        except DnsUnavailable:
            results.append(_SigResult(domain=domain, outcome="unavailable"))
            continue
        if record is None:
            # No key published (or revoked): we cannot check, which is not the same as forged.
            results.append(_SigResult(domain=domain, outcome="unavailable"))
            continue
        try:
            dkim.evaluate_pk(name.encode("ascii"), record)
        except Exception:
            results.append(_SigResult(domain=domain, outcome="unavailable", test_key=from_test))
            continue
        try:
            ok = verifier.verify(idx, dnsfunc=lambda _name, timeout=5, _r=record: _r)
        except Exception:  # dkim.DKIMException or malformed input: the signature does not verify
            ok = False
        results.append(_SigResult(domain=domain, outcome="pass" if ok else "fail", test_key=from_test))
    return results


def authenticate(
    parsed: ParsedEmail, config: RuleConfig, authenticator: Authenticator | None
) -> tuple[Authentication, list[Finding]]:
    """Return the authentication result and any SENDER_SPOOFED finding."""
    sender = domain_of(parsed.from_address)
    report = provider_report(parsed, config) if parsed.input_format == "eml" else None
    report_text = report.text() if report else None
    trusted = {i.registrable for d in config.trusted_domains if (i := domain_of(f"x@{d}")) is not None}
    findings: list[Finding] = []

    def spoof(evidence: str) -> None:
        if sender is not None and sender.registrable in trusted and not findings:
            findings.append(
                Finding(
                    id="SENDER_SPOOFED",
                    category="sender",
                    points=RULE_POINTS["SENDER_SPOOFED"],
                    reason="The message claims to come from a trusted domain, but its authentication failed.",
                    evidence=[evidence],
                )
            )

    if report and report.results.get("dmarc") == "fail":
        hf = domain_of(f"x@{report.header_from}") if report.header_from else None
        if sender is not None and (hf is None or hf.registrable == sender.registrable):
            spoof(f"{report.server} reports dmarc=fail for {defang(sender.registrable)}")

    if parsed.input_format != "eml" or parsed.raw is None:
        auth = Authentication(
            status="none", summary="A text file has no signature to check.", provider_report=report_text
        )
        return auth, findings
    if authenticator is None:
        auth = Authentication(
            status="disabled", summary="Sender verification is switched off.", provider_report=report_text
        )
        return auth, findings
    if sender is None:
        auth = Authentication(status="none", summary="No usable From address to verify.", provider_report=report_text)
        return auth, findings

    results = _check_signatures(parsed.raw, authenticator)
    if not results:
        auth = Authentication(status="none", summary="The message has no DKIM signature.", provider_report=report_text)
        return auth, findings

    aligned = [r for r in results if r.domain == sender.registrable]
    hit = next((r for r in aligned if r.outcome == "pass"), None)
    if hit:
        note = " (synthetic test key)" if hit.test_key else ""
        auth = Authentication(
            status="verified",
            summary=f"DKIM signature from {defang(hit.domain)} verified by this scanner{note}; "
            "it matches the From address.",
            signing_domain=defang(hit.domain),
            aligned=True,
            test_key=hit.test_key,
            provider_report=report_text,
        )
        return auth, findings

    failed_aligned = next((r for r in aligned if r.outcome == "fail"), None)
    if failed_aligned:
        spoof(f"DKIM signature for {defang(failed_aligned.domain)} does not verify")
        auth = Authentication(
            status="failed",
            summary=f"The DKIM signature for {defang(failed_aligned.domain)} does not verify: "
            "the message was changed or forged.",
            signing_domain=defang(failed_aligned.domain),
            test_key=failed_aligned.test_key,
            provider_report=report_text,
        )
        return auth, findings

    other_pass = next((r for r in results if r.outcome == "pass"), None)
    if other_pass:
        auth = Authentication(
            status="unaligned",
            summary=f"A valid signature exists, but from {defang(other_pass.domain)}, "
            "not the domain in the From address.",
            signing_domain=defang(other_pass.domain),
            test_key=other_pass.test_key,
            provider_report=report_text,
        )
        return auth, findings

    if any(r.outcome == "unavailable" for r in results):
        auth = Authentication(
            status="unavailable",
            summary="The signing key could not be fetched, so the signature could not be checked.",
            provider_report=report_text,
        )
        return auth, findings

    auth = Authentication(
        status="failed",
        summary="The message's DKIM signature does not verify.",
        provider_report=report_text,
    )
    return auth, findings
