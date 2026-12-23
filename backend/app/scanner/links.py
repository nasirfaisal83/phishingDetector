"""Link rules: LINK_IP, LINK_MISMATCH, LINK_UNUSUAL.

The parser has already extracted links. This module only parses them and never visits them.
Evidence shows defanged hosts only, never paths, query strings or user information.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from .domains import HostInfo, defang, host_info
from .models import Finding, ParsedEmail
from .rules import RULE_POINTS, RuleConfig

# A recognizable web domain inside anchor text, e.g. "www.example.org" or "https://example.org/login".
_DOMAIN_IN_TEXT = re.compile(r"(?i)(?:https?://)?((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63})\b")
_MAX_EVIDENCE = 3


def link_host(url: str) -> HostInfo | None:
    try:
        parts = urlsplit(url)
        if parts.scheme.lower() not in ("http", "https"):
            return None
        hostname = parts.hostname  # lowercased, user info and port removed
    except ValueError:
        return None
    return host_info(hostname) if hostname else None


def _anchor_domain(text: str | None) -> HostInfo | None:
    if not text:
        return None
    match = _DOMAIN_IN_TEXT.search(text)
    if not match:
        return None
    info = host_info(match.group(1))
    # Only a real registrable domain counts. Labels such as "Open document" or "v1.2" never do.
    if info is None or info.is_ip or not info.suffix:
        return None
    return info


def _is_unusual(info: HostInfo, config: RuleConfig) -> str | None:
    for entry in config.unusual_hosts:
        entry = entry.lower()
        if entry.startswith("."):
            if info.host.endswith(entry):
                return f"uses the {entry} suffix on the review list"
        elif info.registrable == entry or info.host == entry:
            return "matches a domain on the review list"
    if config.flag_punycode_hosts and info.is_punycode:
        return "uses an internationalized (punycode) name that can imitate other characters"
    return None


def check_links(parsed: ParsedEmail, config: RuleConfig) -> list[Finding]:
    ip_hosts: list[str] = []
    mismatches: list[str] = []
    unusual: list[tuple[str, str]] = []
    unparsable = 0

    for link in parsed.links:
        info = link_host(link.url)
        if info is None:
            unparsable += 1
            continue
        if info.is_ip:
            ip_hosts.append(info.host)
        elif (reason := _is_unusual(info, config)) is not None:
            unusual.append((info.registrable, reason))
        if link.source == "html_anchor":
            shown = _anchor_domain(link.anchor_text)
            if shown is not None and shown.registrable != info.registrable:
                mismatches.append(f"shows {defang(shown.registrable)} but goes to {defang(info.registrable)}")

    if unparsable:
        parsed.warn("unparsable_links", f"{unparsable} link(s) could not be parsed and were skipped.")

    findings: list[Finding] = []
    if ip_hosts:
        findings.append(
            Finding(
                id="LINK_IP",
                category="links",
                points=RULE_POINTS["LINK_IP"],
                reason="Link uses a numeric IP address instead of a domain name.",
                evidence=[defang(h) for h in _unique(ip_hosts)[:_MAX_EVIDENCE]],
                count=len(ip_hosts),
            )
        )
    if mismatches:
        findings.append(
            Finding(
                id="LINK_MISMATCH",
                category="links",
                points=RULE_POINTS["LINK_MISMATCH"],
                reason="Link text displays one domain but points to a different domain.",
                evidence=_unique(mismatches)[:_MAX_EVIDENCE],
                count=len(mismatches),
            )
        )
    if unusual:
        findings.append(
            Finding(
                id="LINK_UNUSUAL",
                category="links",
                points=RULE_POINTS["LINK_UNUSUAL"],
                reason="Link host is on the configured review list of unusual domains.",
                evidence=[f"{defang(d)} {why}" for d, why in _unique(unusual)[:_MAX_EVIDENCE]],
                count=len(unusual),
            )
        )
    return findings


def _unique(items: list) -> list:
    return list(dict.fromkeys(items))
