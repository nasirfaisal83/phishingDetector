"""Optional reputation enrichment: disabled (default), fake (tests and offline demo) and VirusTotal.

Rules this module enforces:
- It only reads existing reports. It never submits a URL or file for scanning, never uploads
  bytes and never sends an email body.
- A URL is eligible only when it is a bare scheme://host[/] on an explicitly approved host:
  no IP, user info, query, fragment or path. Ineligible URLs are skipped, never rewritten.
- File hashes are looked up only when explicitly allowed. A hash still discloses an identifier.
- Lookups are capped at one URL and one hash, share a single time budget and are never retried.
- Any provider failure means the local result is returned with a coverage status. A failure
  never adds or subtracts points.
- Logs carry durations and status codes only, never request paths, encoded URLs or hashes.
"""

from __future__ import annotations

import base64
import time
from dataclasses import dataclass, field
from typing import Protocol
from urllib.parse import urlsplit

import httpx

from .scanner.domains import host_info
from .scanner.models import ParsedEmail

VT_BASE_URL = "https://www.virustotal.com/api/v3"


@dataclass
class Indicators:
    urls: list[str] = field(default_factory=list)
    hashes: list[str] = field(default_factory=list)
    skipped: dict[str, int] = field(default_factory=dict)


@dataclass
class ReputationOutcome:
    status: str  # disabled | skipped | unknown | unavailable | checked
    max_malicious: int = 0
    reports: int = 0
    error_code: str | None = None
    duration_ms: int = 0
    skipped: dict[str, int] = field(default_factory=dict)


class ReputationClient(Protocol):
    mode: str

    def lookup(self, indicators: Indicators) -> ReputationOutcome: ...


def select_indicators(
    parsed: ParsedEmail, approved_hosts: tuple[str, ...], allow_hashes: bool, max_urls: int = 1, max_hashes: int = 1
) -> Indicators:
    approved = {h.lower().rstrip(".") for h in approved_hosts}
    result = Indicators()

    def skip(reason: str) -> None:
        result.skipped[reason] = result.skipped.get(reason, 0) + 1

    for link in parsed.links:
        try:
            parts = urlsplit(link.url)
            hostname = parts.hostname
        except ValueError:
            skip("unparsable")
            continue
        info = host_info(hostname) if hostname else None
        if info is None:
            skip("unparsable")
        elif info.is_ip:
            skip("ip_host")
        elif parts.username or parts.password:
            skip("user_info")
        elif parts.query or parts.fragment:
            skip("query_or_fragment")
        elif parts.path not in ("", "/"):
            skip("path_not_eligible")
        elif info.host not in approved and info.registrable not in approved:
            skip("host_not_approved")
        elif len(result.urls) >= max_urls:
            skip("lookup_limit")
        else:
            url = f"{parts.scheme.lower()}://{info.host}/"
            if url not in result.urls:
                result.urls.append(url)

    for att in parsed.attachments:
        if att.source != "mime" or not att.sha256:
            continue
        if not allow_hashes:
            skip("hash_lookup_disabled")
        elif len(result.hashes) >= max_hashes:
            skip("lookup_limit")
        else:
            result.hashes.append(att.sha256)
    return result


class DisabledReputation:
    mode = "off"

    def lookup(self, indicators: Indicators) -> ReputationOutcome:
        return ReputationOutcome(status="disabled")


class FakeReputation:
    """Deterministic provider for tests and the offline demo. It makes no network calls.

    `reports` maps an indicator (URL or hash) to a malicious-engine count, None (no report) or
    an exception instance to raise (simulating timeouts, throttling and malformed data).
    """

    mode = "fake"

    def __init__(self, reports: dict[str, int | None | Exception] | None = None):
        self.reports = reports or {}
        self.calls: list[str] = []

    def lookup(self, indicators: Indicators) -> ReputationOutcome:
        start = time.monotonic()
        items = indicators.urls + indicators.hashes
        if not items:
            return ReputationOutcome(status="skipped", skipped=indicators.skipped)
        outcome = ReputationOutcome(status="unknown", skipped=indicators.skipped)
        for item in items:
            self.calls.append(item)
            value = self.reports.get(item)
            if isinstance(value, Exception):
                outcome.error_code = type(value).__name__
                continue
            if value is None:
                continue
            outcome.reports += 1
            outcome.max_malicious = max(outcome.max_malicious, value)
        outcome.status = _aggregate_status(outcome)
        outcome.duration_ms = int((time.monotonic() - start) * 1000)
        return outcome


class VirusTotalReputation:
    """Reads existing VirusTotal v3 reports. Enable only for authorized, approved synthetic indicators."""

    mode = "virustotal"

    def __init__(self, api_key: str, budget_seconds: float = 3.0, transport: httpx.BaseTransport | None = None):
        if not api_key:
            raise ValueError("VirusTotal mode needs an API key")
        self._budget = budget_seconds
        self._client = httpx.Client(
            base_url=VT_BASE_URL,
            headers={"x-apikey": api_key, "accept": "application/json"},
            follow_redirects=False,
            timeout=budget_seconds,
            transport=transport,
        )

    @staticmethod
    def url_id(url: str) -> str:
        return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")

    def lookup(self, indicators: Indicators) -> ReputationOutcome:
        start = time.monotonic()
        paths = [f"/urls/{self.url_id(u)}" for u in indicators.urls] + [f"/files/{h}" for h in indicators.hashes]
        if not paths:
            return ReputationOutcome(status="skipped", skipped=indicators.skipped)
        outcome = ReputationOutcome(status="unknown", skipped=indicators.skipped)
        for path in paths:
            remaining = self._budget - (time.monotonic() - start)
            if remaining <= 0.05:
                outcome.error_code = "time_budget_exceeded"
                break
            try:
                response = self._client.get(path, timeout=remaining)
            except httpx.TimeoutException:
                outcome.error_code = "timeout"
                continue
            except httpx.HTTPError:
                outcome.error_code = "network_error"
                continue
            if response.status_code == 404:
                continue  # no existing report: "unknown", never "clean"
            if response.status_code in (401, 403):
                outcome.error_code = "auth_rejected"
                continue
            if response.status_code == 429:
                outcome.error_code = "throttled"
                continue
            if response.status_code != 200:
                outcome.error_code = f"http_{response.status_code}"
                continue
            try:
                stats = response.json()["data"]["attributes"]["last_analysis_stats"]
                malicious = int(stats.get("malicious", 0))
            except (ValueError, KeyError, TypeError):
                outcome.error_code = "malformed_response"
                continue
            outcome.reports += 1
            outcome.max_malicious = max(outcome.max_malicious, malicious)
        outcome.status = _aggregate_status(outcome)
        outcome.duration_ms = int((time.monotonic() - start) * 1000)
        return outcome

    def close(self) -> None:
        self._client.close()


def _aggregate_status(outcome: ReputationOutcome) -> str:
    if outcome.reports:
        return "checked"
    if outcome.error_code:
        return "unavailable"
    return "unknown"


def build_client(mode: str, api_key: str = "", fake_reports: dict | None = None) -> ReputationClient:
    mode = (mode or "off").lower()
    if mode == "off":
        return DisabledReputation()
    if mode == "fake":
        return FakeReputation(fake_reports)
    if mode == "virustotal":
        return VirusTotalReputation(api_key)
    raise ValueError(f"unknown REPUTATION_MODE: {mode}")
