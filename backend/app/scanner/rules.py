"""All detection rule configuration in one place.

Change a weight, phrase or limit here and bump RULES_VERSION. Stored scans record the version that
produced them, so older scores stay explainable.
"""

from __future__ import annotations

from dataclasses import dataclass, field

RULES_VERSION = "2"

# Points per rule. Each rule ID is applied at most once per email.
RULE_POINTS: dict[str, int] = {
    "LINK_IP": 20,
    "LINK_MISMATCH": 25,
    "LINK_UNUSUAL": 5,
    "SENDER_LOOKALIKE": 25,
    "REPLY_MISMATCH": 10,
    "SENDER_SPOOFED": 35,
    "URGENCY": 10,
    "CREDENTIALS": 15,
    "PAYMENT": 10,
    "ATTACH_RISK": 20,
    "ATTACH_DISGUISE": 15,
    "REPUTATION": 30,
}

RULE_CATEGORY: dict[str, str] = {
    "LINK_IP": "links",
    "LINK_MISMATCH": "links",
    "LINK_UNUSUAL": "links",
    "SENDER_LOOKALIKE": "sender",
    "REPLY_MISMATCH": "sender",
    "SENDER_SPOOFED": "sender",
    "URGENCY": "wording",
    "CREDENTIALS": "wording",
    "PAYMENT": "wording",
    "ATTACH_RISK": "attachments",
    "ATTACH_DISGUISE": "attachments",
    "REPUTATION": "reputation",
}

# Category caps stop one noisy category from dominating the score.
CATEGORY_CAPS: dict[str, int] = {
    "links": 35,
    "sender": 35,
    "wording": 25,
    "attachments": 35,
    "reputation": 30,
}
CATEGORY_ORDER = ["sender", "links", "wording", "attachments", "reputation"]
MAX_SCORE = 100

# The strongest verdict needs positive evidence, not just a score of 0. See analyze.trust_gate.
VERIFIED_SAFE = (
    "verified_safe",
    "Verified safe",
    "The sender is proven and trusted, and nothing in the message leads elsewhere. "
    "Stay alert: a trusted account can still be compromised.",
)

# Verdict bands: (lowest score, verdict id, label, guidance)
VERDICT_BANDS = [
    (60, "likely_phishing", "Likely phishing", "Avoid interacting and verify through a trusted channel."),
    (25, "suspicious", "Suspicious", "Review before interacting with links or attachments."),
    (0, "low_risk", "Low risk", "Few indicators found. Verify independently if unsure."),
]

# Reserved names (RFC 2606 / RFC 6761) are not in the public suffix list. Registering them as
# suffixes makes synthetic fixtures like "northwindbank.example" behave like real domains.
RESERVED_SUFFIXES = ("test", "example", "invalid", "localhost")

# --- Wording: short, specific phrases. Generic words ("hello", "invoice") never score alone. ---
URGENCY_PHRASES = (
    "act now",
    "act immediately",
    "immediate action",
    "urgent action",
    "action required",
    "within 24 hours",
    "within 48 hours",
    "expires today",
    "final notice",
    "account will be suspended",
    "account will be locked",
    "account will be closed",
)
CREDENTIAL_PHRASES = (
    "confirm your password",
    "verify your password",
    "enter your password",
    "provide your password",
    "your login credentials",
    "verify your account",
    "confirm your identity",
    "enter your verification code",
    "share your verification code",
    "send us your verification code",
    "credit card number",
    "social security number",
)
PAYMENT_PHRASES = (
    "buy gift cards",
    "purchase gift cards",
    "gift card codes",
    "wire funds",
    "wire the funds",
    "wire transfer",
    "send bitcoin",
    "pay in bitcoin",
    "crypto wallet",
    "western union",
)

# --- Attachments ---
RISKY_EXTENSIONS = frozenset(
    {
        "exe",
        "scr",
        "js",
        "jse",
        "vbs",
        "vbe",
        "bat",
        "cmd",
        "com",
        "pif",
        "msi",
        "hta",
        "ps1",
        "wsf",
        "jar",
        "lnk",
        "cpl",
        "reg",
    }
)
# Extensions people trust. "invoice.pdf.exe" pairs one of these with a risky final suffix.
DOCUMENT_EXTENSIONS = frozenset(
    {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv", "jpg", "jpeg", "png", "gif"}
)
HARMLESS_DECLARED_TYPES = ("application/pdf", "image/", "text/plain", "application/msword")


@dataclass(frozen=True)
class Limits:
    max_bytes: int = 2 * 1024 * 1024
    max_mime_parts: int = 50
    max_mime_depth: int = 8
    max_attachments: int = 10
    max_unique_urls: int = 50
    max_hint_attachments: int = 10


@dataclass(frozen=True)
class RuleConfig:
    trusted_domains: tuple[str, ...] = ("example.org", "example.com", "northwindbank.example")
    # LINK_UNUSUAL review list. A leading dot matches a whole suffix (".zip"); otherwise the entry
    # matches that registrable domain. .zip and .mov are real TLDs that look like file names.
    unusual_hosts: tuple[str, ...] = (".zip", ".mov", "account-verify.test")
    flag_punycode_hosts: bool = True
    # Legitimate third-party reply services: a Reply-To here does not trigger REPLY_MISMATCH.
    reply_to_allowlist: tuple[str, ...] = ("helpdesk-replies.example",)
    # Individual addresses to trust, for senders at shared providers (gmail.com) where trusting
    # the whole domain would trust everyone with an account there.
    trusted_senders: tuple[str, ...] = ()
    # Mail servers whose Authentication-Results header is believed (e.g. "mx.google.com").
    # Empty means provider reports are ignored.
    trusted_authserv_ids: tuple[str, ...] = ()
    lookalike_min_label: int = 5
    lookalike_max_edits: int = 1
    reputation_threshold: int = 2  # engines flagging malicious before REPUTATION applies
    limits: Limits = field(default_factory=Limits)


DEFAULT_CONFIG = RuleConfig()
