"""Host normalization helpers shared by the link and sender rules. These helpers never touch the network.

tldextract is created with no suffix-list URLs, so it always uses its bundled public suffix
snapshot. That keeps it from downloading or resolving anything at scan time.
"""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from functools import lru_cache

import tldextract

from .rules import RESERVED_SUFFIXES

_EXTRACT = tldextract.TLDExtract(
    suffix_list_urls=(),
    cache_dir=None,
    fallback_to_snapshot=True,
    extra_suffixes=RESERVED_SUFFIXES,
)


@dataclass(frozen=True)
class HostInfo:
    host: str  # normalized ASCII host (IDNA), no trailing dot
    is_ip: bool
    registrable: str  # e.g. "example.org"; for IP literals, the IP itself
    label: str  # registrable label without suffix, e.g. "example"
    suffix: str  # public suffix, e.g. "org" or "co.uk"
    is_punycode: bool


def normalize_host(raw: str) -> str | None:
    """Lowercase, strip brackets and trailing dots, and IDNA-encode. Returns None if the host is unusable."""
    host = raw.strip().strip("[]").rstrip(".").lower()
    if not host or len(host) > 253:
        return None
    if host.isascii():
        return host
    labels = []
    for label in host.split("."):
        if label.isascii():
            labels.append(label)
            continue
        try:
            labels.append(label.encode("idna").decode("ascii"))
        except UnicodeError:
            return None
    return ".".join(labels)


def is_numeric_host(host: str) -> bool:
    """True for IPv4/IPv6 literals and the legacy numeric forms browsers accept (e.g. 0x7f.1, 3232235777)."""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    labels = host.split(".")
    if all(lbl and (lbl.isdigit() or lbl.startswith("0x")) for lbl in labels):
        try:
            socket.inet_aton(host)  # pure parsing; performs no lookup
            return True
        except OSError:
            return False
    return False


@lru_cache(maxsize=1024)
def host_info(raw: str) -> HostInfo | None:
    host = normalize_host(raw)
    if host is None:
        return None
    if is_numeric_host(host):
        return HostInfo(host, True, host, host, "", False)
    ext = _EXTRACT(host)
    registrable = ext.top_domain_under_public_suffix or host
    return HostInfo(
        host=host,
        is_ip=False,
        registrable=registrable,
        label=ext.domain or host,
        suffix=ext.suffix,
        is_punycode=any(lbl.startswith("xn--") for lbl in host.split(".")),
    )


def defang(host: str) -> str:
    """Render a host as inert text: example[.]org. Never return a clickable form."""
    return host.replace(".", "[.]").replace(":", "[:]")
