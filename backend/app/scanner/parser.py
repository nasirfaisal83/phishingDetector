"""Turn validated bytes into a ParsedEmail without ever rendering or fetching anything.

Safety properties:
- HTML is tokenized with the standard library parser. It is never rendered, scripts never run,
  images are never loaded and links are never followed.
- MIME walking is bounded by part count, nesting depth and attachment count. Hitting a limit
  marks the result as partial, so it is never reported as complete.
- Attachment bytes are only hashed and signature-checked in memory. They are never written,
  extracted or executed.
- Text in the email is data. Instructions inside it are not interpreted.
"""

from __future__ import annotations

import hashlib
import re
import unicodedata
from email import policy
from email.message import EmailMessage, Message
from email.parser import BytesParser
from email.utils import getaddresses
from html.parser import HTMLParser

from .models import Attachment, Link, ParsedEmail
from .rules import Limits

# Header names that mark the start of a real header block in a .txt file.
_HEADER_START = re.compile(
    rb"^(from|to|cc|subject|reply-to|date|message-id|mime-version|content-type|return-path|sender)[ \t]*:",
    re.IGNORECASE,
)
# Bounded, linear URL pattern: a scheme followed by non-space, non-delimiter characters.
_URL_RE = re.compile(r"https?://(?:\[[0-9a-f:.]{2,45}\](?=[/:?#\s]|$))?[^\s<>\"'`(){}\[\]]{0,2048}", re.IGNORECASE)
_TRAILING_PUNCT = ".,;:!?)]}'\""
# Synthetic attachment hint line for .txt files, e.g. "Attachment: statement.pdf.exe".
_HINT_RE = re.compile(r"(?im)^[ \t]*attachments?[ \t]*:[ \t]*(.{1,500})$")
_BIDI_CHARS = {"\u202a", "\u202b", "\u202c", "\u202d", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069"}


class InputError(Exception):
    """Raised for input that cannot be analyzed. Carries a stable code and HTTP status."""

    def __init__(self, code: str, message: str, status: int = 400):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


def detect_format(filename: str | None) -> str:
    """Map a filename or format hint to 'txt' or 'eml'. No name means plain text."""
    if not filename:
        return "txt"
    name = filename.strip().lower()
    if name in ("txt", "eml"):
        return name
    if name.endswith(".txt"):
        return "txt"
    if name.endswith(".eml"):
        return "eml"
    raise InputError("unsupported_format", "Only .txt and .eml files are supported.", 415)


def validate_bytes(data: bytes, limits: Limits) -> None:
    if len(data) > limits.max_bytes:
        raise InputError("file_too_large", f"File exceeds the {limits.max_bytes // 1024} KiB limit.", 413)
    if not data.strip():
        raise InputError("empty_file", "The file is empty.", 400)
    if b"\x00" in data[:8192]:
        raise InputError("binary_content", "The file looks binary, not an email text file.", 400)


def sanitize_filename(raw: str) -> tuple[str, bool]:
    """Return a display-safe base name and whether bidi override characters were present."""
    had_bidi = any(ch in _BIDI_CHARS for ch in raw)
    name = raw.replace("\\", "/").rsplit("/", 1)[-1]
    name = "".join(ch for ch in name if ch not in _BIDI_CHARS and unicodedata.category(ch)[0] != "C").strip()
    return (name[:120] or "unnamed"), had_bidi


def _decode_text(raw: bytes, charset: str | None, parsed: ParsedEmail) -> str:
    charset = (charset or "utf-8").lower()
    try:
        return raw.decode(charset)
    except LookupError:
        parsed.warn("unknown_charset", "A part used an unknown character set and was decoded as UTF-8.")
        return raw.decode("utf-8", errors="replace")
    except UnicodeDecodeError:
        parsed.warn("decode_errors", "Some characters could not be decoded and were replaced.")
        return raw.decode(charset, errors="replace")


def _clean_header(value: object) -> str:
    text = str(value)
    # Raw 8-bit header bytes surface as surrogate escapes. Turn them back into readable text.
    try:
        text = text.encode("utf-8", "surrogateescape").decode("utf-8", "replace")
    except UnicodeError:
        text = text.encode("utf-8", "replace").decode("utf-8")
    return " ".join(text.split())


class _HTMLExtractor(HTMLParser):
    """Collect anchor hrefs, anchor text and visible text. Never renders, fetches or executes."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.anchors: list[tuple[str, str]] = []
        self.text: list[str] = []
        self._href: str | None = None
        self._anchor_text: list[str] = []
        self._skip = 0  # inside <script>/<style>

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in ("script", "style"):
            self._skip += 1
        elif tag == "a":
            self._href = next((v for k, v in attrs if k == "href" and v), None)
            self._anchor_text = []

    def handle_endtag(self, tag: str) -> None:
        if tag in ("script", "style") and self._skip:
            self._skip -= 1
        elif tag == "a" and self._href is not None:
            self.anchors.append((self._href, " ".join("".join(self._anchor_text).split())))
            self._href = None

    def handle_data(self, data: str) -> None:
        if self._skip:
            return
        self.text.append(data)
        if self._href is not None:
            self._anchor_text.append(data)


def _urls_in(text: str) -> list[str]:
    return [m.group(0).rstrip(_TRAILING_PUNCT) for m in _URL_RE.finditer(text)]


def _magic(data: bytes) -> str | None:
    if data.startswith(b"%PDF-"):
        return "pdf"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if data.startswith(b"PK\x03\x04"):
        return "zip"  # also used by legitimate .docx/.xlsx; never treated as malicious on its own
    if data.startswith(b"\x7fELF"):
        return "elf"
    if data.startswith(b"MZ"):
        # A real PE file has "PE\0\0" at the offset stored at 0x3C. Without it, "MZ" is a weak clue.
        if len(data) >= 0x40:
            offset = int.from_bytes(data[0x3C:0x40], "little")
            if 0 < offset <= len(data) - 4 and data[offset : offset + 4] == b"PE\x00\x00":
                return "pe"
        return "mz_only"
    return None


class _Walker:
    def __init__(self, parsed: ParsedEmail, limits: Limits):
        self.parsed = parsed
        self.limits = limits
        self.parts_seen = 0
        self.text_parts: list[str] = []
        self.html_texts: list[str] = []
        self.raw_links: list[Link] = []

    def walk(self, part: Message, depth: int = 0) -> None:
        if depth > self.limits.max_mime_depth:
            self.parsed.warn("mime_depth_limit", "Deeply nested parts were skipped.", partial=True)
            return
        self.parts_seen += 1
        if self.parts_seen > self.limits.max_mime_parts:
            self.parsed.warn("mime_part_limit", "Some message parts were skipped (too many parts).", partial=True)
            return
        if part.is_multipart():
            payload = part.get_payload()
            for child in payload if isinstance(payload, list) else []:
                self.walk(child, depth + 1)
            return

        ctype = part.get_content_type()
        filename = part.get_filename()
        disposition = (part.get_content_disposition() or "").lower()
        if filename or disposition == "attachment":
            self._attachment(part, filename, ctype)
            return
        if ctype == "text/plain":
            self.text_parts.append(self._text(part))
        elif ctype == "text/html":
            self._html(self._text(part))

    def _text(self, part: Message) -> str:
        try:
            raw = part.get_payload(decode=True) or b""
        except Exception:  # malformed transfer encoding
            self.parsed.warn("malformed_part", "A message part could not be decoded.", partial=True)
            return ""
        if isinstance(raw, str):
            return raw
        return _decode_text(raw, part.get_content_charset(), self.parsed)

    def _html(self, html: str) -> None:
        extractor = _HTMLExtractor()
        try:
            extractor.feed(html)
            extractor.close()
        except Exception:
            self.parsed.warn("malformed_html", "Some HTML could not be parsed.", partial=True)
        for href, text in extractor.anchors:
            self.raw_links.append(Link(url=href.strip(), anchor_text=text or None, source="html_anchor"))
        visible = " ".join(" ".join(extractor.text).split())
        self.html_texts.append(visible)
        self.raw_links.extend(Link(url=u, source="html_text") for u in _urls_in(visible))

    def _attachment(self, part: Message, filename: str | None, ctype: str) -> None:
        if len(self.parsed.attachments) >= self.limits.max_attachments:
            self.parsed.warn("attachment_limit", "Some attachments were not analyzed (too many).", partial=True)
            return
        name, had_bidi = sanitize_filename(filename or "unnamed")
        data: bytes = b""
        try:
            payload = part.get_payload(decode=True)
            data = payload if isinstance(payload, bytes) else b""
        except Exception:
            self.parsed.warn("malformed_attachment", "An attachment could not be decoded.", partial=True)
        self.parsed.attachments.append(
            Attachment(
                filename=name,
                declared_type=ctype,
                size=len(data),
                sha256=hashlib.sha256(data).hexdigest() if data else None,
                magic=_magic(data[:4096]) if data else None,
                source="mime",
                had_bidi_override=had_bidi,
            )
        )


def _hints(text: str, parsed: ParsedEmail, limits: Limits) -> None:
    for match in _HINT_RE.finditer(text):
        for raw in re.split(r"[,;]", match.group(1)):
            if not raw.strip():
                continue
            if len(parsed.attachments) >= limits.max_hint_attachments:
                parsed.warn("attachment_limit", "Some attachment hints were ignored (too many).", partial=True)
                return
            name, had_bidi = sanitize_filename(raw.strip())
            parsed.attachments.append(Attachment(filename=name, source="hint", had_bidi_override=had_bidi))


def _dedupe_links(links: list[Link], parsed: ParsedEmail, limits: Limits) -> list[Link]:
    seen: dict[tuple[str, str | None], Link] = {}
    unique_urls: set[str] = set()
    for link in links:
        if not link.url.lower().startswith(("http://", "https://")):
            continue
        if link.url not in unique_urls and len(unique_urls) >= limits.max_unique_urls:
            parsed.warn(
                "url_limit", f"Only the first {limits.max_unique_urls} unique links were analyzed.", partial=True
            )
            continue
        unique_urls.add(link.url)
        seen.setdefault((link.url, link.anchor_text), link)
    return list(seen.values())


def parse_email(data: bytes, input_format: str, limits: Limits) -> ParsedEmail:
    """Parse already-validated bytes. Missing headers are 'unknown', never suspicious by themselves."""
    parsed = ParsedEmail(input_format=input_format)  # type: ignore[arg-type]
    body = data.removeprefix(b"\xef\xbb\xbf").lstrip(b"\r\n")
    has_headers = input_format == "eml" or bool(_HEADER_START.match(body))
    parsed.has_headers = has_headers

    if not has_headers:
        # Plain body text with no header block: keep every line, including the first.
        try:
            text = body.decode("utf-8")
        except UnicodeDecodeError:
            parsed.warn("decoded_with_fallback", "The file is not valid UTF-8 and was decoded as Latin-1.")
            text = body.decode("latin-1")
        text = text.replace("\r\n", "\n")
        parsed.text_body = text
        parsed.links = _dedupe_links([Link(url=u) for u in _urls_in(text)], parsed, limits)
        _hints(text, parsed, limits)
        return parsed

    try:
        msg: EmailMessage = BytesParser(policy=policy.default).parsebytes(body)  # type: ignore[assignment]
    except Exception:
        raise InputError("unreadable_email", "The email structure could not be parsed.", 400) from None

    if msg.defects:
        parsed.warn("header_defects", "The message has structural defects; results may be incomplete.")

    def header(name: str) -> str | None:
        try:
            value = msg.get(name)
        except Exception:
            parsed.warn("malformed_header", f"The {name} header could not be read.")
            return None
        return _clean_header(value) if value is not None else None

    if input_format == "eml":
        # Kept in memory for DKIM verification only. It is never stored, logged or returned.
        parsed.raw = body
        try:
            ar_values = msg.get_all("Authentication-Results") or []
        except Exception:
            ar_values = []
        parsed.auth_results_headers = [_clean_header(v)[:2000] for v in ar_values[:10]]

    parsed.subject = header("Subject") or ""
    for name, target in (("From", "from"), ("Reply-To", "reply_to")):
        value = header(name)
        if not value:
            continue
        addresses = [(d, a) for d, a in getaddresses([value]) if "@" in a]
        if not addresses:
            parsed.warn("malformed_address", f"The {name} address could not be parsed.")
            continue
        if len(addresses) > 1:
            parsed.warn("multiple_addresses", f"The {name} header lists several addresses; the first was used.")
        display, addr = addresses[0]
        if target == "from":
            parsed.from_address, parsed.from_display = addr.lower(), display or None
        else:
            parsed.reply_to_address = addr.lower()

    walker = _Walker(parsed, limits)
    walker.walk(msg)
    parsed.text_body = "\n".join(t.replace("\r\n", "\n") for t in walker.text_parts)
    parsed.html_text = "\n".join(walker.html_texts)
    raw_links = [Link(url=u) for u in _urls_in(parsed.text_body)] + walker.raw_links
    parsed.links = _dedupe_links(raw_links, parsed, limits)

    if input_format == "txt":
        hint_headers = msg.get_all("Attachment") or []
        _hints("\n".join(f"Attachment: {h}" for h in hint_headers) + "\n" + parsed.text_body, parsed, limits)
    return parsed
