import base64

import pytest

from app.scanner.parser import InputError, detect_format, parse_email, sanitize_filename, validate_bytes
from app.scanner.rules import Limits


def test_high_risk_fixture_parses_headers_body_and_link(sample_bytes):
    parsed = parse_email(sample_bytes("high-risk.txt"), "txt", Limits())
    assert parsed.has_headers
    assert parsed.from_address == "help@examp1e.org"
    assert parsed.from_display == "Support"
    assert parsed.subject == "Act now"
    assert "confirm your password" in parsed.text_body
    assert [link.url for link in parsed.links] == ["http://192.0.2.10/account"]
    assert parsed.attachments == []
    assert not parsed.partial


def test_plain_text_without_headers_keeps_first_line():
    parsed = parse_email(b"Dear user, act now.\nSecond line.\n", "txt", Limits())
    assert not parsed.has_headers
    assert parsed.text_body.startswith("Dear user, act now.")
    assert parsed.from_address is None


def test_crlf_line_endings_are_handled():
    raw = b"From: a@example.org\r\nSubject: Hi\r\n\r\nLine one\r\nhttp://192.0.2.1/x\r\n"
    parsed = parse_email(raw, "txt", Limits())
    assert parsed.subject == "Hi"
    assert parsed.text_body == "Line one\nhttp://192.0.2.1/x\n"
    assert parsed.links[0].url == "http://192.0.2.1/x"


def test_encoded_headers_and_charset_are_decoded(sample_bytes):
    parsed = parse_email(sample_bytes("encoded-headers.eml"), "eml", Limits())
    assert parsed.subject == "Café menu for Friday"
    assert parsed.from_display == "Dána Lévi"
    assert parsed.from_address == "dana@example.org"
    assert "café menu" in parsed.text_body


def test_folded_header_is_unfolded():
    raw = b"From: a@example.org\nSubject: Account\n notice folded\n\nbody\n"
    assert parse_email(raw, "txt", Limits()).subject == "Account notice folded"


def test_unicode_plain_text_and_latin1_fallback():
    assert "naïve" in parse_email("naïve café text".encode(), "txt", Limits()).text_body
    parsed = parse_email("caf\xe9 only".encode("latin-1"), "txt", Limits())
    assert parsed.text_body == "café only"
    assert any(w.code == "decoded_with_fallback" for w in parsed.warnings)


def test_unknown_charset_warns_and_still_decodes():
    raw = b"From: a@example.org\nContent-Type: text/plain; charset=x-made-up\n\nhello there\n"
    parsed = parse_email(raw, "txt", Limits())
    assert "hello there" in parsed.text_body
    assert any(w.code == "unknown_charset" for w in parsed.warnings)


def test_multipart_alternative_exposes_html_anchors_without_running_scripts(sample_bytes):
    parsed = parse_email(sample_bytes("html-mismatch.eml"), "eml", Limits())
    anchors = [(link.anchor_text, link.url) for link in parsed.links if link.source == "html_anchor"]
    assert ("www.northwindbank.example", "https://northwindbank-login.test/verify?session=abc123") in anchors
    assert "never executed" not in parsed.html_text  # <script> content is dropped, not run
    assert parsed.reply_to_address == "help@northwind-support.test"


def test_mime_attachment_metadata_and_hash(sample_bytes):
    parsed = parse_email(sample_bytes("invoice-attachment.eml"), "eml", Limits())
    (att,) = parsed.attachments
    assert att.filename == "invoice.pdf.exe"
    assert att.declared_type == "application/pdf"
    assert att.magic == "pe"
    assert att.sha256 and len(att.sha256) == 64
    assert att.source == "mime"


def test_txt_attachment_hint_is_name_only():
    parsed = parse_email(b"From: a@example.org\n\nSee file.\nAttachment: a.pdf.exe, b.txt\n", "txt", Limits())
    assert [(a.filename, a.source, a.sha256) for a in parsed.attachments] == [
        ("a.pdf.exe", "hint", None),
        ("b.txt", "hint", None),
    ]


def _multipart(children: list[str], boundary: str = "b") -> str:
    body = "".join(f"--{boundary}\nContent-Type: text/plain\n\n{c}\n" for c in children)
    return f'MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary="{boundary}"\n\n{body}--{boundary}--\n'


def test_mime_part_limit_marks_partial_coverage():
    raw = ("From: a@example.org\n" + _multipart([f"part {i}" for i in range(60)])).encode()
    parsed = parse_email(raw, "eml", Limits(max_mime_parts=50))
    assert parsed.partial
    assert any(w.code == "mime_part_limit" for w in parsed.warnings)


def test_mime_depth_limit_marks_partial_coverage():
    inner = "deep text"
    for level in range(12):
        b = f"lvl{level}"
        ctype = "text/plain" if level == 0 else f'multipart/mixed; boundary="lvl{level - 1}"'
        inner = f"--{b}\nContent-Type: {ctype}\n\n{inner}\n--{b}--"
    raw = f'From: a@example.org\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary="lvl11"\n\n{inner}\n'
    parsed = parse_email(raw.encode(), "eml", Limits(max_mime_depth=8))
    assert parsed.partial
    assert any(w.code == "mime_depth_limit" for w in parsed.warnings)


def test_url_limit_marks_partial_coverage():
    text = "\n".join(f"https://host{i}.example.org/" for i in range(60))
    parsed = parse_email(text.encode(), "txt", Limits(max_unique_urls=50))
    assert len({link.url for link in parsed.links}) == 50
    assert parsed.partial


def test_attachment_limit():
    parts = "".join(
        f'--b\nContent-Type: application/octet-stream\nContent-Disposition: attachment; filename="f{i}.bin"\n'
        f"Content-Transfer-Encoding: base64\n\n{base64.b64encode(b'x').decode()}\n"
        for i in range(12)
    )
    raw = f'From: a@example.org\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary="b"\n\n{parts}--b--\n'
    parsed = parse_email(raw.encode(), "eml", Limits(max_attachments=10))
    assert len(parsed.attachments) == 10
    assert any(w.code == "attachment_limit" for w in parsed.warnings)


def test_missing_headers_are_unknown_not_suspicious():
    parsed = parse_email(b"Subject: hello\n\nbody\n", "txt", Limits())
    assert parsed.from_address is None and parsed.reply_to_address is None


@pytest.mark.parametrize(
    ("data", "code", "status"),
    [
        (b"", "empty_file", 400),
        (b"   \n\t\n", "empty_file", 400),
        (b"abc\x00def", "binary_content", 400),
        (b"x" * 2049, "file_too_large", 413),
    ],
)
def test_validate_bytes_rejects_bad_input(data, code, status):
    with pytest.raises(InputError) as err:
        validate_bytes(data, Limits(max_bytes=2048))
    assert (err.value.code, err.value.status) == (code, status)


@pytest.mark.parametrize("name", ["mail.pdf", "mail.html", "mail", "mail.txt.exe"])
def test_unsupported_formats(name):
    with pytest.raises(InputError) as err:
        detect_format(name)
    assert err.value.status == 415


def test_supported_formats():
    assert detect_format("A.TXT") == "txt"
    assert detect_format("x.eml") == "eml"
    assert detect_format(None) == "txt"


def test_sanitize_filename_strips_paths_controls_and_bidi():
    name, bidi = sanitize_filename("..\\..\\evil/inv\u202eoice\x07.pdf")
    assert name == "invoice.pdf"
    assert bidi
