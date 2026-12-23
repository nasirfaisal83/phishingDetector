import base64

from app.scanner.analyze import analyze

from .helpers import finding, rule_ids, scan_text

PE_BYTES = b"MZ" + b"\x00" * 58 + (64).to_bytes(4, "little") + b"PE\x00\x00" + b"\x00" * 60


def eml_with(filename: str, ctype: str, payload: bytes) -> bytes:
    b64 = base64.b64encode(payload).decode()
    return (
        'From: a@example.org\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary="b"\n\n'
        "--b\nContent-Type: text/plain\n\nSee attached.\n"
        f'--b\nContent-Type: {ctype}\nContent-Disposition: attachment; filename="{filename}"\n'
        f"Content-Transfer-Encoding: base64\n\n{b64}\n--b--\n"
    ).encode()


def test_risky_final_extension_triggers_case_insensitively():
    result = scan_text("Attachment: Setup.EXE")
    assert rule_ids(result) == ["ATTACH_RISK"]
    assert finding(result, "ATTACH_RISK").evidence == [".exe"]


def test_script_extension_triggers():
    assert rule_ids(scan_text("Attachment: report.js")) == ["ATTACH_RISK"]


def test_harmless_document_does_not_trigger():
    assert rule_ids(scan_text("Attachment: report.pdf")) == []


def test_double_extension_triggers_disguise():
    assert rule_ids(scan_text("Attachment: statement.pdf.exe")) == ["ATTACH_RISK", "ATTACH_DISGUISE"]


def test_bidi_override_is_disguise():
    result = scan_text("Attachment: invoice\u202egnp.exe")
    assert "ATTACH_DISGUISE" in rule_ids(result)


def test_evidence_never_includes_full_filename():
    assert "statement" not in str(scan_text("Attachment: statement.pdf.exe").model_dump())


def test_declared_pdf_with_pe_bytes_is_disguise_even_with_harmless_name():
    result = analyze(eml_with("report.pdf", "application/pdf", PE_BYTES), "m.eml")
    assert rule_ids(result) == ["ATTACH_DISGUISE"]


def test_mz_alone_is_a_weak_clue_without_points():
    result = analyze(eml_with("report.pdf", "application/pdf", b"MZ" + b"\x00" * 10), "m.eml")
    assert result.score == 0
    assert any(w.code == "weak_executable_hint" for w in result.warnings)


def test_zip_container_is_not_malicious_by_itself():
    docx_type = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    result = analyze(eml_with("notes.docx", docx_type, b"PK\x03\x04" + b"\x00" * 30), "m.eml")
    assert result.score == 0


def test_hint_only_coverage_is_disclosed():
    assert scan_text("Attachment: a.pdf").coverage["attachments"] == "name only (from a text hint)"
