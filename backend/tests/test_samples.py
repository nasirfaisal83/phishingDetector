"""Every sample file must produce exactly the documented result, through the shared analyzer and the CLI."""

import json

import pytest

from app import cli
from app.scanner.analyze import analyze

from .conftest import SAMPLES

EXPECTED = {k: v for k, v in json.loads((SAMPLES / "expected.json").read_text()).items() if not k.startswith("_")}


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_sample_matches_expected(name):
    expected = EXPECTED[name]
    result = analyze((SAMPLES / name).read_bytes(), name)
    assert result.score == expected["score"]
    assert result.verdict == expected["verdict"]
    assert sorted(f.id for f in result.findings) == sorted(expected["rules"])


def test_cli_json_matches_analyzer(capsys):
    assert cli.main([str(SAMPLES / "high-risk.txt"), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["score"] == 70
    assert payload["verdict"] == "likely_phishing"
    assert payload["history_saved"] is False
    assert [f["id"] for f in payload["findings"]] == ["SENDER_LOOKALIKE", "LINK_IP", "URGENCY", "CREDENTIALS"]


def test_cli_text_output_and_exit_code(capsys):
    assert cli.main([str(SAMPLES / "neutral.txt")]) == 0
    out = capsys.readouterr().out
    assert "LOW RISK" in out and "score 0/100" in out
    assert "History: not recorded" in out


def test_cli_missing_file_is_input_error(capsys, tmp_path):
    assert cli.main([str(tmp_path / "nope.txt")]) == 2
    assert "file_not_found" in capsys.readouterr().err


def test_cli_unsupported_format_is_input_error(capsys, tmp_path):
    path = tmp_path / "mail.html"
    path.write_text("<p>hi</p>")
    assert cli.main([str(path)]) == 2
    assert "unsupported_format" in capsys.readouterr().err


def test_cli_oversize_is_input_error(capsys, tmp_path, monkeypatch):
    monkeypatch.setenv("MAX_UPLOAD_BYTES", "1024")
    path = tmp_path / "big.txt"
    path.write_text("a" * 5000)
    assert cli.main([str(path)]) == 2
    assert "file_too_large" in capsys.readouterr().err


def test_cli_unexpected_failure_exit_1(capsys, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("secret detail")

    monkeypatch.setattr(cli, "analyze", boom)
    assert cli.main([str(SAMPLES / "neutral.txt")]) == 1
    err = capsys.readouterr().err
    assert "RuntimeError" in err and "secret detail" not in err


def test_cli_reads_stdin_with_name_hint(capsys, monkeypatch):
    import io

    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO((SAMPLES / "html-mismatch.eml").read_bytes())))
    assert cli.main(["-", "--name", "mail.eml", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["score"] == 60


def test_cli_explains_verified_safe(capsys, monkeypatch):
    monkeypatch.setenv("DKIM_TEST_KEYS_FILE", str(SAMPLES / "dkim-test-keys.json"))
    assert cli.main([str(SAMPLES / "verified.eml")]) == 0
    out = capsys.readouterr().out
    assert "VERIFIED SAFE" in out
    assert "Why it is verified safe:" in out
    assert "Sender authentication: verified" in out


def test_cli_no_auth_flag_skips_verification(capsys, monkeypatch):
    monkeypatch.setenv("DKIM_TEST_KEYS_FILE", str(SAMPLES / "dkim-test-keys.json"))
    assert cli.main([str(SAMPLES / "verified.eml"), "--no-auth", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdict"] == "low_risk"
    assert payload["authentication"]["status"] == "disabled"
