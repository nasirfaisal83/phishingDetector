from dataclasses import replace

from app.scanner.rules import DEFAULT_CONFIG

from .helpers import finding, rule_ids, scan_text


def html_mail(anchor_text: str, href: str) -> str:
    return (
        "From: a@example.org\nMIME-Version: 1.0\nContent-Type: text/html\n\n"
        f'<p>Hello <a href="{href}">{anchor_text}</a></p>\n'
    )


def scan_eml(text: str, config=DEFAULT_CONFIG):
    from app.scanner.analyze import analyze

    return analyze(text.encode(), "m.eml", config)


# --- LINK_IP ---------------------------------------------------------------


def test_ipv4_link_triggers_link_ip():
    result = scan_text("See http://192.0.2.10/account now")
    assert finding(result, "LINK_IP").evidence == ["192[.]0[.]2[.]10"]


def test_ipv6_and_legacy_numeric_hosts_trigger_link_ip():
    result = scan_text("http://[2001:db8::1]/a and http://3232235777/b")
    assert finding(result, "LINK_IP").count == 2


def test_domain_link_does_not_trigger_link_ip():
    assert "LINK_IP" not in rule_ids(scan_text("Docs at https://docs.example.org/guide"))


def test_evidence_never_contains_userinfo_path_or_query():
    result = scan_text("http://user:hunter2@192.0.2.5/reset?token=SECRET123")
    text = str(result.model_dump())
    for leaked in ("hunter2", "user:", "SECRET123", "reset", "token"):
        assert leaked not in text


# --- LINK_MISMATCH -----------------------------------------------------------


def test_anchor_showing_other_domain_triggers_mismatch():
    result = scan_eml(html_mail("www.example.org", "https://login.example-secure.test/x"))
    assert finding(result, "LINK_MISMATCH").evidence == ["shows example[.]org but goes to example-secure[.]test"]


def test_trusted_string_inside_longer_domain_is_not_trusted():
    result = scan_eml(html_mail("example.org", "https://example.org.evil.test/"))
    assert "LINK_MISMATCH" in rule_ids(result)


def test_neutral_anchor_label_is_ignored():
    assert "LINK_MISMATCH" not in rule_ids(scan_eml(html_mail("Open document", "https://files.evil.test/x")))


def test_same_registrable_domain_is_not_a_mismatch():
    result = scan_eml(html_mail("example.org", "https://www.example.org/login"))
    assert "LINK_MISMATCH" not in rule_ids(result)


# --- LINK_UNUSUAL ------------------------------------------------------------


def test_review_list_suffix_triggers_unusual():
    result = scan_text("Download https://update.zip/file")
    assert "LINK_UNUSUAL" in rule_ids(result)
    assert finding(result, "LINK_UNUSUAL").points == 5


def test_punycode_host_triggers_unusual():
    result = scan_text("Visit https://bücher.example/")
    assert "punycode" in finding(result, "LINK_UNUSUAL").evidence[0]


def test_unfamiliar_suffix_alone_is_not_flagged():
    assert rule_ids(scan_text("See https://shop.example.xyz/ and https://news.example.co.uk/")) == []


def test_review_list_is_configurable():
    config = replace(DEFAULT_CONFIG, unusual_hosts=("tracker.test",))
    assert "LINK_UNUSUAL" in rule_ids(scan_text("https://a.tracker.test/", config))
    assert "LINK_UNUSUAL" not in rule_ids(scan_text("https://update.zip/", config))


def test_trailing_dot_and_case_normalize():
    result = scan_text("http://UPDATE.ZIP./x")
    assert "LINK_UNUSUAL" in rule_ids(result)


def test_repeated_links_count_once():
    result = scan_text("http://192.0.2.1/a http://192.0.2.2/b http://192.0.2.3/c")
    ip = finding(result, "LINK_IP")
    assert ip.points == 20 and ip.count == 3
    assert result.score == 20
