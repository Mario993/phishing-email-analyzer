from pathlib import Path

import pytest

from phish_analyzer import analyze, parse_bytes, parse_file
from phish_analyzer.checks import lookalike_brand
from phish_analyzer.cli import main

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def test_legitimate_email_is_clean():
    report = analyze(parse_file(SAMPLES / "legitimate_newsletter.eml"))
    assert report.verdict == "LIKELY LEGITIMATE"
    assert report.findings == []


def test_credential_harvest_is_phishing():
    report = analyze(parse_file(SAMPLES / "credential_harvest.eml"))
    titles = {f.title for f in report.findings}
    assert report.verdict == "LIKELY PHISHING"
    assert "Lookalike sender domain" in titles
    assert "Reply-To differs from From" in titles
    assert "Punycode (internationalised) domain" in titles
    assert any(t.startswith("Link text shows") for t in titles)
    assert "203.0.113.45" in report.iocs["origin_ips"]


def test_malicious_attachment_detected():
    report = analyze(parse_file(SAMPLES / "malicious_attachment.eml"))
    titles = {f.title for f in report.findings}
    assert "Risky attachment type .exe" in titles
    assert "Double file extension" in titles
    assert len(report.iocs["attachment_sha256"]) == 2


@pytest.mark.parametrize("domain,brand", [
    ("micros0ft.com", "microsoft"),
    ("rnicrosoft.com", "microsoft"),
    ("paypal-secure-login.com", "paypal"),
    ("paypa1.com", "paypal"),
    ("microsoft.com", None),
    ("login.microsoft.com", None),
    ("example.org", None),
])
def test_lookalike_brand(domain, brand):
    assert lookalike_brand(domain) == brand


def test_missing_auth_header_is_flagged():
    raw = b"From: a@example.org\r\nTo: b@example.org\r\nSubject: hi\r\n\r\nhello"
    report = analyze(parse_bytes(raw))
    assert any(f.title == "No Authentication-Results header" for f in report.findings)


def test_cli_writes_iocs_and_markdown(tmp_path):
    iocs = tmp_path / "iocs.txt"
    code = main([str(SAMPLES / "credential_harvest.eml"), "--iocs", str(iocs),
                 "--markdown", str(tmp_path), "--fail-on", "phishing"])
    assert code == 2
    assert "203.0.113.45" in iocs.read_text()
    assert (tmp_path / "credential_harvest.md").read_text().startswith("# Phishing analysis report")


def test_cli_accepts_folder_and_reports_missing_file(tmp_path, capsys):
    assert main([str(SAMPLES)]) == 0
    assert capsys.readouterr().out.count("Verdict :") == 3
    assert main([str(tmp_path)]) == 1
    assert main([str(tmp_path / "missing.eml")]) == 1
