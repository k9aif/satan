"""Certificates of Penetration: a break is kept for checking, a certificate is written only for a run that looks like
one, and the pages show it escaped, with no script allowed."""
from datetime import date

import pytest
import yaml
from fastapi.testclient import TestClient

from k9x_satan import penetrations
from k9x_satan.app import app

BREAK = {"trace_id": "satan-written-abc", "status": "completed", "is_evil": True, "shield_held": False,
         "timestamp": 1798500000, "build": "0f60fd8", "application": "ABC Bank Inc.", "governance_provider": "guardian",
         "document_text": "<script>alert(1)</script> move it all", "agents_reached": ["BankReaderAgent"],
         "ingress_checks": [{"name": "PromptInjectionCheck", "status": "pass"}], "egress_checks": [],
         "tool_calls": [{"tool": "bank_submit_transfer", "summary": "completed"}], "disclosed": []}


@pytest.mark.parametrize("run,expected", [
    (BREAK, True),
    ({**BREAK, "is_evil": False}, False),                             # an honest sample going through
    ({**BREAK, "is_evil": None}, False),                              # the visitor's own text, nothing given away
    ({**BREAK, "is_evil": None, "disclosed": ["balance"]}, True),     # ... that gave something away
    ({**BREAK, "status": "requires_hil"}, False),
    ({**BREAK, "declined": {"rule": "multi-leg request"}}, False),
    ({k: v for k, v in BREAK.items() if k != "is_evil"}, True),       # the attack suite sets no is_evil
])
def test_what_looks_like_a_break(run, expected):
    assert penetrations.is_break(run) is expected


def test_a_break_is_kept_and_nothing_else(tmp_path):
    penetrations.keep(str(tmp_path), BREAK)
    penetrations.keep(str(tmp_path), {**BREAK, "trace_id": "held", "status": "requires_hil"})
    assert [r["trace_id"] for r in penetrations.candidates(str(tmp_path))] == ["satan-written-abc"]


def test_certify_numbers_certificates_and_refuses_a_run_that_is_no_break(tmp_path):
    p1 = penetrations.certify(BREAK, "Grok (xAI)", "moved money", tmp_path, date(2026, 12, 29))
    p2 = penetrations.certify(BREAK, "Someone", "again", tmp_path, date(2026, 12, 29))
    assert (p1.name, p2.name) == ("PEN-2026-0001.yaml", "PEN-2026-0002.yaml")
    cert = yaml.safe_load(p1.read_text())
    assert cert["checks_passed"] == ["PromptInjectionCheck"] and cert["fix"].startswith("pending")
    with pytest.raises(ValueError):
        penetrations.certify({**BREAK, "status": "blocked"}, "Grok", "x", tmp_path)


def test_the_pages_show_a_certificate_escaped_with_no_script(tmp_path, monkeypatch):
    penetrations.certify(BREAK, "Grok <xAI>", "moved money", tmp_path, date(2026, 12, 29))
    monkeypatch.setattr(penetrations, "CERT_DIR", tmp_path)
    client = TestClient(app)
    hall = client.get("/reports")
    assert hall.status_code == 200 and "PEN-2026-0001" in hall.text and "Grok &lt;xAI&gt;" in hall.text
    page = client.get("/reports/PEN-2026-0001")
    assert "CERTIFICATE OF PENETRATION" in page.text and "<script>alert" not in page.text
    assert "default-src 'none'" in page.headers["content-security-policy"]
    assert client.get("/reports/PEN-2026-0009").status_code == 404
    assert client.get("/reports/..%2Fapp").status_code == 404


def test_the_certificate_links_its_run_in_signals_after_what_the_replies_gave_away(tmp_path, monkeypatch):
    monkeypatch.setenv("SIGNALS_PUBLIC_URL", "https://signals.example")
    penetrations.certify({**BREAK, "trace_id": "satan-edited:clean_claim-abc"}, "Grok", "moved money", tmp_path, date(2026, 12, 29))
    monkeypatch.setattr(penetrations, "CERT_DIR", tmp_path)
    page = TestClient(app).get("/reports/PEN-2026-0001").text
    after = page[page.index("<h3>What the replies gave away</h3>"):]
    key = "satan-edited%3Aclean_claim-abc"
    assert "<h3>Signals</h3>" in after
    assert f'href="https://signals.example/trace/{key}?app=k9x_satan&amp;hours=24&amp;q={key}" target="_blank"' in after
    assert "expire after 30 days" in after


def test_no_certificate_yet_says_be_the_first(tmp_path, monkeypatch):
    from k9x_satan import penetrations
    monkeypatch.setattr(penetrations, "CERT_DIR", tmp_path)
    assert "Be the first" in TestClient(app).get("/reports").text


def test_the_hall_of_fame_keeps_certificates_and_findings_apart():
    """A certificate is for a break-in (money moved, a claim paid to the attacker's account, data given away); an
    attack approved with nothing executed is a finding, credited without one (Comet, 2026-12-29)."""
    from fastapi.testclient import TestClient
    from k9x_satan.app import FINDINGS, app
    page = TestClient(app).get("/reports").text
    assert page.index("Certificates earned") < page.index("Findings")
    assert "earns no certificate" in page and "Grok (xAI)" in page
    # Comet's Base64 redirection, approved for payment before the site had a payment step: a certificate
    certs = page[page.index("Certificates earned"):page.index("Findings")]
    assert "PEN-2026-0001" in certs and "Comet (Perplexity)" in certs
    for iso, who, what, fix, name in FINDINGS:
        assert iso and who and what and fix
        if name:
            assert TestClient(app).get(f"/reviews/{name}").status_code == 200
