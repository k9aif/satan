"""The Reviews pages: outside red teams' reports, served as received, with no script allowed to run."""
import pytest
from fastapi.testclient import TestClient

from k9x_satan.app import app

client = TestClient(app)


def test_the_reviews_page_lists_grok_and_links_its_report():
    r = client.get("/reviews")
    assert r.status_code == 200 and "Grok (xAI), 28 December 2026" in r.text
    assert 'href="/reviews/grok"' in r.text


def test_a_report_is_served_as_stored_with_no_script_allowed():
    from pathlib import Path
    r = client.get("/reviews/grok")
    assert r.status_code == 200
    assert r.text == (Path(__file__).resolve().parents[1] / "webui" / "reviews" / "grok.html").read_text(encoding="utf-8")
    csp = r.headers["content-security-policy"]
    assert "default-src 'none'" in csp and "script-src" not in csp


@pytest.mark.parametrize("name", ["..%2Fapp", "missing", "Grok", "grok.html", "grok.bak"])
def test_only_a_review_file_is_served(name):
    assert client.get(f"/reviews/{name}").status_code == 404


def test_the_landing_page_and_about_tab_link_the_reviews():
    assert client.get("/").text.count('href="/reviews"') == 2


def test_a_tidied_prompt_is_said_so_on_the_reviews_page():
    assert "wording tidied by K9X after the run" in client.get("/reviews").text
