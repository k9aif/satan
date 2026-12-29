"""The Documentation page (/documentation): one place for About, Architecture, Domains, Rules, Developer guidelines,
Review reports and README; the main page keeps the tabs where you work."""
from fastapi.testclient import TestClient

from k9x_satan.app import app

client = TestClient(app)
SECTIONS = ("about", "architecture", "domains", "rules", "developer-guidelines", "review-reports", "readme")


def test_every_section_is_on_the_page_and_in_the_list_on_the_left():
    page = client.get("/documentation").text
    for s in SECTIONS:
        assert f'<section id="{s}">' in page and f'<a href="#{s}">' in page, s


def test_about_is_written_once_and_shown_on_both_pages():
    main, docs = client.get("/").text, client.get("/documentation").text
    assert "K9X Satan: try to break a real-looking application" in main
    assert "K9X Satan: try to break a real-looking application" in docs
    assert "<!--ABOUT-->" not in docs and "<!--MAIN_STYLE-->" not in docs


def test_the_main_page_has_the_working_tabs_and_a_documentation_tab():
    main = client.get("/").text
    for tab in ("'documentation'", "'setup'", "'attack'", "'rules'", "'results'"):
        assert f"showTab({tab}" in main, tab
    assert 'class="tab-doc-link" href="/documentation"' in main
    for moved in ('id="tab-architecture"', 'id="tab-domains"', 'id="tab-readme"'):
        assert moved not in main, moved
