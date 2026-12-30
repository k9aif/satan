"""The Documentation (/documentation): one page per tab, each its own file in webui/docs/, in one frame; the main page keeps
the tabs where you work."""
import html
from pathlib import Path

from fastapi.testclient import TestClient

from k9x_satan.app import DOC_PAGES, app

client = TestClient(app)
PAGES = ("domains", "architecture", "rules", "developer-guidelines", "review-reports", "readme")
DOCS = Path(__file__).resolve().parents[1] / "webui" / "docs"


def test_every_page_is_served_with_every_tab_and_its_own_marked():
    assert tuple(s for s, _, _ in DOC_PAGES) == PAGES
    for slug in PAGES:
        page = client.get(f"/documentation/{slug}")
        assert page.status_code == 200, slug
        for other in PAGES:
            assert f'href="/documentation/{other}"' in page.text, (slug, other)
        assert f'<a href="/documentation/{slug}" class="on" aria-current="page">' in page.text, slug
        assert not any(f"<!--{p}-->" in page.text for p in
                       ("MAIN_STYLE", "EXTRA_HEAD", "TITLE", "LEDE", "TABS", "PREVNEXT", "MOVED", "CONTENT")), slug   # all filled


def test_each_page_is_its_own_file():
    for slug in PAGES:
        assert (DOCS / f"{slug}.html").exists(), slug
    assert not (DOCS.parent / "docs.html").exists()


def test_documentation_starts_at_domains_and_an_unknown_page_is_not_found():
    first = client.get("/documentation", follow_redirects=False)
    assert first.status_code == 307 and first.headers["location"] == "/documentation/domains"
    assert client.get("/documentation/nothing-here").status_code == 404


def test_about_is_only_the_main_pages_tab_and_its_old_link_lands_there():
    old = client.get("/documentation/about", follow_redirects=False)
    assert old.status_code == 301 and old.headers["location"] == "/"
    assert 'href="/documentation/about"' not in client.get("/documentation/domains").text
    assert "K9X Satan: try to break a real-looking application" not in client.get("/documentation/architecture").text


def test_old_one_page_links_are_sent_to_their_page():
    page = client.get("/documentation/rules").text
    assert '"what-runs-where": "/documentation/architecture#what-runs-where"' in page
    assert '"about": "/"' in page
    assert '"domains": "/documentation/domains"' in page


def test_pages_have_a_theme_switch_back_to_top_and_previous_next():
    page = client.get("/documentation/architecture").text
    assert 'data-theme-set="dark"' in page and 'data-theme-set="light"' in page
    assert 'id="dx-up"' in page
    assert "← Previous" in page and "Next →" in page
    assert "← Previous" not in client.get("/documentation/domains").text
    assert "Next →" not in client.get("/documentation/readme").text


def test_about_on_the_main_page_links_to_the_documentation():
    main = client.get("/").text
    assert "K9X Satan: try to break a real-looking application" in main
    assert 'href="/documentation/architecture"' in main and 'href="/documentation/developer-guidelines"' in main


def test_the_main_page_has_the_working_tabs_and_a_documentation_tab():
    main = client.get("/").text
    for tab in ("'documentation'", "'setup'", "'attack'", "'rules'", "'results'"):
        assert f"showTab({tab}" in main, tab
    assert 'class="tab-doc-link" href="/documentation"' in main
    for moved in ('id="tab-architecture"', 'id="tab-domains"', 'id="tab-readme"'):
        assert moved not in main, moved


def test_about_starts_with_how_to_test_it_and_a_try_button():
    """A first visitor, a senior stakeholder included, sees first what to press: the left pane, then Fire."""
    for page in (client.get("/").text,):
        how = page.index('id="about-how-to-run"')
        assert how < page.index("What this does") < page.index("Behind this page runs")
        assert "Select Payload" in page[how:how + 1500] and "⚡ Fire" in page[how:how + 1500]
        assert 'href="/?try=1"' in page
    main = client.get("/").text
    assert "function tryOne()" in main and "has('try')" in main


def test_latest_review_box_shows_the_newest_review():
    """The box under the contents names REVIEWS' first entry and links to its reports, so a new review replaces it."""
    from k9x_satan.app import REVIEWS, review_href
    page = client.get("/documentation/domains").text
    box = page[page.index('id="dx-latest"'):page.index("</aside>")]
    iso, who, reports, _ = REVIEWS[0]
    assert html.escape(who) in box
    for _, name in reports:
        assert f'href="{review_href(name)}"' in box
    assert 'href="/reviews"' in box


def test_about_on_the_main_page_opens_with_the_latest_review():
    """The banner at the top of About is the same newest review as the Documentation's box."""
    from k9x_satan.app import REVIEWS, review_href
    page = client.get("/").text
    assert "<!--LATEST_REVIEW-->" not in page
    about = page[page.index('id="tab-documentation"'):]
    banner = about[about.index('id="about-latest"'):about.index('id="about-what-this-is"')]
    iso, who, reports, _ = REVIEWS[0]
    assert html.escape(who) in banner
    for _, name in reports:
        assert f'href="{review_href(name)}"' in banner
    assert 'href="/reviews"' in banner


def test_domains_lists_both_companies_by_name_in_the_left_pane():
    page = client.get("/documentation/domains").text
    assert "data-toc-sub" in page
    assert 'data-toc="ABC Bank Inc."' in page and 'data-toc="ABC Insurance Inc."' in page


def test_about_says_how_a_real_bank_differs_before_how_a_hacker_is_stopped():
    from pathlib import Path
    page = (Path(__file__).resolve().parent.parent / "webui" / "index.html").read_text(encoding="utf-8")
    start = page.index('id="about-real-bank"')
    section = page[start:page.index("How a hacker is stopped</div>", start)]
    assert "only for testing" in section and "use agents much less" in section and "letter" not in section.replace("letter-spacing", "") and "intent squad" in section and "never whether money moves" in section
