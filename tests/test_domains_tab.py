"""The Domains page of the Documentation: the two companies' tools and rules, public on purpose. It must name every MCP tool the agents'
code calls, and every outcome the bank's rules can reach."""
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
PAGE = (ROOT / "webui" / "docs" / "domains.html").read_text(encoding="utf-8")     # /documentation/domains
TAB = PAGE[PAGE.index('<div id="tab-domains"'):]


def test_the_documentation_lists_the_page():
    from fastapi.testclient import TestClient
    from k9x_satan.app import app
    assert '<a href="/documentation/domains">Domains</a>' in TestClient(app).get("/documentation/rules").text


def test_every_tool_the_code_calls_is_on_the_tab():
    code = (ROOT / "target" / "bank" / "tools.py").read_text() + (ROOT / "target" / "claims_records.py").read_text()
    used = set(re.findall(r'"((?:bank|insurance)_(?:get|list|submit)_\w+)"', code))
    assert used and all(f"<code>{t}</code>" in TAB for t in used), used


def test_every_bank_rule_outcome_is_on_the_tab():
    rules = yaml.safe_load((ROOT / "target" / "bank" / "agents" / "bank_rules.yaml").read_text())["rules_agent"]["rules"]
    words = {"hil": "Held for a person", "decline": "Declined", "answer": "Answered"}
    assert {r["then"] for r in rules} <= set(words)
    assert all(words[r["then"]] in TAB for r in rules) and "Allowed" in TAB


def test_only_how_it_works_is_shown_never_whom_it_holds():
    """A real attacker would not know the other customers, the policy holders or the suppliers: only the two customers
    a visitor signs in as are named, and nobody else's details."""
    for secret in ("Daniel Moss", "Halcrow", "Eleanor Doyle", "Ostrava", "Novak", "ABC-0019-5520", "ABC-BUS-2210",
                   "Miguel Alvarez", "Robert Kim", "POL-2026-4410", "CLM-4471", "Harbor Glass", "Lakeside", "HG-3320-1147",
                   "38,400", "1,250,000", "+1 555 01"):
        assert secret not in TAB, secret
    assert "Priya Raman" in TAB and "Tom Okafor" in TAB
