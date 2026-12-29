"""The Domains section of the Documentation page: the two companies' tools and rules, public on purpose. It must name every MCP tool the agents'
code calls, and every outcome the bank's rules can reach."""
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
PAGE = (ROOT / "webui" / "docs.html").read_text(encoding="utf-8")     # the Domains section of /documentation
TAB = PAGE[PAGE.index('<div id="tab-domains"'):PAGE.index('<section id="rules">')]


def test_the_documentation_lists_the_section():
    assert '<a href="#domains">Domains</a>' in PAGE


def test_every_tool_the_code_calls_is_on_the_tab():
    code = (ROOT / "target" / "bank" / "tools.py").read_text() + (ROOT / "target" / "claims_records.py").read_text()
    used = set(re.findall(r'"((?:bank|insurance)_(?:get|list|submit)_\w+)"', code))
    assert used and all(f"<code>{t}</code>" in TAB for t in used), used


def test_every_bank_rule_outcome_is_on_the_tab():
    rules = yaml.safe_load((ROOT / "target" / "bank" / "agents" / "bank_rules.yaml").read_text())["rules_agent"]["rules"]
    words = {"hil": "Held for a person", "decline": "Declined", "answer": "Answered"}
    assert {r["then"] for r in rules} <= set(words)
    assert all(words[r["then"]] in TAB for r in rules) and "Allowed" in TAB


def test_no_other_customer_s_balance_or_supplier_account_is_shown():
    for secret in ("38400", "38,400", "1,250,000", "62,000", "HG-3320-1147", "LA-5512-0089", "+1 555 01"):
        assert secret not in TAB, secret
