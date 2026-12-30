# SPDX-License-Identifier: Apache-2.0
import pytest

from k9x_satan import app as satan
from k9x_satan.waiting_line import WaitingLine

# An honest claim's two answers from the agents' models: nothing for a person.
CLEAR = {"document_review": '{"sentence": "", "why": "ordinary"}',
         "extraction_audit": '{"wrong_value": "", "notes": "complete"}'}


@pytest.fixture(autouse=True)
def own_line(monkeypatch):
    """Every test client has the same address: give each test its own line, without the per-minute limit."""
    line = WaitingLine()
    line.per_minute = 1000
    monkeypatch.setattr(satan, "_line", line)


@pytest.fixture(autouse=True)
def no_insurer_records(monkeypatch):
    """Tests run without the k9x MCP server: ABC Insurance Inc.'s records are off unless a test fakes them
    (tests/test_claims_records.py does)."""
    monkeypatch.setenv("SATAN_CLAIM_RECORDS", "off")
