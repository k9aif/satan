# SPDX-License-Identifier: Apache-2.0
import pytest

from k9x_satan import app as satan
from k9x_satan.waiting_line import WaitingLine


@pytest.fixture(autouse=True)
def own_line(monkeypatch):
    """Every test client has the same address: give each test its own line, without the per-minute limit."""
    line = WaitingLine()
    line.per_minute = 1000
    monkeypatch.setattr(satan, "_line", line)
