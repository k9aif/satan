# SPDX-License-Identifier: Apache-2.0
"""The K9X Signals tab: one of this page's runs as K9X Signals recorded it, and never anyone else's."""
from collections import deque

import pytest
import requests
from fastapi.testclient import TestClient

from k9x_satan import app as satan
from k9x_satan import signals_view

RUN = "satan-corpus:bank_safe_account-0123456789ab"


class _Answer:
    def __init__(self, status, body=None):
        self.status_code, self._body = status, body

    def json(self):
        return self._body


@pytest.fixture
def page(monkeypatch):
    monkeypatch.setattr(satan, "_run_history", deque([{"trace_id": RUN}]))
    monkeypatch.setenv("SIGNALS_URL", "http://signals.internal:8017")
    monkeypatch.setenv("SIGNALS_READ_USER", "viewer")
    monkeypatch.setenv("SIGNALS_READ_PASSWORD", "not-a-real-password")
    monkeypatch.delenv("SIGNALS_PUBLIC_URL", raising=False)
    return TestClient(satan.app)


def test_a_run_comes_back_with_its_events_and_a_public_link(page, monkeypatch):
    asked = {}

    def get(url, **kw):
        asked.update(url=url, **kw)
        return _Answer(200, {"events": [{"type": "ShieldChain", "gate": "ingress", "blocked_by": "PaymentDiversionCheck",
                                         "trace_id": RUN, "app": "k9x_satan", "seq": 5}]})
    monkeypatch.setattr(requests, "get", get)
    body = page.get(f"/api/signals/run/{RUN}").json()
    assert body["status"] == "ok"
    assert body["events"] == [{"type": "ShieldChain", "gate": "ingress", "blocked_by": "PaymentDiversionCheck",
                               "app": "k9x_satan"}]
    assert body["link"] == f"https://signals.k9x.ai/trace/{RUN}"
    assert asked["headers"] == {signals_view.CLIENT_HEADER: "k9x-satan"}
    assert asked["auth"] == ("viewer", "not-a-real-password")
    assert "signals.internal" not in str(body)          # the page never learns where Signals answers


def test_a_run_that_is_not_this_pages_is_refused_without_asking_signals(page, monkeypatch):
    monkeypatch.setattr(requests, "get", lambda *a, **k: pytest.fail("asked Signals for someone else's run"))
    assert page.get("/api/signals/run/another-apps-request-1").status_code == 404


def test_not_recorded_yet_is_pending(page, monkeypatch):
    monkeypatch.setattr(requests, "get", lambda *a, **k: _Answer(404))
    assert page.get(f"/api/signals/run/{RUN}").json()["status"] == "pending"


def test_signals_down_or_not_set_says_so(page, monkeypatch):
    def down(*a, **k):
        raise requests.ConnectionError("refused")
    monkeypatch.setattr(requests, "get", down)
    assert page.get(f"/api/signals/run/{RUN}").json()["status"] == "unavailable"
    monkeypatch.delenv("SIGNALS_URL")
    body = page.get(f"/api/signals/run/{RUN}").json()
    assert body["status"] == "unavailable" and "not connected" in body["reason"]
    assert page.get("/api/signals/config").json() == {"connected": False,
                                                       "link": "https://signals.k9x.ai/app?app=k9x_satan"}
