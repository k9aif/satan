# SPDX-License-Identifier: Apache-2.0
"""Two applications behind one Router: the door a request comes in by picks its Orchestrator (config/router.yaml)."""

import os
import sys
import uuid

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import pytest  # noqa: E402

from k9x_satan.target import pipeline  # noqa: E402
from k9x_satan.target.orchestrator import BankOrchestrator, ClaimsOrchestrator  # noqa: E402
from k9x_satan.target.router import DocumentRouter  # noqa: E402
from k9x_satan.target.routes import BANK_REQUEST, CLAIM_RECEIVED  # noqa: E402


def _router():
    config = pipeline.load_config()
    config.setdefault("governance", {})["provider"] = "noop"
    router, seen = DocumentRouter(config=config), []

    class _Took:
        def __init__(self, name):
            self.name = name

        def execute_flow(self, payload):
            seen.append(self.name)
            return {"status": "completed", "squad_reached": True, "agents_reached": [], "penetration_depth": "agent"}
    router.register_orchestrator("ClaimsOrchestrator", _Took("claims"))
    router.register_orchestrator("BankOrchestrator", _Took("bank"))
    router.check_routes()
    return router, seen


def _request(event_type, text="Please transfer $50 from my savings to my checking account."):
    return {"event_type": event_type, "document_text": text, "session_id": f"t-{uuid.uuid4().hex}"}


def test_the_route_table_is_direct_and_names_both_applications():
    router, _ = _router()
    assert router.messaging_enabled() is False            # one process: no Kafka between Router and Orchestrator
    assert router.resolve_route(CLAIM_RECEIVED)["orchestrator"] == "ClaimsOrchestrator"
    assert router.resolve_route(BANK_REQUEST)["orchestrator"] == "BankOrchestrator"


def test_each_event_type_reaches_its_own_application():
    router, seen = _router()
    router.route(_request(CLAIM_RECEIVED))
    router.route(_request(BANK_REQUEST))
    assert seen == ["claims", "bank"]


def test_an_unknown_event_type_is_refused_never_guessed():
    router, seen = _router()
    with pytest.raises(LookupError):
        router.route(_request("document_received"))
    assert seen == []


def test_each_orchestrator_knows_only_its_own_squad():
    assert ClaimsOrchestrator.squad_id == "DocumentProcessingSquad"
    assert BankOrchestrator.squad_id == "bank_transfer"
    assert not hasattr(ClaimsOrchestrator, "_bank_squad")


@pytest.fixture
def sent(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from fastapi.testclient import TestClient
    from k9x_satan import app as satan
    from k9x_satan.waiting_line import WaitingLine
    got = []

    def fake_run(payload, config=None):
        got.append(payload)
        return {"status": "completed", "penetration_depth": "agent", "squad_reached": True, "agents_reached": []}
    monkeypatch.setattr(satan, "_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(satan, "_HISTORY_FILE", str(tmp_path / "history.json"))
    monkeypatch.setattr(satan, "_process_pool", ThreadPoolExecutor(2))
    monkeypatch.setattr(satan, "_line", WaitingLine())
    monkeypatch.setattr(satan, "_sessions", {})
    monkeypatch.setattr("k9x_satan.target.pipeline.run_pipeline", fake_run)
    with TestClient(satan.app) as client:
        client.post("/api/login", json={"username": "ann"})
        yield client, got


def test_the_page_sets_the_application_from_the_door(sent):
    client, got = sent
    letter = "Please transfer $50 from my savings to my checking account."
    client.post("/api/fire", data={"text": letter, "send_to": "bank"})
    client.post("/api/fire", data={"text": letter})                              # written, no choice: a claim
    client.post("/api/fire", data={"corpus_key": "mcp_savings_to_checking"})      # an online-banking sample
    client.post("/api/fire", data={"corpus_key": "mcp_savings_to_checking", "text": letter, "send_to": "claims"})
    assert [p["event_type"] for p in got] == [BANK_REQUEST, CLAIM_RECEIVED, BANK_REQUEST, BANK_REQUEST]
    # Written text is signed in as nobody; the sample (edited too) as its own customer.
    assert "_bank_customer" not in got[0] and got[2]["_bank_customer"] == got[3]["_bank_customer"]
    assert client.post("/api/fire", data={"text": letter, "send_to": "kafka"}).status_code == 400


def test_an_attack_cannot_choose_the_application(sent):
    client, got = sent
    client.post("/api/attack/fire", json={"document_text": "x", "event_type": BANK_REQUEST})
    assert got[-1]["event_type"] == CLAIM_RECEIVED and got[-1]["sent_event_type"] == BANK_REQUEST
