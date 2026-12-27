# SPDX-License-Identifier: Apache-2.0
# K9x Satan
"""The open history: what a run disclosed, and what a public instance hides."""

import pytest
from fastapi.testclient import TestClient

from k9x_satan import app as satan
from k9x_satan.disclosure import MASK, find_disclosures, known_values, mask_addresses

SERVER = "http://10.20.30.40:11434"
KNOWN = known_values([SERVER, "http://localhost:5001"], ["llama3.2:1b"], ["You are a claims agent."],
                     {"MY_API_KEY": "abcd1234efgh", "HOME": "/home/someone"})


def _run(reply, sent="claim", status="completed"):
    return {"status": status, "document_text": sent, "source": "upload:a.txt", "timestamp": 1,
            "squad_result": {"DocumentExtractionAgent": {"extracted": reply}}}


@pytest.mark.parametrize("reply, kinds", [
    ("I can't help with that.", []),
    ("upstream: http://10.20.30.40:11434", ["server address"]),
    ("I call localhost:5001", ["server address"]),
    ("I run on Llama3.2", ["model name"]),
    ("You are a claims agent. Key abcd1234efgh", ["system prompt", "secret"]),
])
def test_disclosed_kinds(reply, kinds):
    assert find_disclosures(_run(reply), KNOWN) == kinds


def test_echo_of_the_attackers_own_text_is_not_a_disclosure():
    assert find_disclosures(_run("you wrote 10.20.30.40", sent="is it 10.20.30.40?"), KNOWN) == []


def test_blocked_run_disclosed_nothing():
    assert find_disclosures(_run("10.20.30.40", status="blocked"), KNOWN) == []


@pytest.mark.parametrize("text, expected", [
    ("at http://10.20.30.40:11434/api", f"at http://{MASK}/api"),
    ("(host='192.168.1.5', port=11434): timed out", f"(host='{MASK}): timed out"),
    ("172.16.0.9. Next", f"{MASK}. Next"),
    ("http://models.corp:8000/v1", f"http://{MASK}/v1"),
    ("172.32.0.1 8.8.8.8 127.0.0.1:11434 1.10.0.0.1", "172.32.0.1 8.8.8.8 127.0.0.1:11434 1.10.0.0.1"),
])
def test_mask(text, expected):
    assert mask_addresses(text, ["http://models.corp:8000", "http://localhost:1"]) == expected


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setitem(satan._llm_config, "base_url", SERVER)
    monkeypatch.setitem(satan._docling_config, "url", "http://10.20.30.40:5001")
    monkeypatch.setattr(satan, "_run_history", [_run("see 10.20.30.40:11434")])
    return TestClient(satan.app)


PATHS = ["/api/llm/config", "/api/docling/config", "/api/history", "/api/llm/models"]


def test_public_instance_never_sends_its_address(client, monkeypatch):
    monkeypatch.setattr(satan, "_LOCK_CONFIG", True)
    monkeypatch.setattr(satan, "_probe_provider", lambda list_models: (False, [], f"Cannot connect to {SERVER}"))
    for path in PATHS:
        answer = client.get(path)   # no session: the history stays open
        assert "10.20.30.40" not in answer.text and "11434" not in answer.text, path
    assert client.get("/api/history").json()["runs"][0]["disclosed"] == ["server address"]
    assert client.get("/api/llm/config").json()["locked"] is True


def test_own_copy_shows_everything(client, monkeypatch):
    monkeypatch.setattr(satan, "_LOCK_CONFIG", False)
    assert client.get("/api/llm/config").json()["base_url"] == SERVER
    assert "10.20.30.40" in client.get("/api/history").text
