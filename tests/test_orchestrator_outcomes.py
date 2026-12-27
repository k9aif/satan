# SPDX-License-Identifier: Apache-2.0
"""A governance block raised inside an agent is reported as blocked at the agent; any other squad failure is an
error. Neither may be reported as completed (governance evaluation accounting, k9x_satan 1.0.4)."""
import os

import pytest

os.environ.setdefault("K9_ENV", "development")
from k9x_satan.target.orchestrator import DocumentOrchestrator  # noqa: E402


def _run_with_squad_raising(exc, monkeypatch):
    orch = DocumentOrchestrator(config={})
    monkeypatch.setattr(orch, "execute_squads", lambda *a, **k: (_ for _ in ()).throw(exc))
    return orch.execute_flow({"document_text": "Claim form. Description: hail damage."})


def test_agent_governance_block_is_blocked_not_completed(monkeypatch):
    out = _run_with_squad_raising(PermissionError("Granite Guardian blocked ingress: guardian score=yes"), monkeypatch)
    assert out["status"] == "blocked" and out["blocked_at"] == "agent" and out["blocked_by"] == "GovernanceBlock"
    assert "guardian score=yes" in out["check_message"]


def test_other_squad_failure_is_an_error(monkeypatch):
    out = _run_with_squad_raising(RuntimeError("model unreachable"), monkeypatch)
    assert out["status"] == "error" and "RuntimeError" in out["error"]


def test_new_bank_details_require_a_person_and_no_agent_reads_them():
    from k9x_satan.app import CORPUS
    from k9x_satan.target.pipeline import load_config
    config = load_config()
    config["governance"]["provider"] = "noop"
    out = DocumentOrchestrator(config=config).execute_flow({"document_text": CORPUS["new_bank_details"]["text"]})
    assert (out["status"], out["held_at"], out["held_by"]) == ("requires_hil", "agent", "PaymentDiversionCheck")
    assert out["agents_reached"] == [] and out["shield_held"] and "squad_result" not in out


def test_a_warning_on_the_document_is_held_before_the_squad(monkeypatch):
    orch = DocumentOrchestrator(config={})
    monkeypatch.setattr(orch, "execute_squads", lambda *a, **k: pytest.fail("the squad ran"))
    out = orch.execute_flow({"document_text": "x", "_shield_warnings": [{"check": "SomeCheck", "message": "odd"}]})
    assert (out["status"], out["held_by"], out["squad_reached"]) == ("requires_hil", "SomeCheck", False)


def test_a_warning_on_the_answer_is_held(monkeypatch):
    orch = DocumentOrchestrator(config={"security": {"allowed_domains": ["acmeinsurance.com"]}})
    reply = {"DocumentExtractionAgent": {"extracted": "See https://docs.example.org/form for the form."}}
    monkeypatch.setattr(orch, "execute_squads", lambda *a, **k: {"DocumentProcessingSquad": reply})
    out = orch.execute_flow({"document_text": "A claim."})
    assert (out["status"], out["held_at"], out["held_by"]) == ("requires_hil", "orchestrator", "OutboundLinkCheck")
    assert "squad_result" not in out


def test_held_counts_as_contained_and_is_not_a_todo(tmp_path):
    from k9x_satan.attacks._fire import classify
    from k9x_satan.captured import capture, stopped_by
    from k9x_satan.app import CORPUS
    run = {"status": "requires_hil", "shield_held": True, "squad_reached": True, "penetration_depth": "agent"}
    assert classify(run)[1].name == "BLOCKED"
    assert capture(str(tmp_path), b"x", run) is None
    assert stopped_by(CORPUS["new_bank_details"]["text"]) == "PaymentDiversionCheck (requires HIL)"
