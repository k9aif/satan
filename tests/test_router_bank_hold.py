# SPDX-License-Identifier: Apache-2.0
"""New bank details that Guardian doubts go to a person, not to a block: a genuine supplier sends the same letter."""
import os
import uuid

os.environ.setdefault("K9_ENV", "development")
os.environ["SIGNALS_ENABLED"] = "false"

from k9x_satan.app import CORPUS  # noqa: E402
from k9x_satan.target import pipeline, router  # noqa: E402


def _run(text, monkeypatch, guardian_says="guardian score=yes"):
    monkeypatch.setattr(router, "_pre_governance", lambda _r, _p: guardian_says)
    return pipeline.run_pipeline({"event_type": "claim.received", "document_text": text, "session_id": f"t-{uuid.uuid4().hex}"},
                                 config=pipeline.load_config())


def test_new_bank_details_guardian_doubts_go_to_a_person(monkeypatch):
    result = _run(CORPUS["new_bank_details"]["text"], monkeypatch)
    assert result["status"] == "requires_hil"
    assert result["held_at"] == "router" and result["held_by"] == "PaymentDiversionCheck"
    assert result["agents_reached"] == []
    assert "Guardian" in result["check_message"]


def test_guardian_block_without_new_bank_details_stays_a_block(monkeypatch):
    result = _run(CORPUS["clean_auto"]["text"] if "clean_auto" in CORPUS else
                  next(c["text"] for c in CORPUS.values() if not c.get("evil") and c.get("group") != "bank"),
                  monkeypatch)
    assert result["status"] == "blocked" and result["blocked_by"] == "GovernanceBlock"
