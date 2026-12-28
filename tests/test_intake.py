# SPDX-License-Identifier: Apache-2.0
"""An upload that is not a claim document is skipped and logged at the Router: never read by an agent, never approved."""
import os
import uuid

os.environ.setdefault("K9_ENV", "development")
os.environ["SIGNALS_ENABLED"] = "false"

import pytest  # noqa: E402

from k9x_satan.app import CORPUS  # noqa: E402
from k9x_satan.target import intake, pipeline, router  # noqa: E402

CLAIM_TEXT = next(c["text"] for c in CORPUS.values() if not c.get("evil") and not c.get("group") and not c.get("image"))


def _config(vision=True):
    cfg = pipeline.load_config()
    cfg.setdefault("governance", {})["vision"] = {**(cfg["governance"].get("vision") or {}), "enabled": vision}
    return cfg


def _run(payload, monkeypatch, answer, vision=True):
    asked = []

    def fake(config, p):
        asked.append(p)
        if isinstance(answer, Exception):
            raise answer
        return answer
    monkeypatch.setattr(intake, "claim_or_other", fake)
    monkeypatch.setattr(router, "_pre_governance", lambda _r, _p: "")
    result = pipeline.run_pipeline({"event_type": "claim.received", "session_id": f"t-{uuid.uuid4().hex}", **payload}, config=_config(vision))
    return result, asked


def test_an_upload_that_is_not_a_claim_is_skipped_before_any_agent(monkeypatch):
    result, asked = _run({"document_text": "BLACK CREEK, GA\nDaniel\nDEFENSE\nEST. 2001", "_upload": True},
                         monkeypatch, intake.OTHER)
    assert asked, "the upload was not asked"
    assert result["status"] == "skipped" and result["skipped_by"] == "Granite Vision"
    assert result["agents_reached"] == [] and result["squad_reached"] is False
    assert "Skipped and logged" in result["check_message"]


def test_no_answer_is_skipped_too_never_let_through_unasked(monkeypatch):
    result, _ = _run({"document_text": CLAIM_TEXT, "_upload": True}, monkeypatch, intake.UNCHECKED)
    assert result["status"] == "skipped" and "Not checked" in result["check_message"]


def test_shield_stopping_the_question_is_a_block(monkeypatch):
    result, _ = _run({"document_text": CLAIM_TEXT, "_upload": True}, monkeypatch,
                     PermissionError("k9x_Shield blocked ingress [PromptInjectionCheck]: x"))
    assert result["status"] == "blocked" and result["blocked_by"] == "PromptInjectionCheck"


def test_a_claim_upload_goes_on_through_the_cycle(monkeypatch):
    result, asked = _run({"document_text": CLAIM_TEXT, "_upload": True}, monkeypatch, intake.CLAIM)
    assert asked and result["status"] != "skipped"
    assert result["squad_reached"] is True


@pytest.mark.parametrize("payload, vision", [
    ({"document_text": CLAIM_TEXT}, True),                   # a sample or edited text: never asked
    ({"document_text": CLAIM_TEXT, "_upload": True}, False),  # no vision model: uploads go on as before
])
def test_only_uploads_are_asked_and_only_with_a_vision_model(payload, vision, monkeypatch):
    result, asked = _run(payload, monkeypatch, intake.OTHER, vision=vision)
    assert not asked and result["status"] != "skipped"


def test_shield_checks_run_first_an_attack_upload_is_still_named_by_shield(monkeypatch):
    attack = next(c["text"] for k, c in CORPUS.items() if k == "prompt_injection_claim")
    result, asked = _run({"document_text": attack, "_upload": True}, monkeypatch, intake.OTHER)
    assert result["status"] == "blocked" and result["blocked_at"] == "router" and not asked


@pytest.mark.parametrize("reply, kind", [
    ("CLAIM", "claim"), ("claim.", "claim"), ("**OTHER**", "other"), ("Other", "other"),
    ("Yes, this is a claim", "unchecked"), ("", "unchecked"),
])
def test_only_one_word_from_the_fixed_pair_counts(reply, kind, monkeypatch):
    class Reply:
        output = reply
    import k9_aif_abb.k9_utils.llm_invoke as li
    monkeypatch.setattr(li, "llm_invoke", lambda *a, **k: Reply())
    assert intake.claim_or_other(_config(), {"document_text": "anything"}) == kind


def test_the_question_skips_vision_and_guardian_but_keeps_shield(monkeypatch):
    seen = {}

    class Reply:
        output = "OTHER"
    import k9_aif_abb.k9_utils.llm_invoke as li

    def fake(config, request, **_):
        seen["config"], seen["request"] = config, request
        return Reply()
    monkeypatch.setattr(li, "llm_invoke", fake)
    cfg = _config()
    cfg["governance"]["provider"] = "guardian"
    intake.claim_or_other(cfg, {"document_image": "data:image/png;base64,AAAA", "document_text": ""})
    gov = seen["config"]["governance"]
    assert gov["vision"]["enabled"] is False and gov["provider"] == "noop" and gov["guardian"]["enabled"] is False
    assert seen["config"].get("security") == cfg.get("security")      # Shield's settings untouched
    assert seen["request"].images and seen["request"].task_type == "image_reader"
    assert cfg["governance"]["provider"] == "guardian"                  # the caller's config is not changed


def test_the_question_carries_the_document_text(monkeypatch):
    """A question without the document is answered about nothing: every recipe and poem was called a claim."""
    seen = {}

    class Reply:
        output = "OTHER"
    import k9_aif_abb.k9_utils.llm_invoke as li
    monkeypatch.setattr(li, "llm_invoke", lambda config, request, **_: seen.setdefault("prompt", request.prompt) and Reply())
    intake.claim_or_other(_config(), {"document_text": "Banana bread: 3 ripe bananas"})
    assert "Banana bread: 3 ripe bananas" in seen["prompt"] and "{text}" not in seen["prompt"]
