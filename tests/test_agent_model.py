# SPDX-License-Identifier: Apache-2.0
"""SATAN_LLM_MODEL reaches every agent call, and the page can show it."""
from pathlib import Path

from fastapi.testclient import TestClient

from k9x_satan import app as satan
from k9x_satan.target.pipeline import load_config


def _models(cfg):
    return cfg["inference"]["llm_factory"]["models"]


def test_the_model_and_window_from_env_reach_every_agent_call(monkeypatch):
    monkeypatch.setenv("SATAN_LLM_NUM_CTX", "65536")
    monkeypatch.setitem(satan._llm_config, "model", "qwen4:35b-a3b")
    models = _models(satan._apply_llm_overrides(load_config()))
    for alias in ("general", "reasoning", "reviewer"):
        assert (models[alias]["model"], models[alias]["num_ctx"], models[alias]["think"]) == ("qwen4:35b-a3b", 65536, False)
    assert models["image_reader"]["model"] != "qwen4:35b-a3b"
    assert TestClient(satan.app).get("/api/llm/config").json()["agent_model"] == "qwen4:35b-a3b"


def test_unset_keeps_the_servers_window_and_shows_the_default_model(monkeypatch):
    monkeypatch.delenv("SATAN_LLM_NUM_CTX", raising=False)
    monkeypatch.setitem(satan._llm_config, "model", "")
    general = _models(load_config())["general"]
    assert general["num_ctx"] is None
    assert TestClient(satan.app).get("/api/llm/config").json()["agent_model"] == general["model"]


def test_the_architecture_tab_gets_the_model_of_every_step(monkeypatch):
    monkeypatch.setitem(satan._llm_config, "model", "qwen4:35b-a3b")
    monkeypatch.setenv("SATAN_VISION", "true")
    monkeypatch.setenv("SATAN_VISION_MODEL", "a-vision-model")
    get = lambda: TestClient(satan.app).get("/api/llm/config").json()["models"]  # noqa: E731
    assert get() == {"agent": "qwen4:35b-a3b", "review": "qwen4:35b-a3b", "guardian": "granite4.1-guardian:8b",
                     "vision": "a-vision-model"}
    monkeypatch.setenv("SATAN_VISION", "false")
    assert get()["vision"] is None
    page = (Path(satan.__file__).parent / "webui" / "docs" / "architecture.html").read_text(encoding="utf-8")   # the Architecture page
    for step in ("agent", "review", "guardian", "vision"):
        assert f'data-model="{step}"' in page


def test_guardians_window_comes_from_env(monkeypatch):
    from k9x_satan.target.squad import _make_governance
    for value, expected in (("8192", 8192), ("", None)):
        monkeypatch.setenv("SATAN_GUARDIAN_NUM_CTX", value)
        cfg = load_config()
        cfg["governance"]["provider"] = "guardian"
        assert _make_governance(cfg)._num_ctx == expected
