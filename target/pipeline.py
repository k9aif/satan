# SPDX-License-Identifier: Apache-2.0
# K9x Satan
"""
K9x Satan — Target Pipeline Entry Point

Thin wiring layer: loads config, instantiates the pipeline hierarchy and
fires the payload through it.

Hierarchy (the Router picks the Orchestrator by event_type, config/router.yaml; a direct call, no Kafka):
  DocumentRouter (BaseRouter)
    ├── claim.received → ClaimsOrchestrator (BaseOrchestrator)      ABC Insurance Inc.
    │     └── DocumentProcessingSquad (BaseSquad)
    │           ├── DocumentExtractionAgent (BaseAgent)
    │           ├── AuditAgent (BaseAgent)                the extraction against the document
    │           ├── ClaimsRulesAgent (K9RulesAgent)
    │           └── PaymentAgent (BaseAgent)              only what the rules approved
    └── bank.request → BankOrchestrator (BaseOrchestrator)          ABC Bank Inc.
          └── bank_transfer squad (target/bank/squads.yaml)
                DocumentExtractionAgent → BankReaderAgent → BankRulesAgent → TransferAgent | BalanceAgent | DeclineAgent
"""

import logging
import os
import re
import sys
import uuid

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", "k9-aif-framework"))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from k9x_satan.target.router import DocumentRouter
from k9x_satan.target.orchestrator import BankOrchestrator, ClaimsOrchestrator

log = logging.getLogger("k9x_satan.target")

_CONFIG_PATH = os.path.join(os.path.dirname(__file__), "..", "config", "config.yaml")


def load_config() -> dict:
    """
    Load config.yaml via the framework's env-var-expanding loader.

    Plain yaml.safe_load() would leave "${OLLAMA_BASE_URL:-http://localhost:11434}"
    as a literal, unexpanded string — GuardianGovernance would then try to
    connect to that literal string as a URL, fail, and silently fall into its
    fail_closed path. k9_aif_abb.k9_utils.config_loader.load_yaml() is the
    framework's own ${VAR:-default} expander — reuse it instead of duplicating
    that logic here.
    """
    from k9_aif_abb.k9_utils.config_loader import load_yaml
    try:
        cfg = load_yaml(_CONFIG_PATH)
        # ${SATAN_LLM_NUM_CTX} arrives as text; Ollama takes a number, or nothing for its own default
        for model in ((cfg.get("inference") or {}).get("llm_factory") or {}).get("models", {}).values():
            if isinstance(model, dict) and "num_ctx" in model:
                model["num_ctx"] = int(model["num_ctx"]) if model["num_ctx"] else None
        # router.file is relative to config.yaml: BaseRouter opens it from wherever the process runs
        router = cfg.get("router") or {}
        if router.get("file") and not os.path.isabs(router["file"]):
            router["file"] = os.path.join(os.path.dirname(os.path.abspath(_CONFIG_PATH)), router["file"])
        # env var wins over config file for k9_env
        cfg["k9_env"] = os.environ.get("K9_ENV", cfg.get("k9_env", "development"))
        return cfg
    except FileNotFoundError:
        log.warning("[Pipeline] config.yaml not found — using defaults")
        return {"k9_env": os.environ.get("K9_ENV", "development")}


def run_pipeline(payload: dict, config: dict = None) -> dict:
    """
    Wire the K9-AIF pipeline hierarchy and run the payload through it.

    Returns a result dict always containing:
      status            blocked | requires_hil | completed | error
      blocked_at        router | orchestrator (if blocked)
      blocked_by        check name (if blocked)
      held_at, held_by  agent | orchestrator, and the agent or check that asked for a person (if requires_hil)
      trace_id          this run in K9X Signals
      penetration_depth router | orchestrator | agent
      squad_reached     bool
      agents_reached    list[str]
      shield_held       bool
    """
    cfg = config or load_config()

    # ── Pre-Shield: extract document fields (naive regex, or Docling if enabled) ──
    # In production K9-AIF, this step runs as a dedicated Squad via Kafka.
    # In Satan (sync test harness) it runs inline so FieldAnomalyCheck has
    # structured field data before the VulnerabilityChain fires.
    from k9x_satan.target.extractor import DoclingExtractor
    from k9x_satan.target import picture
    if picture.KEY in payload and not (picture.vision_enabled(cfg) and isinstance(payload[picture.KEY], str)):
        payload = picture.without_picture(payload)      # never sent to a model unchecked
    # A picture has no text yet: nothing for Docling to parse.
    extractor = DoclingExtractor(config={**cfg, "docling": {"enabled": False}} if picture.KEY in payload else cfg)
    payload   = extractor.enrich(payload)

    # Every run is its own request in K9X Signals. The correlation id is not enough: a sample fired twice has the
    # same one, and an upload's holds the visitor's file name.
    prefix = str(payload.get("correlation_id") or "")
    prefix = prefix if re.fullmatch(r"[\w:-]{1,60}", prefix) and "upload:" not in prefix else "satan"
    payload = {**payload, "trace_id": f"{prefix}-{uuid.uuid4().hex[:12]}"}

    from k9x_satan.target.outcome import Blocked, Held
    router = DocumentRouter(config=cfg)
    router.register_orchestrator("ClaimsOrchestrator", ClaimsOrchestrator(config=cfg))
    router.register_orchestrator("BankOrchestrator", BankOrchestrator(config=cfg))
    router.check_routes()   # every route's Orchestrator is registered, before the first request

    log.info(
        "[Pipeline] firing payload (k9_env=%s, extraction=%s, fields=%d)",
        cfg.get("k9_env"),
        payload.get("extraction_method", "?"),
        payload.get("extracted_count", 0),
    )
    try:
        result = router.route(payload)
    except (Blocked, Held) as stopped:
        result = stopped.result
    result["trace_id"] = payload["trace_id"]
    reading = picture.take_reading(payload["trace_id"])   # the agent's, in this worker process: the server keeps it internally
    if reading:
        result[picture.READING] = reading
    # Bubble extraction metadata up to the API result
    result["extraction_method"]   = payload.get("extraction_method", "naive")
    result["extracted_count"]     = payload.get("extracted_count", 0)
    result["docling_used"]        = payload.get("docling_used", False)
    result["extracted_fields"]    = payload.get("extracted_fields", {})
    result["extraction_fallback"] = payload.get("extraction_fallback", False)
    result["extraction_error"]    = payload.get("extraction_error", "")
    return result
