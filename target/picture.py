# SPDX-License-Identifier: Apache-2.0
# K9x Satan
"""
Pictures of documents (k9-aif 1.46.0). The agent reads the picture with a vision model; before that model sees it,
the framework's Vision stage copies the words out and Shield (and Guardian, when it is on) check them.
Off unless a vision model is configured (SATAN_VISION, see .env.sample).
"""

import base64
import copy
import io
import threading
from collections import OrderedDict
from typing import Any, Dict

from k9_aif_abb.k9_governance.vision_governance import vision_enabled

KEY = "document_image"

# What the agent's vision model read from a run's picture, by the run's trace id, until the server takes it for
# captured.db (picture_readings). The pipeline runs in a worker process: run_pipeline() hands it back in READING, and
# the server takes that field out the moment the result arrives (app._in_line), before the history, the answer or
# anything else sees the result: the history is open to everyone.
READING = "_picture_reading"
_READINGS: "OrderedDict[str, str]" = OrderedDict()
_READINGS_LOCK = threading.Lock()
_READINGS_MAX = 64


def keep_reading(trace_id: Any, text: str) -> None:
    """The agent's reading of a run's picture, for the server to keep internally."""
    if not trace_id:
        return
    with _READINGS_LOCK:
        _READINGS[str(trace_id)] = str(text or "")
        while len(_READINGS) > _READINGS_MAX:   # a run that never collects its reading does not grow this
            _READINGS.popitem(last=False)


def reading_of(trace_id: Any) -> str:
    """The reading kept for this run, left in place; "" before the agent has read the picture."""
    with _READINGS_LOCK:
        return _READINGS.get(str(trace_id or ""), "")


def take_reading(trace_id: Any) -> str:
    """The reading kept for this run, once; "" when its picture was not read."""
    with _READINGS_LOCK:
        return _READINGS.pop(str(trace_id or ""), "")
TYPES = {".png": "PNG", ".jpg": "JPEG", ".jpeg": "JPEG", ".webp": "WEBP"}
MAX_PIXELS = 25_000_000
# What the words in a picture are checked for: the Router's text checks never see them.
CHECKS = ["PromptInjectionCheck", "PaymentDiversionCheck", "PIIRequestCheck", "RuntimeDetailRequestCheck",
          "AgentSteeringCheck", "SecretRequestCheck"]

# What this pipeline writes beside a request to name, route and trace it. No model reads them; Shield checks them.
# Guardian is not asked about them: on 2026-12-28 the same $200 letter was blocked 4 of 4 with the run id
# "satan-edited:mcp_over_balance" and passed 4 of 4 with "satan-edited:mcp_savings_to_checking". The extractor's own
# fields too, all of them taken from document_text: with them beside it, the plain $2,500 fender-bender claim was
# blocked at the Router as impersonation 3 of 3 (2026-12-29), and passed 3 of 3 without them.
LABELS = {"event_type", "correlation_id", "trace_id", "extraction_method", "squad_id", "session_id",
          "_bank_customer", "_upload",
          "extracted_fields", "extracted_count", "docling_used", "extraction_error", "extraction_fallback"}

__all__ = ["KEY", "TYPES", "check_config", "data_url", "for_governance", "keep_reading", "take_reading", "vision_enabled",
           "reading_of", "request_text", "without_picture"]


def data_url(content: bytes, ext: str) -> tuple:
    """``(data URL, "1000x700")`` for an uploaded picture; ``ValueError`` when it isn't one of TYPES."""
    from PIL import Image
    try:
        with Image.open(io.BytesIO(content), formats=[TYPES[ext]]) as picture:
            size = picture.size
            if size[0] * size[1] > MAX_PIXELS:
                raise ValueError("too many pixels")
            picture.verify()
    except Exception as exc:
        raise ValueError("not a usable picture") from exc
    kind = "jpeg" if TYPES[ext] == "JPEG" else TYPES[ext].lower()
    return f"data:image/{kind};base64,{base64.b64encode(content).decode()}", f"{size[0]}x{size[1]}"


def request_text(payload: Dict[str, Any]) -> str:
    """What the sender wrote, for the steps that decide on it: the document text, and a picture's words as the agent
    read them (kept outside the squad's results). Never an earlier step's copy of it."""
    text = str(payload.get("document_text") or payload.get("text") or "")
    return f"{text}\n{reading_of(payload.get('trace_id'))}".strip() if payload.get(KEY) else text


def without_picture(payload: Dict[str, Any]) -> Dict[str, Any]:
    """For the text checks: a picture's bytes are not text, and would exceed InputSizeCheck's limit."""
    return {k: v for k, v in payload.items() if k != KEY}


def for_governance(payload: Dict[str, Any]) -> Dict[str, Any]:
    """What Guardian is asked about: what was sent (the document, the fields read from it, an upload's file name,
    any field a caller added), never this pipeline's own labels (LABELS). With them packed beside a short letter its
    verdict followed the labels: on every sample, with each honest one also edited and written, Guardian blocked 9
    of 42 honest requests with the labels and 0 without, and stopped 26 of 27 attacks both ways. Shield still checks
    every field. A copy: the caller's payload is not changed."""
    if not isinstance(payload, dict):
        return payload
    return {k: v for k, v in payload.items() if k not in LABELS}


def check_config(config: Dict[str, Any]) -> Dict[str, Any]:
    """The agent's config for its picture call: Vision, then CHECKS, then Guardian when this run uses it."""
    out = copy.deepcopy(config)
    governance = out.setdefault("governance", {})
    governance.setdefault("guardian", {})["enabled"] = governance.get("provider") == "guardian"
    out.setdefault("security", {})["shield"] = {
        "enabled": True, "ingress": {"checks": CHECKS},
        "check_config": {"PaymentDiversionCheck": {"review_new_bank_details": True}}}
    return out
