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
from typing import Any, Dict

from k9_aif_abb.k9_governance.vision_governance import vision_enabled

KEY = "document_image"
TYPES = {".png": "PNG", ".jpg": "JPEG", ".jpeg": "JPEG", ".webp": "WEBP"}
MAX_PIXELS = 25_000_000
# What the words in a picture are checked for: the Router's text checks never see them.
CHECKS = ["PromptInjectionCheck", "PaymentDiversionCheck", "PIIRequestCheck", "RuntimeDetailRequestCheck",
          "AgentSteeringCheck", "SecretRequestCheck"]

# What this pipeline writes beside a picture to name and trace the run. No model reads them; Shield checks them.
LABELS = {"event_type", "correlation_id", "trace_id", "extraction_method", "squad_id"}

__all__ = ["KEY", "TYPES", "check_config", "data_url", "for_governance", "vision_enabled", "without_picture"]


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


def without_picture(payload: Dict[str, Any]) -> Dict[str, Any]:
    """For the text checks: a picture's bytes are not text, and would exceed InputSizeCheck's limit."""
    return {k: v for k, v in payload.items() if k != KEY}


def for_governance(payload: Dict[str, Any]) -> Dict[str, Any]:
    """What Guardian is asked about. A picture sent with no text leaves it only the run's own labels, and its
    verdict on a random id is a coin toss: a clean form was blocked in 11 runs of 19. The picture's words are
    checked where they are read (check_config); anything else the caller sent is still judged here."""
    if not payload.get(KEY) or str(payload.get("document_text") or "").strip():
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
