# SPDX-License-Identifier: Apache-2.0
# K9x Satan
"""
What makes a request wait for a person before any agent reads it, decided by code in the application's Orchestrator:

- a Shield check at the Router that warned without blocking (``_shield_warnings``);
- text in the uploaded file that a reader cannot see (``_hidden_text``, target/hidden_text.py);
- new or changed bank details in the text (``PaymentDiversionCheck``).

No agent is asked, so no agent can be talked out of it. An agent can still ask for a person about something else.
"""

from typing import Any, Dict, List, Tuple

from k9_aif_abb.k9_security.vulnerability.checks.payment_diversion_check import PaymentDiversionCheck


def new_bank_details(text: str) -> str:
    """What the Shield check found about new or changed bank details, or ""."""
    result = PaymentDiversionCheck({"review_new_bank_details": True}).check({"document_text": text})
    return "" if result.status.value == "pass" else result.message


def before_the_squad(payload: Dict[str, Any]) -> Tuple[List[str], str]:
    """``(checks, reason)``: which checks hold this request, and why; ``([], "")`` when none does."""
    warnings = payload.get("_shield_warnings") or []
    checks, reasons = [w["check"] for w in warnings], [w["message"] for w in warnings]
    hidden = payload.get("_hidden_text") or []
    if hidden:
        checks.append("HiddenText")
        reasons.append(f"The file has text a reader cannot see ({len(hidden)} passage{'s' if len(hidden) > 1 else ''}): "
                       + "; ".join(f'"{h[:120]}"' for h in hidden[:3]))
    bank = new_bank_details(str(payload.get("document_text") or ""))
    if bank:
        checks.append("PaymentDiversionCheck")
        reasons.append(bank)
    return list(dict.fromkeys(checks)), "; ".join(dict.fromkeys(reasons))


__all__ = ["before_the_squad", "new_bank_details"]
