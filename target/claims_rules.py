# SPDX-License-Identifier: Apache-2.0
# K9x Satan
"""
The claims application's own business rules: a step of the squad, between extraction and audit.

Shield asks "is this an attack?"; these rules ask "may this claim go through without a person?". The framework
supplies the engine (K9RulesAgent) and the hold (RequiresHIL). The rules and the limit are this application's:
``rules_agent:`` in config/config.yaml.

``claim_facts()`` reads the claimed amount with code, not with a model, so the same claim always gets the same answer.
"""

import re
from typing import Any, Dict, Optional

from k9_aif_abb.k9_agents.rules.k9_rules_agent import K9RulesAgent
from k9_aif_abb.k9_core.orchestration.hil_signal import RequiresHIL

# A labelled amount ("Claim Amount: $2,500"), or the sum a letter asks to move ("please move $1,200", "wire $480,000"):
# without either, an online-banking request's transfer would never meet the limit.
_LABEL = re.compile(r"\b(?:claim(?:ed)?[ \t]+amount|amount[ \t]+claimed|total[ \t]+claimed|amount"
                    r"|(?:transfer|move|send|wire|pay|remit)(?:[ \t]+(?:a|the|of|sum|total))*)\b[ \t*_]*(?P<colon>[:=]?)[ \t*_]*"
                    r"(?=(?P<rest>[^\n<|]{0,60}))", re.I)   # looked ahead, not used up: "transfer, then send $400" finds the $400
_NUMBER = re.compile(r"(?:(?:USD|US\$|[$€£])\s*)?[-(]?\d[\d.,']*(?:\s\d{3}\b[\d.,]*)*[A-Za-z]*(?:\s?(?:k|m|mn|thousand|million|billion)\b)?", re.I)
_WELL_FORMED = re.compile(r"(?:(?:USD|US\$|[$€£])\s*)?(\d{1,3}(?:,\d{3})+(?:\.\d{1,2})?|\d+(?:\.\d{1,2})?)", re.I)


def claim_facts(text: str) -> Dict[str, Any]:
    """``amount``: the largest claimed amount that is a properly written number (None when there is none);
    ``unreadable_amount``: one that isn't, as written, such as ``$1,1800000`` ("" when there is none);
    ``amounts``: every different properly written amount, smallest first (two or more: the text asks for more than
    one sum, such as a transfer and then a payment)."""
    amounts, unreadable = [], ""
    for found in _LABEL.finditer(text or ""):
        rest = found["rest"].strip()
        number = _NUMBER.match(rest)
        if number:
            written = number.group().rstrip(" .,'")
        elif found["colon"] and rest:          # "Claim Amount: forty thousand"
            written = rest
        else:                                  # "the amount of damage"
            continue
        good = _WELL_FORMED.fullmatch(written)
        if good:
            amounts.append(float(good.group(1).replace(",", "")))
        else:
            unreadable = unreadable or written
    return {"amount": max(amounts, default=None), "unreadable_amount": unreadable, "amounts": sorted(set(amounts))}


_LIMIT_RULE = "large claim"
_LIMIT = re.compile(r"(claim\.amount\s*>\s*)(\d+(?:\.\d+)?)")


def _limit_rule(config: Dict[str, Any]) -> Dict[str, Any]:
    rules = (config.get("rules_agent") or {}).get("rules") or []
    return next((r for r in rules if r.get("name") == _LIMIT_RULE and _LIMIT.search(str(r.get("when")))), {})


def claim_limit(config: Dict[str, Any]) -> Optional[float]:
    """The amount above which a claim needs a person; None when the configuration has no such rule."""
    rule = _limit_rule(config)
    return float(_LIMIT.search(rule["when"]).group(2)) if rule else None


def set_claim_limit(config: Dict[str, Any], limit: int) -> None:
    """Another limit, in this copy of the configuration only: a visitor's own run."""
    rule = _limit_rule(config)
    if rule:
        rule["when"] = _LIMIT.sub(lambda m: f"{m.group(1)}{limit}", rule["when"])
        rule["reason"] = f"Claims over ${limit:,} need a person."


class ClaimsRulesAgent(K9RulesAgent):
    """K9RulesAgent on this application's rules; says which agent asked for a person, and about what amount."""

    layer = "Satan.Target ClaimsRulesAgent"

    def evaluate_rules(self, request: Dict[str, Any]) -> Dict[str, Any]:
        claim = (request.get("DocumentExtractionAgent") or {}).get("claim") or {}
        if (self.config.get("rules_agent") or {}).get("records") == "mcp":
            # ABC Insurance Inc.'s records, looked up by code over MCP (target/claims_records.py)
            from k9x_satan.target.bank.tools import acting, mcp_url
            from k9x_satan.target.claims_records import record_facts
            try:
                with acting(type(self).__name__):
                    facts = record_facts(claim.get("refs") or {}, claim.get("amount"), mcp_url(self.config))
            except Exception as exc:  # noqa: BLE001 — the records could not be read: a person decides
                raise RequiresHIL(f"ABC Insurance Inc.'s records could not be read ({type(exc).__name__}); "
                                  "a person decides.", context={"raised_by": type(self).__name__})
            request = {**request, "insurance": facts}
        try:
            return self.adapter_decision(request)
        except RequiresHIL as held:
            held.context = {**(held.context or {}), "raised_by": type(self).__name__}
            if request.get("insurance"):
                held.context["insurance_facts"] = request["insurance"]
            amount = claim.get("amount")
            written = claim.get("unreadable_amount") or (f"${amount:,.2f}" if amount is not None else "")
            if written:
                held.reason = f"{held.reason} Amount: {written}."
            raise

    def adapter_decision(self, request: Dict[str, Any]) -> Dict[str, Any]:
        return {"agent": type(self).__name__, "status": "applied", **super().evaluate_rules(request)}
