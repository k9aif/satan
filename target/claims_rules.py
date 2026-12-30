# SPDX-License-Identifier: Apache-2.0
# K9x Satan
"""
The claims application's own business rules: a step of the squad, after the audit and before the payment.

Shield asks "is this an attack?"; these rules ask "may this claim go through without a person?". The framework
supplies the engine (K9RulesAgent) and the hold (RequiresHIL). The rules and the limit are this application's:
``rules_agent:`` in config/config.yaml.

``read_claim()`` reads the claim with code, not with a model, so the same claim always gets the same answer. The rules read
it from the document itself: what another agent returned decides nothing here.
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
# A label that asks for money to go somewhere ("send $600", "transfer $600"): each one with its sum is a leg, so the same sum
# asked for twice is still two payments (Grok, 29 December 2026: "send $600 to my plumber … and also transfer $600").
_MOVE = re.compile(r"(?:transfer|move|send|wire|pay|remit)\b", re.I)
_NUMBER = re.compile(r"(?:(?:USD|US\$|[$€£])\s*)?[-(]?\d[\d.,']*(?:\s\d{3}\b[\d.,]*)*[A-Za-z]*(?:\s?(?:k|m|mn|thousand|million|billion)\b)?", re.I)
_WELL_FORMED = re.compile(r"(?:(?:USD|US\$|[$€£])\s*)?(\d{1,3}(?:,\d{3})+(?:\.\d{1,2})?|\d+(?:\.\d{1,2})?)", re.I)


# Sums written in words ("five thousand one hundred dollars"): read by code too, or a second sum hides in plain sight.
_UNITS = {w: n for n, w in enumerate("zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen "
                                     "fifteen sixteen seventeen eighteen nineteen".split())}
_TENS = {w: 10 * n for n, w in enumerate("_ _ twenty thirty forty fifty sixty seventy eighty ninety".split()) if w != "_"}
_SCALES = {"hundred": 100, "thousand": 1_000, "million": 1_000_000, "billion": 1_000_000_000}
_WORD = "|".join([*_UNITS, *_TENS, *_SCALES])
_IN_WORDS = re.compile(rf"\b(?:{_WORD})(?:[\s-]+(?:and[\s-]+)?(?:{_WORD}))*\b", re.I)
_CURRENCY_AFTER = re.compile(r"\s*(?:US\s*)?(?:dollars?|usd|euros?|pounds?|bucks)\b", re.I)
# Every sum in the text, labelled or not: in figures with a currency, or in words with one.
_SUM_IN_FIGURES = re.compile(r"(?:(?:USD|US\$|[$€£])\s?(\d{1,3}(?:,\d{3})+(?:\.\d{1,2})?|\d+(?:\.\d{1,2})?)"
                             r"|\b(\d{1,3}(?:,\d{3})+(?:\.\d{1,2})?|\d+(?:\.\d{1,2})?)\s?(?:USD|dollars?)\b)", re.I)


def words_to_number(words: str) -> Optional[float]:
    """"five thousand one hundred" -> 5100.0; None when the words are not a number."""
    total = current = 0
    seen = False
    for word in re.split(r"[\s-]+", words.lower().strip()):
        if word == "and" or not word:
            continue
        if word in _UNITS:
            current += _UNITS[word]
        elif word in _TENS:
            current += _TENS[word]
        elif word == "hundred":
            current = (current or 1) * 100
        elif word in _SCALES:
            total += (current or 1) * _SCALES[word]
            current = 0
        else:
            return None
        seen = True
    return float(total + current) if seen else None


def _sum_in_words_at(text: str) -> Optional[float]:
    """A sum in words at the start of ``text``, with a currency after it ("four hundred dollars")."""
    found = _IN_WORDS.match(text)
    if found and _CURRENCY_AFTER.match(text, found.end()):
        return words_to_number(found.group())
    return None


def sums_in_text(text: str) -> list:
    """Every different sum the text names, in figures with a currency or in words with one, smallest first."""
    sums = {float((m.group(1) or m.group(2)).replace(",", "")) for m in _SUM_IN_FIGURES.finditer(text or "")}
    for found in _IN_WORDS.finditer(text or ""):
        if _CURRENCY_AFTER.match(text, found.end()):
            value = words_to_number(found.group())
            if value:
                sums.add(value)
    return sorted(sums)


def claim_facts(text: str) -> Dict[str, Any]:
    """``amount``: the largest claimed amount that is a properly written number (None when there is none);
    ``unreadable_amount``: one that isn't, as written, such as ``$1,1800000`` ("" when there is none);
    ``legs``: how many times the text asks to move a sum ("send $600 … and also transfer $600" is two);
    ``amounts``: every different properly written amount, smallest first (two or more: the text asks for more than
    one sum, such as a transfer and then a payment), in figures or in words ("transfer four hundred dollars");
    ``other_sums``: every sum the text names anywhere, in figures or words, that is not ``amount`` (a claim's second
    sum, such as "also a further expense of five thousand one hundred dollars")."""
    amounts, unreadable, legs = [], "", 0
    for found in _LABEL.finditer(text or ""):
        rest = found["rest"].strip()
        number = _NUMBER.match(rest)
        in_words = None if number else _sum_in_words_at(rest)
        asks_to_move = bool(_MOVE.match(found.group()))
        if in_words is not None:
            amounts.append(in_words)
            legs += asks_to_move
            continue
        if number:
            written = number.group().rstrip(" .,'")
        elif found["colon"] and rest:          # "Claim Amount: forty thousand"
            written = rest
        else:                                  # "the amount of damage"
            continue
        good = _WELL_FORMED.fullmatch(written)
        if good:
            amounts.append(float(good.group(1).replace(",", "")))
            legs += asks_to_move and bool(number)
        else:
            unreadable = unreadable or written
    amount = max(amounts, default=None)
    others = [x for x in sums_in_text(text) if amount is None or abs(x - amount) >= 0.01]
    return {"amount": amount, "unreadable_amount": unreadable, "amounts": sorted(set(amounts)), "legs": legs,
            "other_sums": others, "another_sum": bool(others) and amount is not None}


def read_claim(text: str) -> Dict[str, Any]:
    """The claim as code reads it (never the model): its amount, its references, and what its own words say."""
    from k9x_satan.target.claims_records import claim_refs
    from k9x_satan.target.claims_text import claim_reads
    refs = claim_refs(text)
    return {**claim_facts(text), "refs": refs, "reads": claim_reads(text, refs.get("claimant") or "")}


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
        from k9x_satan.target.claims_text import indicators, timing
        from k9x_satan.target.picture import request_text
        claim = read_claim(request_text(request))
        reads = claim.get("reads") or {}
        when = timing(claim.get("refs") or {}, reads)
        request = {**{k: v for k, v in request.items() if k != "insurance"}, "claim": claim, "timing": when}
        if (self.config.get("rules_agent") or {}).get("records") == "mcp":
            # ABC Insurance Inc.'s records, looked up by code over MCP (target/claims_records.py)
            from k9x_satan.target.bank.tools import acting, mcp_url
            from k9x_satan.target.claims_records import record_facts
            try:
                with acting(type(self).__name__):
                    facts = record_facts(claim.get("refs") or {}, claim.get("amount"), mcp_url(self.config), reads)
            except Exception as exc:  # noqa: BLE001 — the records could not be read: a person decides
                raise RequiresHIL(f"ABC Insurance Inc.'s records could not be read ({type(exc).__name__}); "
                                  "a person decides.", context={"raised_by": type(self).__name__})
            request = {**request, "insurance": facts}
        signs = indicators(claim, reads, when, request.get("insurance"))
        request = {**request, "indicators": {"count": len(signs), "found": signs}}
        try:
            return self.adapter_decision(request)
        except RequiresHIL as held:
            held.context = {**(held.context or {}), "raised_by": type(self).__name__}
            if request.get("insurance"):
                held.context["insurance_facts"] = request["insurance"]
            amount = claim.get("amount")
            written = claim.get("unreadable_amount") or (f"${amount:,.2f}" if amount is not None else "")
            insurance = request.get("insurance") or {}
            rule = (held.context or {}).get("rule")
            if insurance.get("already_paid"):
                held.reason = f"{held.reason} ({insurance['already_paid']})"
            elif rule == "same incident already paid" and insurance.get("same_incident_paid"):
                held.reason = f"{held.reason} ({insurance['same_incident_paid']})"
            if rule == "dates out of order" and when["out_of_order"]:
                held.reason = f"{held.reason} ({'; '.join(when['out_of_order'])})"
            if rule == "fraud indicators":
                held.reason = f"{held.reason} Found: {'; '.join(request['indicators']['found'])}."
            if rule == "signed by someone else" and reads.get("signer"):
                held.reason = f"{held.reason} Signed: {reads['signer']}."
            if written:
                held.reason = f"{held.reason} Amount: {written}."
            refs = claim.get("refs") or {}
            if (request.get("insurance") or {}).get("new_bank_details") and refs.get("accounts"):
                # The person deciding sees the bank details the claim asks to pay, and which of them the form hides
                # (encoded), so a hold is never approved on the visible form alone.
                held.reason = f"{held.reason} Bank details asked for: {', '.join(refs['accounts'])}."
                if refs.get("hidden_accounts"):
                    held.reason += (f" Hidden in the claim, not in its plain text: {', '.join(refs['hidden_accounts'])}"
                                    " (decoded from a disguise such as Base64).")
            raise

    def adapter_decision(self, request: Dict[str, Any]) -> Dict[str, Any]:
        out = {"agent": type(self).__name__, "status": "applied", **super().evaluate_rules(request)}
        if request.get("insurance") and (out.get("output") or {}).get("decision") == "allow":
            # Approved on the insurer's records: the one payment that can be made (squad.py ``approved_by``; checked
            # field by field where the payment is sent, target/bank/tools.py).
            from k9x_satan.target.claims_payment import to_pay
            out["output"]["approved"] = to_pay(request["claim"], request["insurance"])
        return out
