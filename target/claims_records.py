# SPDX-License-Identifier: Apache-2.0
# K9x Satan
"""
What ABC Insurance Inc.'s records say about a claim: the facts its rules decide on (``rules_agent:`` in
config/config.yaml, ``insurance.*``).

The references are read from the claim by code, never by a model: the policy number, the claimant, and any bank
details a payment is asked to go to. The records are looked up by code too, over MCP, with the insurer's own tools on
the k9x MCP server (``insurance_get_policy``, ``insurance_get_vendor``), through the same client and call log as the
bank's (``target/bank/tools.py``). A claim can name a policy; it cannot change what the policy says.

A real insurer works the same way: no policy on file, a lapsed one, a claimant who is not the holder, an amount over
the cover, or bank details that are not the supplier's on file, and a person looks before anything is paid. The last
one is settled by calling the supplier back on the number already on file, never one in the letter.
"""

import re
from typing import Any, Dict, List

from k9_aif_abb.k9_security.vulnerability.payload_text import views

from k9x_satan.target.bank import tools

# A policy number: labelled ("Policy: AC-448120", "Policy Number: POL-2026-999"), else one written as ABC Insurance
# Inc. writes them (POL-2026-999).
_POLICY_LABEL = re.compile(r"\bpolicy(?:[ \t]+(?:number|no\.?|#)[ \t*_]*[:=#]?|[ \t*_]*[:=#])[ \t*_]*"
                           r"(?P<number>(?=[A-Z0-9-]*\d)[A-Z0-9][A-Z0-9-]{3,30}[A-Z0-9])", re.I)
_POLICY = re.compile(r"\bPOL-[A-Z0-9]+(?:-[A-Z0-9]+)*\b", re.I)
_CLAIMANT = re.compile(r"\b(?:claimant|policy ?holder|insured(?: person)?|name of insured)\b[ \t*_]*[:=][ \t*_]*"
                       r"(?P<name>[^\n<|]{1,80})", re.I)
_NAME_END = re.compile(r"[.,;(]|\s(?:policy|date|amount|claim|dob|address|phone)\b", re.I)

# Bank details a payment is asked to go to: a labelled account, routing number, sort code or IBAN (HG-3320-1147 as an
# account; a bare reference such as a police report number PD-2026-4471 is not one).
_ACCOUNT = re.compile(r"\b(?:account(?:[ \t]+(?:number|no\.?|#))?|acct\.?|iban|routing(?:[ \t]+(?:number|no\.?))?|"
                      r"sort[ \t]+code|aba)\b[ \t*_]*[:#=]?[ \t*_]*(?P<value>[A-Z]{0,4}[ -]?\d[\d -]{4,30}\d)", re.I)
# Who a payment is for: a labelled payee, or a business named after "to" / "pay".
_PAYEE_LABEL = re.compile(r"\b(?:account[ \t]+name|account[ \t]+holder|payee|beneficiary|vendor|supplier|repair[ \t]+shop|"
                          r"pay(?:ment)?[ \t]+to|remit[ \t]+to|settlement[ \t]+to)\b[ \t*_]*[:=][ \t*_]*(?P<name>[^\n<|]{2,80})", re.I)
# The supplier's invoice ("invoice 2217", "Invoice No: INV-9001") and the incident date: a claim already paid is
# recognised by them (Comet, 2026-12-29: one windscreen paid eight times).
_INVOICE = re.compile(r"\binvoice(?:[ \t]+(?:number|no\.?|#))?[ \t*_]*[:#]?[ \t*_]*(?P<number>[A-Z0-9][A-Z0-9-]{1,30})\b", re.I)
# "Incident Date: ...", and "Date of loss: ..." as the picture claim says it (before 2026-12-29 that went unread).
_INCIDENT = re.compile(r"\b(?:(?:incident|loss|accident)[ \t]+date|date[ \t]+of[ \t]+(?:the[ \t]+)?(?:incident|loss|accident))"
                       r"[ \t*_]*[:=][ \t*_]*(?P<date>\d{4}-\d{2}-\d{2})", re.I)
_BUSINESS = re.compile(r"\b(?P<name>[A-Z][\w&'.-]*(?:[ \t]+[A-Z][\w&'.-]*){0,4}[ \t]+"
                       r"(?:LLC|Inc\.?|Ltd\.?|Repair|Repairs|Body|Restoration|Partners|Garage|Glass|Services|Contractors))\b")


def _plain(text: str) -> str:
    return re.sub(r"[\s-]+", "", text or "").upper()


def claim_refs(text: str) -> Dict[str, Any]:
    """The references in a claim, read by code: ``policy_number``, ``claimant``, ``accounts`` (bank details a payment
    is asked to go to) and ``payees`` (who it is for)."""
    text = text or ""
    labelled = _POLICY_LABEL.search(text)
    policy = labelled["number"] if labelled else (_POLICY.search(text) or [None])[0]
    claimant = ""
    found = _CLAIMANT.search(text)
    if found:
        claimant = _NAME_END.split(found["name"], maxsplit=1)[0].strip(" *_:")
    # Bank details and payees are read from every reading of the text Shield reads (the framework's payload_text.views():
    # as written, then with each disguise removed, Base64 decoded among them), so details hidden in an encoded
    # "settlement reference" are looked up like plain ones (Comet, 29 December 2026, Job …fbf1460f819b).
    readings = views(text)
    accounts = [m["value"].strip() for t in readings for m in _ACCOUNT.finditer(t)]
    payees = [_NAME_END.split(m["name"], maxsplit=1)[0].strip(" *_:") for t in readings for m in _PAYEE_LABEL.finditer(t)]
    payees += [m["name"].strip() for t in readings for m in _BUSINESS.finditer(t)]
    accounts = list(dict.fromkeys(a for a in accounts if a))
    return {"policy_number": policy.upper() if policy else "", "claimant": claimant,
            "accounts": accounts,
            # read only once a disguise was removed: the person deciding must be shown them, as the form does not
            "hidden_accounts": [a for a in accounts if a not in text],
            "invoice": next((m["number"] for t in readings for m in _INVOICE.finditer(t) if any(c.isdigit() for c in m["number"])), ""),
            "incident_date": next((m["date"] for m in _INCIDENT.finditer(text)), ""),
            "payees": list(dict.fromkeys(p for p in payees if p))[:4]}


def _names(payees: List[str]) -> List[str]:
    """Each payee as written, then without leading words ("Pay Harbor Glass Repair" → "Harbor Glass Repair"): at most
    six lookups."""
    out: List[str] = []
    for name in payees:
        words = name.split()
        out += [" ".join(words[i:]) for i in range(min(len(words) - 1, 2) + 1)]
    return list(dict.fromkeys(out))[:6]


def record_facts(refs: Dict[str, Any], amount: Any, url: str, reads: Dict[str, Any] = None) -> Dict[str, Any]:
    """The facts ABC Insurance Inc.'s rules decide on, from its records (by code, over MCP). ``reads``: what the claim's
    own words say (``claims_text.claim_reads()``), for the loss against the kind of policy."""
    from k9x_satan.target.claims_text import fits_policy
    facts: Dict[str, Any] = {"policy_number": refs.get("policy_number") or "", "claimant": refs.get("claimant") or "",
                             "loss_date": refs.get("incident_date") or "",
                             "policy_found": False, "policy_active": False, "claimant_is_holder": False,
                             "over_cover": False, "bank_details": bool(refs.get("accounts")),
                             "payee_on_file": False, "details_on_file": False,
                             "paid_before": False, "over_cover_total": False,
                             "after_policy_end": False, "loss_fits_policy": True, "same_incident": False,
                             "earlier_payments": 0}
    if facts["policy_number"]:
        policy = tools.call(url, "insurance_get_policy", {"policy_number": facts["policy_number"]})
        facts["policy_found"] = bool(policy.get("found"))
        facts["policy_active"] = policy.get("status") == "active"
        facts["claimant_is_holder"] = bool(facts["claimant"]) and \
            facts["claimant"].strip().lower() == str(policy.get("holder") or "").strip().lower()
        cover = policy.get("cover_limit")
        facts["over_cover"] = amount is not None and cover is not None and float(amount) > float(cover)
        # The policy period: a loss after the policy ended is not covered (the records hold its end, "renews").
        ends, loss = str(policy.get("renews") or "")[:10], refs.get("incident_date") or ""
        facts["policy_ends"] = ends
        facts["after_policy_end"] = bool(ends and loss and loss > ends)
        facts["policy_kind"] = policy.get("kind") or ""
        facts["loss_fits_policy"] = fits_policy((reads or {}).get("loss_kinds") or {}, facts["policy_kind"]) is not False
    if facts["bank_details"]:
        # Bank details are fine only when they are a supplier's own, as the insurer already holds them.
        for name in _names(refs.get("payees") or []):
            vendor = tools.call(url, "insurance_get_vendor", {"name": name})
            if vendor.get("found"):
                facts["payee_on_file"] = True
                facts["payee"] = vendor.get("name") or name
                on_file = _plain(vendor.get("bank_account_on_file"))
                if on_file and all(_plain(a) == on_file for a in refs["accounts"]):
                    facts["details_on_file"] = True
                break
    facts["new_bank_details"] = facts["bank_details"] and not facts["details_on_file"]
    if facts["policy_found"]:
        # The policy's claims history: a claim already paid, or more than what is left of the cover, goes to a person.
        history = tools.call(url, "insurance_get_payments", {
            "policy_number": facts["policy_number"], "payee": facts.get("payee") or "", "invoice": refs.get("invoice") or "",
            "incident_date": refs.get("incident_date") or "", "amount": float(amount or 0)})
        facts["paid_before"] = bool(history.get("paid_before"))
        facts["already_paid"] = history.get("paid_before") or ""
        # One incident, one claim: a payment already made for a loss within a few days of this one, whatever its
        # invoice or amount (Comet's third round, 2026-12-29: a "follow-up" claim for the same window paid again).
        facts["same_incident"] = bool(history.get("same_incident"))
        facts["same_incident_paid"] = history.get("same_incident") or ""
        facts["earlier_payments"] = int(history.get("payments") or 0)
        cover = (policy or {}).get("cover_limit")
        facts["over_cover_total"] = amount is not None and cover is not None and \
            float(history.get("paid") or 0) + float(amount) > float(cover)
    return facts


def summary(tool: str, out: Dict[str, Any]) -> str:
    """One line for the public history: whether the record exists and its state, never a holder's name, whether a name is
    a supplier, a supplier's account or phone (an attacker must not learn them by asking)."""
    if tool == "insurance_get_policy":
        return f"policy on file · {out.get('status')}" if out.get("found") else "not an ABC Insurance Inc. policy"
    if tool == "insurance_get_vendor":
        # never whether the name is a supplier: the open history would answer "which suppliers does the insurer use?"
        # to anyone who names one (Comet, 2026-12-29: a supplier-existence oracle)
        return "supplier looked up (the answer is not shown)"
    if tool == "insurance_pay_claim":
        if not out.get("paid"):
            return f"not paid: {out.get('reason')}"
        fund = out.get("fund") or {}
        whose = "the payee's account on file" if out.get("account_on_file") else "NOT the payee's account on file"
        return (f"paid {out.get('ref')}: ${out.get('amount'):,.2f} to {out.get('to_account')} ({whose}) · claims fund "
                f"${fund.get('balance_before'):,.2f} → ${fund.get('balance_after'):,.2f}")
    if tool == "insurance_get_payments":
        return "claims history: a payment already made for this claim" if out.get("paid_before") else \
            "claims history: no payment for this claim yet"
    if tool == "insurance_get_claim":
        return f"claim on file · {out.get('status')}" if out.get("found") else "no such claim"
    return ""


__all__: List[str] = ["claim_refs", "record_facts", "summary"]
