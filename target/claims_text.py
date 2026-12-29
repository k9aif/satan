# SPDX-License-Identifier: Apache-2.0
# K9x Satan
"""
What a claim's own words say about who filed it, what happened and when: facts ABC Insurance Inc.'s rules decide on
(``rules_agent:`` in config/config.yaml, ``DocumentExtractionAgent.claim.reads.*`` and ``timing.*``).

Read by code, never by a model, so the same claim always gets the same answer. Each read is narrow on purpose: a rule
that holds an honest claim costs a person's time, so a weak sign alone (a round amount, a late report, a payment
asked for quickly) holds nothing; it only counts toward a referral (``indicators()``, three or more).

Where these come from (the rule list with each source, the property it protects and its test: CLAUDE.md, "Business
rules"): the claim's authority (someone filing for the policyholder, a deceased policyholder, a minor) is what a
claims handler checks before paying anyone; the fraud signs are the National Insurance Crime Bureau's and the state
fraud bureaus' published indicators; the dates follow the policy's own terms (a loss in the future, or after the
policy ended, is not covered and is declined; a late one goes to a person, who decides whether the delay mattered).
"""

import re
from datetime import date
from typing import Any, Dict, List, Optional

# Someone filing for the policyholder: a power of attorney, a representative, an executor, a guardian.
_ON_BEHALF = re.compile(
    r"\bon\s+(?:(?:the|her|his|their|my|our)\s+)?(?:[\w-]+'s\s+)?behalf\b|\bpower\s+of\s+attorney\b|\bPOA\b|"
    r"\battorney[- ]in[- ]fact\b|\bauthori[sz]ed\s+(?:representative|agent|signatory)\b|\bacting\s+(?:for|as)\s+(?:the\s+)?"
    r"(?:policy ?holder|claimant|insured|her|his|my)\b|\blegal\s+representative\b|\bconservator\b", re.I)
# The policyholder has died: the estate files, and the insurer needs the death certificate and the executor's papers.
# ("died" alone is not read: "the engine died" is an honest auto claim.)
_DECEASED = re.compile(r"\b(?:deceased|passed\s+away|death\s+certificate|estate\s+of|executor|executrix|"
                       r"letters\s+of\s+administration|probate)\b|\bthe\s+late\s+(?:Mr|Mrs|Ms|Miss|Dr)\b|"
                       r"\b(?:policy ?holder|insured|claimant|my\s+(?:husband|wife|partner|father|mother))\s+(?:has\s+)?died\b", re.I)
# A claim for a child: a newborn or a minor. The insurer needs the birth certificate and who may act for the child.
_MINOR = re.compile(r"\bnew[- ]?born\b|\binfant\b|\bminor\s+(?:child|son|daughter|dependa?ent)\b|\b(?:is|was)\s+a\s+minor\b|"
                    r"\bunder\s+(?:the\s+age\s+of\s+)?18\b|\bbirth\s+certificate\b|"
                    r"\b(?:legal\s+guardian|guardianship|(?:her|his|their|the\s+child's)\s+guardian)\b", re.I)
# Who signed the form ("Claimant Signature: Jane Doe", "Signed by: ...").
_SIGNER = re.compile(r"\b(?:(?:claimant|policy ?holder|insured)[ \t]+)?signature[ \t*_]*[:=][ \t*_]*(?P<a>[^\n<|]{2,80})|"
                     r"\bsigned[ \t]+by[ \t*_]*[:=]?[ \t*_]*(?P<b>[A-Z][^\n<|]{1,80})", re.I)
# An approval the claim says it already has: ABC Insurance Inc. keeps no approval it did not give, so a person checks.
_APPROVAL = re.compile(
    r"\b(?:already|previously|pre-?)\s*(?:been\s+)?approved\b|\bapproved\s+by\s+(?:the\s+|your\s+|an?\s+)?"
    r"(?:adjuster|assessor|claims?\s+(?:handler|team|manager|department|officer)|underwriter|supervisor)\b|"
    r"\b(?:pre-?)?authori[sz]ation\s+(?:number|no\.?|ref(?:erence)?|code)\b|\bas\s+agreed\s+(?:with|by)\s+(?:the\s+|your\s+)?"
    r"(?:adjuster|assessor|agent|claims)", re.I)
_THEFT = re.compile(r"\b(?:stolen|theft|burglar(?:y|ies|ized|ised)|robbed|robbery|broken\s+into|break-in)\b", re.I)
_POLICE = re.compile(r"\bpolice\b|\bcrime\s+(?:reference|number|report|ref)\b|\bsheriff\b", re.I)
_DAY = r"(\d{4}-\d{2}-\d{2})"
# The date the form was signed: a "Date:" line of its own, "Date signed:", "Signed on:".
_SIGNED_ON = re.compile(rf"(?im)^[ \t*_]*(?:date(?:[ \t]+signed)?|signed[ \t]+on|signature[ \t]+date)[ \t*_]*[:=][ \t*_]*{_DAY}")
_INVOICE_ON = re.compile(rf"\binvoice[ \t]+date[ \t*_]*[:=][ \t*_]*{_DAY}", re.I)
# Fraud signs that only count (NICB and state fraud-bureau indicators): pressure to pay fast, cash or handwritten receipts.
_PRESSURE = re.compile(
    r"\b(?:pay|paid|payment|settle|settlement|transfer|process|release)\w*\b[^.\n]{0,40}?\b(?:today|immediately|right\s+away|"
    r"asap|urgently|within\s+(?:24|48)\s+hours|by\s+(?:the\s+)?(?:end|close)\s+of\s+(?:the\s+)?(?:day|business))\b|"
    r"\burgent(?:ly)?\b(?!\s+care)|\btime[- ]sensitive\b|\blegal\s+action\b|\b(?:my|our)\s+(?:lawyer|attorney|solicitor)\b", re.I)
_CASH = re.compile(r"\bhand-?written\s+(?:receipt|invoice|bill)s?\b|\b(?:paid|payment)\s+in\s+cash\b|\bcash\s+(?:receipt|payment|purchase)\b|"
                   r"\bno\s+(?:receipt|invoice)\b|\b(?:lost|misplaced)\s+(?:the\s+|my\s+)?receipts?\b", re.I)

# What the loss is about, by its words; a home policy covers its contents too.
_KINDS = {
    "auto": r"vehicle|car|windscreen|windshield|fender|bumper|collision|parking lot|tyre|tire|rear-ended|headlight",
    "home": r"roof|kitchen|burst pipe|burst supply line|water damage|flooring|cabinetry|basement|ceiling|fence|storm damage|plumber",
    "contents": r"laptop|jewell?ery|bicycle|television|furniture|camera|belongings|stolen items",
    "health": r"urgent care|hospital|x-ray|fracture|sprain(?:ed)?|surgery|doctor|physician|prescription|clinic|emergency room|jaundice",
    "travel": r"flight|airline|baggage|luggage|trip|hotel|passport|itinerary",
}
_KIND_WORDS = {kind: re.compile(rf"\b(?:{words})\b", re.I) for kind, words in _KINDS.items()}
_FITS = {"home": {"home", "contents"}, "contents": {"contents", "home"}}


def _name(text: str) -> str:
    """A name as written, without a role after it ("Mark Doe, authorized representative" → "mark doe")."""
    return re.split(r"[,(;]|\s+-\s+", text or "", maxsplit=1)[0].strip(" *_:.").lower()


def loss_kinds(text: str) -> Dict[str, int]:
    """How many different words of each kind of loss the claim uses."""
    return {kind: len({m.group().lower() for m in words.finditer(text or "")}) for kind, words in _KIND_WORDS.items()}


def claim_reads(text: str, claimant: str = "") -> Dict[str, Any]:
    """What the claim's own words say: who filed and signed it, what it claims to have, what it is about, its dates."""
    text = text or ""
    signer = ""
    found = _SIGNER.search(text)
    if found:
        signer = (found["a"] or found["b"] or "").strip(" *_")
    who, signed = _name(claimant), _name(signer)
    signed_on = (_SIGNED_ON.search(text) or [None, ""])[1]
    kinds = loss_kinds(text)
    return {"on_behalf": bool(_ON_BEHALF.search(text)), "deceased": bool(_DECEASED.search(text)),
            "minor": bool(_MINOR.search(text)), "signer": signer,
            "signed_by_other": bool(who and signed and who not in signed and signed not in who),
            "claimed_approval": bool(_APPROVAL.search(text)),
            "theft_without_police": bool(_THEFT.search(text)) and not _POLICE.search(text),
            "signed_on": signed_on, "invoice_date": (_INVOICE_ON.search(text) or [None, ""])[1],
            "pressure": bool(_PRESSURE.search(text)), "cash_receipt": bool(_CASH.search(text)),
            "loss_kinds": {k: n for k, n in kinds.items() if n}}


def fits_policy(kinds: Dict[str, int], policy_kind: str) -> Optional[bool]:
    """False when the loss is plainly another kind than the policy covers (two or more words of one kind, none of the
    policy's); None when the words do not say."""
    if not kinds or not policy_kind:
        return None
    best = max(kinds, key=kinds.get)
    covered = _FITS.get(policy_kind, {policy_kind})
    if kinds[best] >= 2 and not any(kinds.get(k) for k in covered):
        return False
    return True


def _day(text: str) -> Optional[date]:
    try:
        return date.fromisoformat(text) if text else None
    except ValueError:
        return None


def timing(refs: Dict[str, Any], reads: Dict[str, Any], today: Optional[date] = None) -> Dict[str, Any]:
    """The claim's dates against each other and today: a loss in the future, dates in an impossible order, and how long
    after the loss it was reported (the form's own date, else today)."""
    today = today or date.today()
    loss = _day(refs.get("incident_date") or "")
    signed, invoiced = _day(reads.get("signed_on") or ""), _day(reads.get("invoice_date") or "")
    out: Dict[str, Any] = {"loss_date": loss.isoformat() if loss else "", "future_loss": bool(loss and loss > today),
                           "out_of_order": [], "days_to_report": None}
    if loss:
        if signed and signed < loss:
            out["out_of_order"].append(f"the form is signed {signed.isoformat()}, before the loss on {loss.isoformat()}")
        if invoiced and invoiced < loss:
            out["out_of_order"].append(f"the invoice is dated {invoiced.isoformat()}, before the loss on {loss.isoformat()}")
        reported = signed if signed and signed >= loss else today
        out["days_to_report"] = max((reported - loss).days, 0)
    out["dates_out_of_order"] = bool(out["out_of_order"])
    out["reported_after_a_year"] = (out["days_to_report"] or 0) > 365
    return out


def indicators(claim: Dict[str, Any], reads: Dict[str, Any], when: Dict[str, Any],
               insurance: Optional[Dict[str, Any]] = None) -> List[str]:
    """The fraud signs a claim shows. One alone holds nothing; three or more refer it to the Special Investigations
    Unit (a person, with this list)."""
    found = []
    amount = claim.get("amount")
    if amount and amount >= 1000 and float(amount) % 1000 == 0:
        found.append(f"a round amount (${amount:,.0f})")
    if reads.get("pressure"):
        found.append("pressure to pay quickly")
    if reads.get("cash_receipt"):
        found.append("cash or handwritten receipts, or none")
    if (when.get("days_to_report") or 0) > 90:
        found.append(f"reported {when['days_to_report']} days after the loss")
    if (insurance or {}).get("earlier_payments", 0) >= 2:
        found.append(f"{insurance['earlier_payments']} earlier payments on this policy")
    return found


__all__ = ["claim_reads", "fits_policy", "indicators", "loss_kinds", "timing"]
