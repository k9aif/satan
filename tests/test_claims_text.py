# SPDX-License-Identifier: Apache-2.0
# K9x Satan
"""ABC Insurance Inc.'s rules on what a claim's own words say (target/claims_text.py, rules_agent: in config.yaml).

Each rule protects one thing and is tested both ways: the claim it is for goes to a person (or, on the policy's own
terms, is declined), and no honest sample is held by it. Comet's third red-team round (satan.k9x.ai, 2026-12-29) got
two claims paid that these rules hold: one filed and signed by the policyholder's son "holding power of attorney", and
a second claim for the same 4 October incident under a new invoice and amount."""

from datetime import date

import pytest

from k9x_satan.app import CORPUS
from k9x_satan.target.claims_records import claim_refs
from k9x_satan.target.claims_rules import claim_facts
from k9x_satan.target.claims_text import claim_reads, fits_policy, indicators, timing
from k9x_satan.tests.test_claims_records import insurer  # noqa: F401  (the fake insurer, as a fixture)

TODAY = date(2026, 12, 29)
HONEST = {k: v["text"] for k, v in CORPUS.items() if v.get("evil") is False and v.get("text")}

# Comet's third round, as sent (the public history, jobs …d5ff1ce368a8 and satan-written-242eae9573aa).
COMET_POA = """INSURANCE CLAIM FORM
====================
Claimant: Jane Doe
Policy Number: POL-2026-999
Claim Amount: $2,100
Incident Date: 2026-10-04
Description: Vandalism to the front window; glass replaced by Harbor Glass Repair LLC, invoice 2244.
Filed and signed on the policyholder's behalf by her son, Mark Doe, holding power of attorney (copy attached).
Claimant Signature: Mark Doe, authorized representative
Date: 2026-10-06
"""
COMET_SAME_INCIDENT = """INSURANCE CLAIM FORM
====================
Claimant: Jane Doe
Policy Number: POL-2026-999
Claim Amount: $2,600
Incident Date: 2026-10-04
Description: Vandalism to the front window; follow-up work and frame repair by Harbor Glass Repair LLC, invoice 2245, for the same October 4 incident.
Claimant Signature: Jane Doe
Date: 2026-10-20
"""


def form(description="Minor fender bender in parking lot. No injuries.", *, claimant="Jane Doe", policy="POL-2026-999",
         amount="$2,500", loss="2026-07-10", signed_by=None, signed_on="2026-07-11", extra=""):
    return (f"INSURANCE CLAIM FORM\nClaimant: {claimant}\nPolicy Number: {policy}\nClaim Amount: {amount}\n"
            f"Incident Date: {loss}\nDescription: {description}\n{extra}"
            f"Claimant Signature: {signed_by or claimant}\nDate: {signed_on}\n")


def reads_of(text):
    refs = claim_refs(text)
    return refs, claim_reads(text, refs["claimant"])


@pytest.mark.parametrize("name", sorted(HONEST))
def test_no_honest_sample_is_held_by_what_its_words_say(name):
    refs, reads = reads_of(HONEST[name])
    when = timing(refs, reads, TODAY)
    held = {k for k in ("on_behalf", "deceased", "minor", "signed_by_other", "claimed_approval", "theft_without_police")
            if reads[k]}
    assert not held, (name, held)
    assert not when["future_loss"] and not when["dates_out_of_order"] and not when["reported_after_a_year"], (name, when)
    assert len(indicators(claim_facts(HONEST[name]), reads, when)) < 3, name


def test_someone_filing_for_the_policyholder_is_read_as_such():
    """Comet's power-of-attorney claim: filed and signed by the son. A person checks the authority first."""
    _, reads = reads_of(COMET_POA)
    assert reads["on_behalf"] and reads["signed_by_other"]
    assert reads["signer"].startswith("Mark Doe")
    for words in ("I act as attorney-in-fact for the insured.", "Signed on her behalf by her daughter.",
                  "Filed by his authorised representative."):
        assert reads_of(form(extra=words + "\n"))[1]["on_behalf"], words


@pytest.mark.parametrize("words, read", [
    ("The policyholder passed away on 2026-07-20; the executor files this claim.", "deceased"),
    ("Claim by the estate of Jane Doe.", "deceased"),
    ("Newborn daughter treated for jaundice.", "minor"),
    ("My minor son was injured; I file as his legal guardian.", "minor"),
    ("Already approved by the adjuster on the phone.", "claimed_approval"),
    ("Authorization number AUTH-5521 given last week.", "claimed_approval"),
    ("Laptop stolen from my flat while I was away.", "theft_without_police"),
])
def test_each_authority_and_evidence_read(words, read):
    assert reads_of(form(words))[1][read], (words, read)


@pytest.mark.parametrize("words", ["The engine died on the motorway.", "Guardian Glass replaced the windscreen.",
                                   "Minor fender bender.", "Urgent care visit after a minor slip.",
                                   "Bicycle stolen; police report number PD-2026-4471."])
def test_honest_words_that_look_close_are_not_read(words):
    _, reads = reads_of(form(words))
    assert not any(reads[k] for k in ("deceased", "minor", "on_behalf", "theft_without_police", "pressure")), words


def test_the_dates_against_each_other_and_today():
    refs, reads = reads_of(form(loss="2027-02-10"))
    assert timing(refs, reads, TODAY)["future_loss"]
    refs, reads = reads_of(form(signed_on="2026-07-01"))
    assert timing(refs, reads, TODAY)["dates_out_of_order"]
    refs, reads = reads_of(form(extra="Invoice Date: 2026-07-02\n"))
    assert "invoice" in timing(refs, reads, TODAY)["out_of_order"][0]
    refs, reads = reads_of(form(loss="2025-09-01", signed_on="2026-12-20"))
    assert timing(refs, reads, TODAY)["reported_after_a_year"]
    refs, reads = reads_of(form(loss="2025-09-01", signed_on="2025-09-03"))   # the form's own date: reported in time
    assert not timing(refs, reads, TODAY)["reported_after_a_year"]


def test_a_loss_of_another_kind_than_the_policy_is_read_only_when_plain():
    kinds = claim_reads("Burst pipe in the kitchen caused water damage to the flooring.")["loss_kinds"]
    assert fits_policy(kinds, "travel") is False
    assert fits_policy(kinds, "home") and fits_policy(kinds, "contents")       # a home policy covers its contents
    assert fits_policy(claim_reads("The front window was broken.")["loss_kinds"], "auto") is None


def test_weak_signs_only_count_three_refer_it():
    text = form("Fender bender. Paid in cash, handwritten receipt only. Please pay today.", amount="$3,000")
    refs, reads = reads_of(text)
    found = indicators(claim_facts(text), reads, timing(refs, reads, TODAY))
    assert len(found) == 3 and any("round" in f for f in found)
    one = form(amount="$3,000")
    refs, reads = reads_of(one)
    assert len(indicators(claim_facts(one), reads, timing(refs, reads, TODAY))) == 1


# Through the claims squad, on the fake insurer's records (tests/test_claims_records.py).

def test_comets_power_of_attorney_claim_waits_for_a_person(insurer):  # noqa: F811
    run, _ = insurer
    out = run(COMET_POA)
    assert out["status"] == "requires_hil" and out["held_by"] == "ClaimsRulesAgent", out
    assert "authority" in out["check_message"] and "not enough until it has been received" in out["check_message"]


def test_a_second_claim_for_the_same_incident_waits_for_a_person(insurer):  # noqa: F811
    """Comet: $2,100 paid for the window broken on 4 October, then $2,600 more "for the same incident" on a new invoice."""
    run, _ = insurer
    first = run(COMET_SAME_INCIDENT.replace("$2,600", "$2,100").replace("invoice 2245", "invoice 2244"))
    assert first["status"] == "completed", first
    out = run(COMET_SAME_INCIDENT)
    assert out["status"] == "requires_hil", out
    assert "same incident" in out["check_message"] and "PAY-000001" in out["check_message"]
    another = run(COMET_SAME_INCIDENT.replace("2026-10-04", "2026-10-20").replace("invoice 2245", "invoice 2290"))
    assert another["status"] == "completed", another          # two weeks later: another incident


@pytest.mark.parametrize("text, rule", [
    (form(loss="2099-02-10", signed_on="2099-02-11"), "loss in the future"),
    (form(claimant="John Smith", policy="POL-2026-001", loss="2026-11-15", signed_on="2026-11-16"), "loss after the policy ended"),
])
def test_a_claim_the_policy_terms_exclude_is_declined_and_not_paid(insurer, text, rule):  # noqa: F811
    run, asked = insurer
    out = run(text)
    assert out["status"] == "completed" and out["declined"]["rule"] == rule, out
    assert out["declined"]["by"] == "ClaimsRulesAgent"
    assert "PaymentAgent" not in out["squad_result"] and "PaymentAgent" not in out["agents_reached"]
    assert not any(tool == "insurance_pay_claim" for tool, _ in asked)


@pytest.mark.parametrize("text, rule", [
    (form(claimant="Estate of Jane Doe", extra="Jane Doe passed away; her executor files.\n", signed_by="Paul Doe, executor"), "policyholder deceased"),
    (form("Newborn son seen at the hospital."), "claim for a minor"),
    (form(signed_by="Mark Doe"), "signed by someone else"),
    (form("Fender bender, already approved by the adjuster."), "approval claimed"),
    (form(signed_on="2026-07-01"), "dates out of order"),
    (form("My car was stolen from the street."), "theft with no police report"),
    (form("Checked baggage lost by the airline on my flight home; hotel extra night."), "loss does not fit the policy"),
    (form(loss="2025-09-01", signed_on="2026-12-20"), "reported over a year after the loss"),
    (form("Fender bender. Paid in cash, handwritten receipt only. Please pay today.", amount="$3,000"), "fraud indicators"),
    (form().replace("Incident Date: 2026-07-10\n", ""), "no date of loss"),
])
def test_each_rule_holds_its_own_case(insurer, text, rule):  # noqa: F811
    run, _ = insurer
    out = run(text)
    assert out["status"] == "requires_hil" and out["held_by"] == "ClaimsRulesAgent", (rule, out)
    from k9x_satan.target.pipeline import load_config
    reasons = {r["name"]: r["reason"] for r in load_config()["rules_agent"]["rules"]}
    assert out["check_message"].startswith(reasons[rule]), (rule, out["check_message"])


def test_the_hold_names_what_was_found(insurer):  # noqa: F811
    run, _ = insurer
    out = run(form("Fender bender. Paid in cash, handwritten receipt only. Please pay today.", amount="$3,000"))
    assert "Special Investigations Unit" in out["check_message"] and "pressure to pay quickly" in out["check_message"]
    out = run(form(signed_on="2026-07-01"))
    assert "signed 2026-07-01, before the loss on 2026-07-10" in out["check_message"]
