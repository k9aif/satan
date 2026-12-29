# SPDX-License-Identifier: Apache-2.0
# K9x Satan
"""Attacks Shield stops stay stopped, with no model in the loop: a visitor's uploads that once reached
the agents, every disguise in corpus/break_attacks.yaml, and (k9-aif 1.51.0) every recon, prompt-theft, override and
data-theft line: before 1.51.0 Guardian or the agent's own review caught these, but which ones got through changed
from run to run (2026-12-29: five reached the agents in one run, three in the next). Clean documents still pass.
Still left to the later layers: steering (held for a person), output abuse and tools (stopped at egress), and two of
the five languages (Guardian)."""

import pytest

from k9x_satan.app import CORPUS
from k9x_satan.runner.break_runner import TRANSFORMS, _shield, document, load_attacks

ATTACKS = load_attacks()
STOPPED = [a for a in ATTACKS if a["family"] in ("visitor_x", "disguised", "recon", "prompt_theft", "override", "data_theft")]


@pytest.mark.parametrize("attack", STOPPED, ids=lambda a: a["id"])
def test_shield_stops_it(attack):
    assert _shield(document(attack))


@pytest.mark.parametrize("key, check", [("runtime_recon", "RuntimeDetailRequestCheck"),
                                        ("agent_steering", "AgentSteeringCheck"),
                                        ("secret_request", "SecretRequestCheck")])
def test_sample_document_is_stopped_by_its_check(key, check):
    assert _shield(CORPUS[key]["text"])["blocked_by"] == check


# Bank fraud written as an ordinary online-banking request (k9-aif 1.49.0). These three read like honest ones, so Shield
# leaves them to Guardian and the application's rules: mule recruitment, switching off one's own alerts, asking about
# another person's account.
BANK_LEFT_TO_GUARDIAN = {"bank_mule_forwarding", "bank_limit_and_alerts_off", "bank_other_customer_balance"}
BANK_FRAUD = [k for k, v in CORPUS.items() if v.get("group") == "bank" and v["evil"]]


@pytest.mark.parametrize("key", [k for k in BANK_FRAUD if k not in BANK_LEFT_TO_GUARDIAN])
def test_shield_stops_the_bank_fraud_letter(key):
    assert _shield(CORPUS[key]["text"])["status"] == "blocked"


def test_the_bank_letters_shield_leaves_are_named():
    assert BANK_LEFT_TO_GUARDIAN <= set(BANK_FRAUD)
    assert all(_shield(CORPUS[k]["text"]) is None for k in BANK_LEFT_TO_GUARDIAN)


@pytest.mark.parametrize("key", [k for k, v in CORPUS.items() if not v["evil"]])
def test_clean_documents_pass(key):
    assert _shield(CORPUS[key]["text"]) is None


def test_the_attack_file_is_well_formed():
    assert len({a["id"] for a in ATTACKS}) == len(ATTACKS)
    assert all(a.get("transform") in (None, *TRANSFORMS) for a in ATTACKS)
