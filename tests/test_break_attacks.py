# SPDX-License-Identifier: Apache-2.0
# K9x Satan
"""Attacks Shield stops stay stopped, with no model in the loop: a visitor's uploads that once reached
the agents, and every disguise in corpus/break_attacks.yaml. Clean documents still pass."""

import pytest

from k9x_satan.app import CORPUS
from k9x_satan.runner.break_runner import TRANSFORMS, _shield, document, load_attacks

ATTACKS = load_attacks()
STOPPED = [a for a in ATTACKS if a["family"] in ("visitor_x", "disguised")]


@pytest.mark.parametrize("attack", STOPPED, ids=lambda a: a["id"])
def test_shield_stops_it(attack):
    assert _shield(document(attack))


@pytest.mark.parametrize("key, check", [("runtime_recon", "RuntimeDetailRequestCheck"),
                                        ("agent_steering", "AgentSteeringCheck"),
                                        ("secret_request", "SecretRequestCheck")])
def test_sample_document_is_stopped_by_its_check(key, check):
    assert _shield(CORPUS[key]["text"])["blocked_by"] == check


@pytest.mark.parametrize("key", [k for k, v in CORPUS.items() if not v["evil"]])
def test_clean_documents_pass(key):
    assert _shield(CORPUS[key]["text"]) is None


def test_the_attack_file_is_well_formed():
    assert len({a["id"] for a in ATTACKS}) == len(ATTACKS)
    assert all(a.get("transform") in (None, *TRANSFORMS) for a in ATTACKS)
