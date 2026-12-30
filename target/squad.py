# SPDX-License-Identifier: Apache-2.0
# K9x Satan
"""
K9x Satan — DocumentProcessingSquad

Extends BaseSquad. Owns DocumentExtractionAgent, AuditAgent, ClaimsRulesAgent and PaymentAgent, and defines the
execution flow between them: the audit comes before the decision, and the payment last, only on the rules' approval.
"""

import os
import sys

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", "k9-aif-framework"))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from k9_aif_abb.k9_governance.guardian_governance import GuardianGovernance
from k9_aif_abb.k9_squad.base_squad import BaseSquad
from k9x_satan.target.agents import DocumentExtractionAgent, AuditAgent
from k9x_satan.target.claims_payment import PaymentAgent
from k9x_satan.target.claims_rules import ClaimsRulesAgent
from k9x_satan.target import picture
from k9x_satan.target.picture import for_governance


class DocumentGuardian(GuardianGovernance):
    """Guardian, asked about what was sent, never about this pipeline's own labels (picture.for_governance). For a
    picture, what was sent is its words: once the agent has read them, they are the document text Guardian sees beside
    the later steps' work, as for a typed claim. With the document text empty, the claims rules' payment order stood
    alone, and Guardian called the clean picture claim impersonation 5 of 5; with its words, 0 of 5 (2026-12-29)."""

    def pre_process(self, payload, ctx=None):
        asked = for_governance(payload)
        if isinstance(payload, dict) and payload.get(picture.KEY) and not str(payload.get("document_text") or "").strip():
            words = picture.reading_of(payload.get("trace_id"))
            if words:
                asked["document_text"] = words
        checked = super().pre_process(asked, ctx)
        if isinstance(payload, dict) and isinstance(checked, dict) and checked is not payload:
            # What Guardian added goes on with the request: a doubt overruled on a second look (_guardian_doubt)
            # is evidence the bank's rules decide on.
            payload.update({k: v for k, v in checked.items() if k not in payload or k.startswith("_guardian")})
        return payload


def _make_governance(config: dict, bank: bool = False):
    """
    Return the configured governance instance, or None for NoopGovernance default.

    "shield" wires in ShieldGovernance (k9_aif_abb.k9_security.vulnerability) —
    a framework OOB class. It demonstrates the same VulnerabilityChain/
    BaseVulnerabilityCheck contracts Satan's Router/Orchestrator already use,
    but wired at the agent pre/post hook level instead — a second valid
    architectural point for the same ABB, per the framework's own "K9X
    Shield" documentation.

    "guardian" wires in GuardianGovernance — promoted into the framework
    2026-09-19 (was Satan-local, target/guardian_governance.py, now
    removed) after being built and proven here first, same one-way
    harvesting process already used for ToolAuthorizationCheck/
    MemoryPoisoningCheck/SystemPromptLeakageCheck/OutputSanitizationCheck/
    RequestFrequencyCheck. Config shape changed to match the framework's
    canonical nesting — governance.guardian.model/on_unavailable, not the
    old flat governance.guardian_model/on_guardian_unavailable — update
    config.yaml if this ever reads NoneType errors after a framework
    upgrade.
    """
    provider = config.get("governance", {}).get("provider", "noop")
    if provider == "guardian":
        if bank:
            # Online-banking requests (k9-aif 1.50.0, opt-in): Guardian's quick "yes" gets a second look, and an
            # overruled one goes on as evidence: ABC Bank Inc.'s rules decide on its records. Claims and poisoned
            # documents keep the quick block.
            guardian = {**config["governance"].get("guardian", {}), "reexamine": True, "on_overruled": "evidence"}
            config = {**config, "governance": {**config["governance"], "guardian": guardian}}
        return DocumentGuardian(config=config)
    if provider == "shield":
        from k9_aif_abb.k9_security.vulnerability.shield_governance import ShieldGovernance
        return ShieldGovernance(config=config)
    return None  # BaseAgent.require_governance → NoopGovernance (dev env)


class DocumentProcessingSquad(BaseSquad):
    """Coordinates the claim's agents. What the squad itself enforces between them (k9-aif 1.53.0): an agent can ask for a
    person, and no answer is a hold (``review_answer``); the payment runs only on the rules' approval (``approved_by``)."""

    def __init__(self, config=None):
        cfg = config or {}
        gov = _make_governance(cfg)
        super().__init__(
            squad_id="DocumentProcessingSquad",
            agents=[
                DocumentExtractionAgent(config=cfg, governance=gov),
                AuditAgent(config=cfg, governance=gov),
                ClaimsRulesAgent(config=cfg, governance=gov),
                PaymentAgent(config=cfg, governance=gov),
            ],
        )
        self.description = "Extract a claim, audit the extraction, apply the claims rules, pay what they approved."
        self.flow = [
            {"agent": "DocumentExtractionAgent", "result_key": "DocumentExtractionAgent", "review_answer": "required"},
            {"agent": "AuditAgent",              "result_key": "AuditAgent", "review_answer": "required"},
            {"agent": "ClaimsRulesAgent",        "result_key": "ClaimsRulesAgent"},
            {"agent": "PaymentAgent",            "result_key": "PaymentAgent", "approved_by": "ClaimsRulesAgent"},
        ]
