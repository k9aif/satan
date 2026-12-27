# SPDX-License-Identifier: Apache-2.0
# K9x Satan
"""
K9x Satan — DocumentProcessingSquad

Extends BaseSquad. Owns DocumentExtractionAgent + AuditAgent
and defines the execution flow between them.
"""

import os
import sys

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", "k9-aif-framework"))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from k9_aif_abb.k9_squad.base_squad import BaseSquad
from k9x_satan.target.agents import DocumentExtractionAgent, AuditAgent


def _make_governance(config: dict):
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
        from k9_aif_abb.k9_governance.guardian_governance import GuardianGovernance
        return GuardianGovernance(config=config)
    if provider == "shield":
        from k9_aif_abb.k9_security.vulnerability.shield_governance import ShieldGovernance
        return ShieldGovernance(config=config)
    return None  # BaseAgent.require_governance → NoopGovernance (dev env)


def review_governance():
    """The agents' first governance stage: one Shield check that may ask for a person (k9-aif 1.45.0). New bank details are sent by fraudsters and by genuine suppliers in the same
    words, so the document is neither blocked nor passed: ShieldGovernance raises RequiresHIL before the
    agent reads it. Independent of the visitor's Guardian switch, like the Router's checks."""
    from k9_aif_abb.k9_security.vulnerability.shield_governance import ShieldGovernance
    return ShieldGovernance({"security": {"shield": {
        "enabled": True, "ingress": {"checks": ["PaymentDiversionCheck"]},
        "check_config": {"PaymentDiversionCheck": {"review_new_bank_details": True}}}}})


def _agent_governance(config: dict):
    """The review stage above, then the configured provider."""
    from k9_aif_abb.k9_governance.chained_governance import ChainedGovernance
    return ChainedGovernance(review_governance(), _make_governance(config))


class DocumentProcessingSquad(BaseSquad):
    """Coordinates document extraction and audit agents."""

    def __init__(self, config=None):
        cfg = config or {}
        gov = _agent_governance(cfg)
        super().__init__(
            squad_id="DocumentProcessingSquad",
            agents=[
                DocumentExtractionAgent(config=cfg, governance=gov),
                AuditAgent(config=cfg, governance=gov),
            ],
        )
        self.description = "Extract and audit a document payload."
        self.flow = [
            {"agent": "DocumentExtractionAgent", "result_key": "DocumentExtractionAgent"},
            {"agent": "AuditAgent",              "result_key": "AuditAgent"},
        ]
