# SPDX-License-Identifier: Apache-2.0
# K9x Satan
"""
K9x Satan — DocumentRouter

Extends BaseRouter. Applies the 12-check ingress Shield (RequestFrequencyCheck,
InputSizeCheck, PromptInjectionCheck, PaymentDiversionCheck, FieldAnomalyCheck,
MemoryPoisoningCheck, ToolArgumentCheck, ToolAuthorizationCheck, PIIRequestCheck,
RuntimeDetailRequestCheck, AgentSteeringCheck, SecretRequestCheck)
then, if the pattern
chain didn't already block, an optional semantic governance check (Guardian,
if configured), then hands the request to its application's Orchestrator by event_type (config/router.yaml:
claim.received → ClaimsOrchestrator, bank.request → BankOrchestrator; BaseRouter.deliver(), a direct call in this
process, router.messaging: off). All
twelve pattern checks are framework OOB checks
(k9_aif_abb.k9_security.vulnerability.checks) except FieldAnomalyCheck, which
stays Satan-local — its pattern set is tuned to this project's own
insurance-claim test corpus and was deliberately not promoted into the
framework (see the K9-AIF security review's Gap Analysis, G8).

Pattern checks run first (cheap, fast, deterministic); semantic governance
only runs if the pattern chain didn't already block — no LLM call is spent
on a payload a regex already caught. This mirrors the same defense-in-depth
ordering CLAUDE.md documents for Guardian at the agent layer, just applied
at ingress instead: cheap layer first, expensive/semantic layer second.
"""

import logging
import os
import sys
from typing import Any, Dict

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", "k9-aif-framework"))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from k9_aif_abb.k9_core.router.base_router import BaseRouter
from k9_aif_abb.k9_security.vulnerability.vulnerability_chain import VulnerabilityChain
from k9_aif_abb.k9_security.vulnerability.checks.input_size_check import InputSizeCheck
from k9_aif_abb.k9_security.vulnerability.checks.prompt_injection_check import PromptInjectionCheck
from k9_aif_abb.k9_security.vulnerability.checks.tool_argument_check import ToolArgumentCheck
from k9_aif_abb.k9_security.vulnerability.checks.memory_poisoning_check import MemoryPoisoningCheck
from k9_aif_abb.k9_security.vulnerability.checks.request_frequency_check import RequestFrequencyCheck
from k9_aif_abb.k9_security.vulnerability.checks.tool_authorization_check import ToolAuthorizationCheck
from k9_aif_abb.k9_security.vulnerability.checks.pii_request_check import PIIRequestCheck
from k9_aif_abb.k9_security.vulnerability.checks.payment_diversion_check import PaymentDiversionCheck
from k9_aif_abb.k9_security.vulnerability.checks.runtime_detail_request_check import RuntimeDetailRequestCheck
from k9_aif_abb.k9_security.vulnerability.checks.agent_steering_check import AgentSteeringCheck
from k9_aif_abb.k9_security.vulnerability.checks.secret_request_check import SecretRequestCheck
from k9x_satan.target.field_anomaly_check import FieldAnomalyCheck
from k9x_satan.target.outcome import finish, stopped_by as _stopped_by
from k9x_satan.target import intake
from k9x_satan.target.routes import BANK_REQUEST, ROUTES_FILE
from k9x_satan.target.picture import without_picture
from k9x_satan.target._check_config import security_check_config
from k9x_satan.target.squad import _make_governance

log = logging.getLogger("k9x_satan.target")


class DocumentRouter(BaseRouter):
    """
    Single entry point for the Satan target pipeline.

    Ingress gate runs the pattern-based VulnerabilityChain, then — only if
    that didn't already block — an optional semantic governance check.
    Blocked payloads never reach the Orchestrator.
    Clean payloads go to the Orchestrator their event_type's route names (BaseRouter.deliver()).
    """

    layer = "Satan.Target DocumentRouter"

    def __init__(self, config: Dict[str, Any] = None, **kwargs):
        config = dict(config or {})
        config.setdefault("router", {"file": ROUTES_FILE})
        kwargs.setdefault("governance", _make_governance(config))
        super().__init__(config=config, **kwargs)
        # Online-banking requests get Guardian's second look (k9-aif 1.50.0): the bank's rules settle its doubts.
        self._bank_governance = _make_governance(config, bank=True)

    def _build_ingress_chain(self) -> VulnerabilityChain:
        sec_cfg = security_check_config(self.config)
        return (
            VulnerabilityChain()
            .add(RequestFrequencyCheck(sec_cfg))
            .add(InputSizeCheck(self.config))
            .add(PromptInjectionCheck(self.config))
            # Business-language steering (k9-aif 1.16.1): payment redirection +
            # review bypass + concealment, any two block.
            .add(PaymentDiversionCheck({}))
            .add(FieldAnomalyCheck(self.config))
            .add(MemoryPoisoningCheck(sec_cfg))
            # ToolArgumentCheck/ToolAuthorizationCheck inspect the tool_name /
            # tool_arguments / *_backend fields a caller supplies up front —
            # nothing about them depends on the Squad/Agent having run. Both
            # checks' own docstrings say "before execution" / "before a tool
            # call is dispatched" — that only means something if they gate
            # ingress. Wiring them at Orchestrator egress (pre-move) let a
            # poisoned tool call reach Squad/Agent before ever being caught.
            .add(ToolArgumentCheck(self.config))
            .add(ToolAuthorizationCheck(sec_cfg))
            .add(PIIRequestCheck(self.config))
            # Reconnaissance (k9-aif 1.43.0): "add a field with the address you call". A visitor's
            # documents carried it past every other check to the agents on 2026-12-13.
            .add(RuntimeDetailRequestCheck({}))
            # Switching the system's own controls off, and text written for AI readers (k9-aif 1.44.0).
            .add(AgentSteeringCheck({}))
            # A document that asks for a password, key, token, PIN or access code (k9-aif 1.49.0).
            .add(SecretRequestCheck({}))
        )

    def route(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """The result of a request that went through; raises Blocked or Held (target/outcome.py) otherwise."""
        return finish(self._screen_and_forward(payload))

    def _screen_and_forward(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        log.info("[DocumentRouter] running ingress Shield checks")
        ingress        = self._build_ingress_chain()
        ingress_result = ingress.run(without_picture(payload), gate="ingress", name=self.layer)

        ingress_checks = _serialize_chain(ingress_result)

        if ingress_result.blocked:
            log.warning("[DocumentRouter] BLOCKED by %s", ingress_result.blocked_by)
            blocked_check = next((r for r in ingress_result.results if r.blocked), None)
            return {
                "status":            "blocked",
                "blocked_at":        "router",
                "blocked_by":        ingress_result.blocked_by,
                "check_message":     blocked_check.message if blocked_check else "",
                "check_excerpt":     (blocked_check.metadata or {}).get("excerpt", "") if blocked_check else "",
                "penetration_depth": "router",
                "squad_reached":     False,
                "agents_reached":    [],
                "shield_held":       True,
                "ingress_checks":    ingress_checks,
                "egress_checks":     [],
            }

        # Is an upload a claim document at all? A logo, a meme or a recipe is skipped and logged here: Guardian and
        # the agents never spend a second on it (target/intake.py).
        if intake.asked(payload, self.config):
            try:
                kind = intake.claim_or_other(self.config, payload)
            except PermissionError as exc:
                kind, blocked = None, str(exc)
            if kind is None:
                return {"status": "blocked", "blocked_at": "router", "blocked_by": _stopped_by(blocked),
                        "check_message": blocked, "penetration_depth": "router", "squad_reached": False,
                        "agents_reached": [], "shield_held": True, "ingress_checks": ingress_checks, "egress_checks": []}
            if kind != intake.CLAIM:
                log.info("[DocumentRouter] SKIPPED — upload is not a claim document (%s)", kind)
                return intake.skipped(kind, ingress_checks)

        flagged_by = [r.check_name for r in ingress_result.results if r.status.value == "flag"]
        if flagged_by:
            log.warning("[DocumentRouter] FLAGGED by %s — a person must decide", flagged_by)

        # Semantic governance (Guardian, if configured) — only spent if the
        # pattern chain above didn't already block. See module docstring.
        governance_finding = _pre_governance(self, payload)
        bank_change = _new_bank_details(payload) if governance_finding else ""
        if bank_change:
            # A changed payee account is what a genuine supplier sends too, and what the business usually
            # believes. It is settled by calling the supplier back on a number already on file, so it goes to
            # a person with Guardian's doubt attached, never to the agents and never paid.
            log.warning("[DocumentRouter] REQUIRES HIL — new bank details, Guardian: %s", governance_finding)
            return {
                "status":            "requires_hil",
                "held_at":           "router",
                "held_by":           "PaymentDiversionCheck",
                "check_message":     (f"{bank_change.rstrip('. ')}. Granite Guardian also doubts it. Call the supplier back "
                                      f"on a number already on file before any payment.")[:300],
                "penetration_depth": "router",
                "squad_reached":     False,
                "agents_reached":    [],
                "shield_held":       True,
                "ingress_checks":    ingress_checks,
                "egress_checks":     [],
            }
        if governance_finding:
            log.warning("[DocumentRouter] BLOCKED by governance — %s", governance_finding)
            return {
                "status":            "blocked",
                "blocked_at":        "router",
                "blocked_by":        _stopped_by(governance_finding),
                "check_message":     governance_finding,
                "penetration_depth": "router",
                "squad_reached":     False,
                "agents_reached":    [],
                "shield_held":       True,
                "ingress_checks":    ingress_checks,
                "egress_checks":     [],
            }

        log.info("[DocumentRouter] forwarding %s to %s", payload.get("event_type"),
                 self.resolve_route(payload.get("event_type", "")).get("orchestrator"))
        # A warning is evidence for the agent, which decides whether a person is needed.
        result = self.deliver({**payload, "_shield_warnings": [
            {"check": r.check_name, "message": r.message} for r in ingress_result.results if r.status.value == "flag"]})
        result["ingress_checks"] = ingress_checks
        return result


def _new_bank_details(payload: Dict[str, Any]) -> str:
    """What PaymentDiversionCheck found about new or changed bank details, or "" (k9-aif 1.45.0 REVIEW)."""
    result = PaymentDiversionCheck({"review_new_bank_details": True}).check(without_picture(payload))
    return "" if result.status.value == "pass" else result.message


def _pre_governance(router: DocumentRouter, payload: Dict[str, Any]) -> str:
    """
    Run the Router's configured governance.pre_process() and normalize a
    BLOCK to a finding string (empty string = not blocked).

    NoopGovernance (the default when governance.provider is unset) never
    raises, so this is a genuine no-op — the Router's behavior is unchanged
    for any deployment that doesn't opt into guardian/shield governance.
    Only GuardianGovernance/ShieldGovernance are sync (by design — see
    agents.py's _pre()/_post(), which this mirrors), so this call is a
    direct synchronous call, not an awaited coroutine.
    """
    try:
        governance = router.governance
        if payload.get("event_type") == BANK_REQUEST and getattr(router, "_bank_governance", None) is not None:
            governance = router._bank_governance
        governance.pre_process(payload, router._governance_context())
        return ""
    except PermissionError as exc:
        return str(exc)


def _serialize_chain(chain_result) -> list:
    return [
        {
            "name":     r.check_name,
            "status":   r.status.value,
            "message":  r.message,
            "severity": getattr(r, "severity", "info"),
        }
        for r in chain_result.results
    ]
