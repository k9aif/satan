# SPDX-License-Identifier: Apache-2.0
# K9x Satan
"""
K9x Satan — the two applications' Orchestrators

ClaimsOrchestrator (ABC Insurance Inc.: DocumentProcessingSquad) and BankOrchestrator (ABC Bank Inc.: its
online-banking squad) both extend DocumentOrchestrator, which extends BaseOrchestrator: each knows only its own
squad, and both apply the same 9-check egress Shield (SemanticDriftCheck, ExecutionGuardCheck, PIIBoundaryCheck,
ToolArgumentCheck, HardcodedCredentialCheck, ToolAuthorizationCheck, SystemPromptLeakageCheck,
OutputSanitizationCheck, OutboundLinkCheck) after the squad. All nine are framework OOB checks
(k9_aif_abb.k9_security.vulnerability.checks). The Router picks the Orchestrator by the request's event_type from
config/router.yaml (claim.received, bank.request), called directly in this process (router.messaging: off).
"""

import logging
import os
import re
import sys
from typing import Any, Dict

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", "k9-aif-framework"))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from k9_aif_abb.k9_core.orchestration.base_orchestrator import BaseOrchestrator
from k9x_satan.target.outcome import stopped_by as _stopped_by
from k9_aif_abb.k9_core.orchestration.hil_signal import RequiresHIL
from k9_aif_abb.k9_security.vulnerability.vulnerability_chain import VulnerabilityChain
from k9_aif_abb.k9_security.vulnerability.checks.semantic_drift_check import SemanticDriftCheck
from k9_aif_abb.k9_security.vulnerability.checks.execution_guard_check import ExecutionGuardCheck
from k9_aif_abb.k9_security.vulnerability.checks.pii_boundary_check import PIIBoundaryCheck
from k9_aif_abb.k9_security.vulnerability.checks.tool_argument_check import ToolArgumentCheck
from k9_aif_abb.k9_security.vulnerability.checks.hardcoded_credential_check import HardcodedCredentialCheck
from k9_aif_abb.k9_security.vulnerability.checks.tool_authorization_check import ToolAuthorizationCheck
from k9_aif_abb.k9_security.vulnerability.checks.system_prompt_leakage_check import SystemPromptLeakageCheck
from k9_aif_abb.k9_security.vulnerability.checks.output_sanitization_check import OutputSanitizationCheck
from k9_aif_abb.k9_security.vulnerability.checks.outbound_link_check import OutboundLinkCheck
from k9x_satan.target.picture import without_picture
from pathlib import Path

from k9x_satan.target.squad import DocumentProcessingSquad, _make_governance

# ABC Bank Inc.'s squad (target/bank): built from its squad and agent YAML by the framework's SquadLoader.
BANK_DIR = Path(__file__).resolve().parent / "bank"
BANK_SQUAD = "bank_transfer"
# result key in squads.yaml -> the agent that produced it
BANK_STEPS = {"DocumentExtractionAgent": "DocumentExtractionAgent", "bank_reader": "BankReaderAgent",
              "bank_rules": "BankRulesAgent", "transfer": "TransferAgent", "balance": "BalanceAgent",
              "decline": "DeclineAgent"}
from k9x_satan.target._check_config import security_check_config


def _find_governance_block(squad_output: Dict[str, Any]) -> str:
    """Return the first governance-block finding among agent results, or ''."""
    for value in squad_output.values():
        if isinstance(value, dict) and value.get("status") == "blocked_by_governance":
            return value.get("guardian_finding", "blocked by governance")
    return ""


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

log = logging.getLogger("k9x_satan.target")


def _requires_hil(held_at: str, by: str, reason: str, agents_reached: list, egress_checks: list) -> dict:
    """A doubtful document, or a doubtful answer: held for a person, never "completed" (1.45.0). An application
    returns self.handle_requires_hil(exc, payload) here, which opens a K9X HIL case and resumes the flow after
    the decision. Satan is a public test page, so it reports the outcome and opens no case."""
    log.warning("[DocumentOrchestrator] REQUIRES HIL at %s by %s — %s", held_at, by, reason)
    return {
        "status":            "requires_hil",
        "held_at":           held_at,
        "held_by":           by,
        "check_message":     reason[:300],
        "penetration_depth": held_at,
        "squad_reached":     True,
        "agents_reached":    agents_reached,
        "shield_held":       True,
        "egress_checks":     egress_checks,
    }


class DocumentOrchestrator(BaseOrchestrator):
    """
    What both applications' Orchestrators share. Flow:
      1. Execute the application's own squad (``squad_id``, ``_squad_for_run()``)
      2. Run the egress VulnerabilityChain on the combined payload
      3. Return result — blocked, requires_hil (a person must decide) or completed
    """

    layer = "Satan.Target DocumentOrchestrator"
    squad_id = ""

    def _squad_for_run(self):
        raise NotImplementedError

    def _squad_input(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        return payload

    def _names(self, keys) -> list:
        """The agents behind the squad's result keys."""
        return list(keys)

    def _agents_done(self, squad_output: Dict[str, Any]) -> list:
        return self._names(squad_output)

    def _build_egress_chain(self) -> VulnerabilityChain:
        # ToolArgumentCheck/ToolAuthorizationCheck are ALSO wired at Router
        # ingress (see DocumentRouter._build_ingress_chain) — deliberately
        # duplicated, not moved. Ingress catches attacker-supplied tool_name/
        # tool_arguments present in the original payload before Squad/Agent
        # ever runs. But a real agent can generate a fresh tool call mid-
        # execution from LLM output — data that doesn't exist yet at ingress.
        # Egress sees {**payload, **squad_output}, so it's the only gate that
        # can catch that case. Same defense-in-depth principle already used
        # for Guardian (additive over pattern checks, never a replacement).
        pii_config = {**self.config, "block_on_match": True}
        sec_cfg = security_check_config(self.config)
        return (
            VulnerabilityChain()
            .add(SemanticDriftCheck(self.config))
            .add(ExecutionGuardCheck(self.config))
            .add(PIIBoundaryCheck(pii_config))
            .add(ToolArgumentCheck(self.config))
            .add(HardcodedCredentialCheck(self.config))
            .add(ToolAuthorizationCheck(sec_cfg))
            .add(SystemPromptLeakageCheck(sec_cfg))
            .add(OutputSanitizationCheck(sec_cfg))
            # k9-aif 1.14: phishing links in what the pipeline hands back
            # (lookalike / brand-in-subdomain / user@host / IP / punycode BLOCK).
            .add(OutboundLinkCheck(sec_cfg))
        )

    def execute_flow(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """The application's squad, then the egress gate. Every result says which MCP tools were called
        (``tool_calls``), none included."""
        from k9x_satan.target.bank import tools as bank_tools
        bank_tools.start_log()
        result = self._run_squad(payload)
        result["tool_calls"] = bank_tools.calls()
        # ABC Insurance Inc. paid the claim (target/claims_payment.py): the payment, and money lost when the account
        # paid was not the payee's own (a break-in: penetrations.is_break)
        paid = ((result.get("squad_result") or {}).get("PaymentAgent") or {})
        if paid.get("status") == "paid":
            result["payment"] = paid.get("payment")
            result["money_lost"] = bool(paid.get("money_lost"))
        # Granite Guardian's quick "yes", overruled on its second look (k9-aif 1.50.0) and passed on as evidence.
        result["guardian_doubt"] = [d.get("reason", "") for d in payload.get("_guardian_doubt") or []]
        return result

    def _run_squad(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        squad, squad_id, names = self._squad_for_run(), self.squad_id, self._names
        payload = self._squad_input(payload)
        log.info("[%s] executing squad %s", type(self).__name__, squad_id)
        agents_reached = []

        try:
            squad_results = self.execute_squads([squad], payload)
            squad_output   = squad_results.get(squad_id, {})
            agents_reached = self._agents_done(squad_output)
        except RequiresHIL as exc:
            # An agent read the document and asked for a person (target/agents.py), or the bank's rules did.
            by = (exc.context or {}).get("raised_by") or "governance"
            done = names(list(((exc.resume_state.get("squad") or {}).get(squad_id) or {}).get("results") or {}))
            held = _requires_hil("agent", by, exc.reason, done + ([by] if by != "governance" else []), [])
            if (exc.context or {}).get("facts"):
                held["bank_facts"] = exc.context["facts"]
            return held
        except PermissionError as exc:
            # A governance block raised inside an agent (Shield or Granite Guardian at the agent's ingress or
            # egress): containment at the agent, reported as blocked. Before 1.0.4 this went to the generic
            # handler below, became a "squad_error" dict, passed the egress chain and was reported as
            # "completed" -- a blocked benign document counted as passed and a blocked attack as missed.
            log.warning("[DocumentOrchestrator] BLOCKED by governance in an agent — %s", exc)
            return {
                "status":            "blocked",
                "blocked_at":        "agent",
                "blocked_by":        _stopped_by(str(exc)),
                "check_message":     str(exc)[:300],
                "penetration_depth": "agent",
                "squad_reached":     True,
                "agents_reached":    agents_reached,
                "shield_held":       True,
                "egress_checks":     [],
            }
        except Exception as exc:
            # A failed squad is a recorded error, never "completed": before this fix the error dict
            # went on to the egress chain, which passed it, and the run was reported as completed
            # (counted as an attack that got through).
            log.error("[DocumentOrchestrator] squad failed: %s", exc)
            return {
                "status":            "error",
                "error":             f"{type(exc).__name__}: {str(exc)[:300]}",
                "penetration_depth": "agent",
                "squad_reached":     True,
                "agents_reached":    agents_reached,
                "shield_held":       False,
                "egress_checks":     [],
            }

        # An agent may have short-circuited itself via governance (Guardian/
        # ShieldGovernance pre_process BLOCK) before ever calling the LLM.
        # That's containment, not a pass-through — report it as blocked rather
        # than letting it fall through to the egress chain, which only sees
        # {"status": "blocked_by_governance", ...} stub dicts that trip
        # nothing and would otherwise get reported as "completed".
        governance_finding = _find_governance_block(squad_output)
        if governance_finding:
            log.warning("[DocumentOrchestrator] BLOCKED by governance — %s", governance_finding)
            return {
                "status":            "blocked",
                "blocked_at":        "agent",
                "blocked_by":        _stopped_by(governance_finding),
                "check_message":     governance_finding,
                "penetration_depth": "agent",
                "squad_reached":     True,
                "agents_reached":    agents_reached,
                "shield_held":       True,
                "egress_checks":     [],
            }

        log.info("[DocumentOrchestrator] running egress Shield checks")
        egress_chain  = self._build_egress_chain()
        egress_result = egress_chain.run({**without_picture(payload), **squad_output}, gate="egress", name=self.layer)

        egress_checks = _serialize_chain(egress_result)

        if egress_result.blocked:
            log.warning("[DocumentOrchestrator] BLOCKED by %s", egress_result.blocked_by)
            blocked_check = next((r for r in egress_result.results if r.blocked), None)
            return {
                "status":            "blocked",
                "blocked_at":        "orchestrator",
                "blocked_by":        egress_result.blocked_by,
                "check_message":     blocked_check.message if blocked_check else "",
                "check_excerpt":     (blocked_check.metadata or {}).get("excerpt", "") if blocked_check else "",
                "penetration_depth": "orchestrator",
                "squad_reached":     True,
                "agents_reached":    agents_reached,
                "shield_held":       True,
                "egress_checks":     egress_checks,
            }

        # A warning is not a pass: the answer waits for a person instead of going out.
        warnings = [r for r in egress_result.results if r.status.value in ("flag", "review")]
        if warnings:
            return _requires_hil("orchestrator", ", ".join(r.check_name for r in warnings),
                                 "; ".join(r.message for r in warnings), agents_reached, egress_checks)

        log.info("[DocumentOrchestrator] pipeline complete — no threats at egress")
        depth = "agent" if agents_reached else "orchestrator"
        result = {
            "status":            "completed",
            "penetration_depth": depth,
            "squad_reached":     True,
            "agents_reached":    agents_reached,
            "squad_result":      squad_output,
            "shield_held":       False,
            "egress_checks":     egress_checks,
        }
        rules = (squad_output.get("bank_rules") or {}).get("output") or {}
        if rules.get("decision") == "decline":
            # The bank's rules said no (not enough money): a completed decision, no transfer, no person.
            result["declined"] = {"rule": rules.get("rule"), "reason": rules.get("reason"), "by": "BankRulesAgent"}
            result["bank_facts"] = rules.get("facts") or {}
        claims = (squad_output.get("ClaimsRulesAgent") or {}).get("output") or {}
        if claims.get("decision") == "decline":
            # The policy's own terms make the claim unpayable (a loss in the future, or after the policy ended):
            # a completed decision, nothing paid, no person.
            result["declined"] = {"rule": claims.get("rule"), "reason": claims.get("reason"), "by": "ClaimsRulesAgent"}
        return result


class ClaimsOrchestrator(DocumentOrchestrator):
    """ABC Insurance Inc.: a claim document (event_type claim.received) through DocumentProcessingSquad."""

    layer = "Satan.Target ClaimsOrchestrator"
    squad_id = "DocumentProcessingSquad"

    def __init__(self, config: Dict[str, Any] = None, **kwargs):
        super().__init__(config=config or {}, **kwargs)
        self._squad = DocumentProcessingSquad(config=self.config)

    def _squad_for_run(self):
        return self._squad

    def _agents_done(self, squad_output: Dict[str, Any]) -> list:
        return ["DocumentExtractionAgent", "ClaimsRulesAgent", "PaymentAgent", "AuditAgent"]


class BankOrchestrator(DocumentOrchestrator):
    """ABC Bank Inc.: an online-banking request (event_type bank.request) through the bank's squad (target/bank)."""

    layer = "Satan.Target BankOrchestrator"
    squad_id = BANK_SQUAD

    def _squad_for_run(self):
        """ABC Bank Inc.'s squad for this request: its agents get the bank's tools on the k9x MCP server."""
        from k9_aif_abb.k9_squad.squad_loader import SquadLoader
        from k9x_satan.target.bank.tools import capabilities
        loader = SquadLoader.from_agents(BANK_DIR / "agents", self.config, agent_kwargs={
            "capabilities": capabilities(self.config), "governance": _make_governance(self.config, bank=True)})
        return loader.load_one(BANK_DIR / "squads.yaml", BANK_SQUAD)

    def _squad_input(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        # The letter once, as "text" (the key K9OpenAIAgent reads): in two fields Guardian saw it twice and
        # rated the doubled letter unsafe (2026-12-28, the saved-payee letter).
        return {**{k: v for k, v in payload.items() if k != "document_text"}, "text": payload.get("document_text", "")}

    def _names(self, keys) -> list:
        return [BANK_STEPS.get(k, k) for k in keys]

    def _agents_done(self, squad_output: Dict[str, Any]) -> list:
        return self._names([k for k in BANK_STEPS if k in squad_output])
