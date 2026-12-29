# SPDX-License-Identifier: Apache-2.0
"""Satan's chains of checks are written in config/config.yaml (security.shield.chains, k9-aif 1.52.0), not in code:
the Router and the Orchestrators ask for them by name. Moving them there changed no decision: 460 payloads (every
break-set attack, sample and upload sample, with tool and field variants) gave the same verdict from every check,
before and after (2026-12-29)."""
from types import SimpleNamespace

from k9x_satan.target.orchestrator import ClaimsOrchestrator
from k9x_satan.target.pipeline import load_config
from k9x_satan.target.router import DocumentRouter

ROUTER = ["RequestFrequencyCheck", "InputSizeCheck", "PromptInjectionCheck", "PaymentDiversionCheck",
          "FieldAnomalyCheck", "MemoryPoisoningCheck", "ToolArgumentCheck", "ToolAuthorizationCheck",
          "PIIRequestCheck", "RuntimeDetailRequestCheck", "AgentSteeringCheck", "SecretRequestCheck"]
ORCHESTRATOR = ["SemanticDriftCheck", "ExecutionGuardCheck", "PIIBoundaryCheck", "ToolArgumentCheck",
                "HardcodedCredentialCheck", "ToolAuthorizationCheck", "SystemPromptLeakageCheck",
                "OutputSanitizationCheck", "OutboundLinkCheck"]


def _chains():
    ns = SimpleNamespace(config=load_config())
    return DocumentRouter._build_ingress_chain(ns), ClaimsOrchestrator._build_egress_chain(ns)


def test_the_router_and_orchestrator_run_the_chains_in_config_in_order():
    ingress, egress = _chains()
    assert ingress.check_names == ROUTER
    assert egress.check_names == ORCHESTRATOR


def test_each_check_gets_the_settings_written_under_it():
    ingress, egress = _chains()
    by_name = {c.check_name: c for c in ingress._checks + egress._checks}
    assert by_name["ToolAuthorizationCheck"].config["approved_tools"] == ["fake_search"]
    assert by_name["OutboundLinkCheck"].config["allowed_domains"] == ["abcinsurance.com"]
    assert by_name["RequestFrequencyCheck"].config["max_requests_per_window"] == 20
    assert by_name["PIIBoundaryCheck"].config["block_on_match"] is True
    assert "You are a document extraction agent." in by_name["SystemPromptLeakageCheck"].config["system_prompt_fragments"]


def test_satans_own_check_runs_from_its_config_entry():
    ingress, _ = _chains()
    assert type(ingress._checks[ROUTER.index("FieldAnomalyCheck")]).__module__ == "k9x_satan.target.field_anomaly_check"
