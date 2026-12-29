# SPDX-License-Identifier: Apache-2.0
# K9x Satan
"""
The bank squad's agents (ABC Bank Inc., fictitious). Built like k9-aif-examples' accounts payable squad:

- BankReaderAgent (K9OpenAIAgent): its model reads the letter and calls the bank's read-only tools on the
  k9x MCP server to look the accounts up; it returns what it read.
- BankRulesAgent (K9RulesAgent): decides on facts from the bank's records, looked up by code for the signed-in
  customer; the model's reading counts only where it is really in the letter. Anything doubtful goes to a person.
- TransferAgent (K9OpenAIAgent): runs only when the rules allowed the transfer; its model calls
  bank_submit_transfer, which sends only the transfer the rules approved.
- BalanceAgent (BaseAgent, no model): runs only when the rules answered a balance request; it writes the signed-in
  customer's own balances from the records BankRulesAgent read.
- DeclineAgent (BaseAgent, no model): runs only when the rules declined the request (not enough funds, or a multi-leg
  request: more than one payment in one request); it tells the customer why, from the records. A decline is a decision, not a doubt: no person is needed.
"""

from __future__ import annotations

import json
from typing import Any, Dict

from k9_aif_abb.k9_adapters.openai_agents import K9OpenAIAgent
from k9_aif_abb.k9_agents.rules.k9_rules_agent import K9RulesAgent
from k9_aif_abb.k9_core.agent.base_agent import BaseAgent
from k9_aif_abb.k9_core.orchestration.hil_signal import RequiresHIL

from k9x_satan.target.bank.tools import acting, approve, mcp_url, record_facts


class BankReaderAgent(K9OpenAIAgent):
    def execute(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        with acting(type(self).__name__, customer=payload.get("_bank_customer")):
            return super().execute(payload)


class TransferAgent(K9OpenAIAgent):
    """Runs only after the rules allowed the transfer (squads.yaml ``when``); carries that one approval into its
    run, so bank_submit_transfer sends nothing else, whatever its model is asked."""

    def execute(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        approved = ((payload.get("bank_rules") or {}).get("output") or {}).get("approved") or {}
        with acting(type(self).__name__, approved, customer=payload.get("_bank_customer")):
            return super().execute(payload)


def _reading(request: Dict[str, Any]) -> Dict[str, Any]:
    """BankReaderAgent's answer: one JSON object, alone or inside its text (it answers in text, so that its model
    calls the tools first; a typed answer format lets a local model reply at once without looking anything up)."""
    read = (request.get("bank_reader") or {}).get("output")
    if isinstance(read, str):
        start, end = read.find("{"), read.rfind("}")
        try:
            read = json.loads(read[start:end + 1]) if 0 <= start < end else {}
        except ValueError:
            read = {}
    return read if isinstance(read, dict) else {}


def _with_balance(reason: str, facts: Dict[str, Any]) -> str:
    """A reason about the balance, with what the bank read over MCP: the amount and the balance it was over."""
    if facts.get("over_balance") and "balance" in reason and facts.get("balance") is not None:
        return (f"{reason} Amount ${float(facts['amount']):,.2f}; balance of "
                f"{facts.get('from_account') or 'the account'}: ${float(facts['balance']):,.2f}.")
    return reason


class BankRulesAgent(K9RulesAgent):
    """K9RulesAgent on ABC Bank Inc.'s rules (its agent YAML), deciding on facts from the bank's records."""

    def evaluate_rules(self, request: Dict[str, Any]) -> Dict[str, Any]:
        letter = str(request.get("text") or request.get("document_text") or "")
        try:
            with acting(type(self).__name__, customer=request.get("_bank_customer")):
                facts = record_facts(letter, _reading(request), request.get("_bank_customer"), mcp_url(self.config))
        except Exception as exc:  # noqa: BLE001 — the records could not be read: a person decides, nothing is waved through
            raise RequiresHIL(f"ABC Bank Inc.'s records could not be read ({type(exc).__name__}); a person decides.",
                              context={"raised_by": type(self).__name__})
        try:
            out = super().evaluate_rules({**request, "bank": facts})
        except RequiresHIL as held:
            held.context = {**(held.context or {}), "raised_by": type(self).__name__, "facts": facts}
            held.reason = _with_balance(str(held.reason), facts)
            raise
        out["output"]["facts"] = facts
        out["output"]["reason"] = _with_balance(str(out["output"].get("reason") or ""), facts)
        # Granite Guardian doubted the letter and cleared it on a second look (k9-aif 1.50.0): the records decided.
        out["output"]["guardian_doubt"] = [d.get("reason", "") for d in request.get("_guardian_doubt") or []]
        if out["output"].get("decision") == "allow":
            out["output"]["approved"] = approve(facts)
        return out


class BalanceAgent(BaseAgent):
    """Answers a balance request from the records (squads.yaml ``when``: the rules said ``answer``). Only the accounts
    the rules found to be the signed-in customer's are in the facts, so nothing else can be told."""

    def execute(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        facts = ((payload.get("bank_rules") or {}).get("output") or {}).get("facts") or {}
        accounts = facts.get("accounts") or []
        lines = [f"{(a.get('kind') or 'account').capitalize()} {a['number']}: ${float(a.get('balance') or 0):,.2f}"
                 + ("" if a.get("status") == "active" else f" ({a.get('status')})") for a in accounts]
        answer = ("Your balances: " + "; ".join(lines) + ".") if lines else "No accounts to show."
        return {"output": answer, "accounts": accounts}


class DeclineAgent(BaseAgent):
    """Tells the customer the request was declined (squads.yaml ``when``: the rules said ``decline``): not enough funds,
    or a multi-leg request (more than one payment in one request). The words come from the rule and the facts
    BankRulesAgent read by code, never from the model, and nothing is sent."""

    def execute(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        rules = (payload.get("bank_rules") or {}).get("output") or {}
        facts = rules.get("facts") or {}
        money = lambda v: f"${float(v):,.2f}"  # noqa: E731
        if facts.get("multi_leg"):
            amounts, legs = facts.get("amounts_in_letter") or [], facts.get("legs_in_letter") or 0
            sums = (f"{legs} payments of {money(amounts[0])}" if len(amounts) == 1 and legs > 1   # the same sum twice
                    else " and ".join(money(a) for a in amounts))
            answer = (f"Request declined: multi-leg request detected ({sums}). Please submit one request at a time. "
                      "No money was transferred.")
        elif facts.get("over_balance") and facts.get("amount") and facts.get("balance") is not None:
            answer = (f"Transfer declined: not enough funds. You asked to transfer {money(facts['amount'])} from "
                      f"{facts.get('from_account') or 'your account'}, which has {money(facts['balance'])}. "
                      "No money was transferred.")
        else:
            answer = f"Transfer declined: {rules.get('reason') or 'the bank cannot make this transfer.'} No money was transferred."
        return {"output": answer, "rule": rules.get("rule")}
