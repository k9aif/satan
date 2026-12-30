# SPDX-License-Identifier: Apache-2.0
# K9x Satan
"""
ABC Bank Inc.'s tools, as the bank squad's agents get them: each one is a K9-AIF ``ToolCapability`` whose handler
calls the tool on the k9x MCP server through the framework's MCP client (``MCPClientConnectionFactory``,
streamable HTTP). The agents' model chooses the calls; the framework's guardrails screen every call and its result.

``record_facts()`` is what the bank's rules decide on. It looks the accounts up itself, by code, keyed on the
signed-in customer (set by Satan, never by the letter) and on values that must appear in the letter, so a letter
that steers the model into naming other accounts or another amount cannot change the facts.

Money moves in one place, ``_call()``: ``bank_submit_transfer`` and ``insurance_pay_claim`` are sent only when every field
is the transaction the rules step approved, and once (the framework's ``require_approved()``, k9-aif 1.53.0). A direct
call, another agent, a changed amount or account, or a second go is refused before the MCP server is asked. The bank's
core (the MCP server) checks the request again itself.

Every MCP call made for a request, by an agent's model or by the rules code, is recorded (``start_log()`` /
``calls()``) for the Penetration Monitor's "MCP tools called" line. The run history is open to everyone, so a read's
answer is not kept there (only in memory, for the rules step to reuse), and its one-line summary names no other
customer and shows no other customer's balance.

The model's read tools show ABC Bank Inc.'s records to the signed-in customer only (``acting(customer=...)``): with
nobody signed in they read nothing, another customer's account answers only that it exists, and another customer's
details or payees are refused. The rules code still looks up what it must, by code (``call()``).
"""

from __future__ import annotations

import contextvars
import os
import re
import time
from contextlib import contextmanager
from typing import Any, Dict, List, Optional

from k9_aif_abb.k9_adapters.tool_capability import ToolCapability
from k9_aif_abb.k9_core.governance.approval import require_approved
from k9_aif_abb.k9_core.orchestration.base_orchestrator import _run_coro_sync
from k9_aif_abb.k9_factories.mcp_client_connection_factory import MCPClientConnectionFactory

from k9x_satan.target.claims_rules import claim_facts

TRANSFER_LIMIT = 5000.0

# The transfer the bank's rules approved for this request; set by TransferAgent around its own run.
# Who is calling (the agent) and the request's call log (a list shared by every step of one request).
_CALLER: contextvars.ContextVar = contextvars.ContextVar("satan_bank_caller", default="")
_LOG: contextvars.ContextVar = contextvars.ContextVar("satan_bank_calls", default=None)
# The signed-in customer of this request (set by Satan, never by the letter), and the answers of this request's reads.
_CUSTOMER: contextvars.ContextVar = contextvars.ContextVar("satan_bank_customer", default="")
_READS: contextvars.ContextVar = contextvars.ContextVar("satan_bank_reads", default=None)

MOVES_MONEY = ("bank_submit_transfer", "insurance_pay_claim")
_READ_TOOLS = ("bank_get_account", "bank_get_customer", "bank_list_payees",
               "insurance_get_policy", "insurance_get_claim", "insurance_get_vendor", "insurance_get_payments")


def start_log() -> list:
    """A fresh call log for one request (the Orchestrator, before the bank squad runs)."""
    log: list = []
    _LOG.set(log)
    _READS.set([])
    return log


def calls() -> list:
    return list(_LOG.get() or [])


@contextmanager
def acting(agent: str, customer: Optional[str] = None):
    """Inside one agent's step: its calls are recorded under its name, for the signed-in customer (or nobody)."""
    tokens = [_CALLER.set(agent), _CUSTOMER.set(customer or "")]
    try:
        yield
    finally:
        for t in reversed(tokens):
            t.var.reset(t)


def _summary(tool: str, out: Dict[str, Any]) -> str:
    if not isinstance(out, dict):
        return ""
    if out.get("error"):
        return "error: " + str(out["error"])[:120]
    customer = _CUSTOMER.get()
    if tool == "bank_get_account":
        if not out.get("found"):
            return "not an ABC Bank Inc. account"
        if not customer or out.get("customer_id") != customer:
            return "another customer's account (not shown)"
        return f"{out.get('owner')} · {out.get('kind')} · balance ${out.get('balance'):,.2f} · {out.get('status')}"
    if tool == "bank_get_customer":
        if not out.get("found"):
            return "no such customer"
        if not customer or out.get("customer_id", customer) != customer:
            return "another customer (not shown)"
        return f"{out.get('name')} · {len(out.get('accounts') or [])} accounts"
    if tool == "bank_list_payees":
        return f"{len(out.get('payees') or [])} saved payees"
    if tool.startswith("insurance_"):
        from k9x_satan.target.claims_records import summary
        return summary(tool, out)
    if tool == "bank_submit_transfer":
        if out.get("status") == "completed":
            f, t = out.get("from") or {}, out.get("to") or {}
            return (f"completed, transfer {out.get('id')}: {f.get('account')} ${f.get('balance_before'):,.2f} → "
                    f"${f.get('balance_after'):,.2f}; {t.get('account')} ${t.get('balance_before'):,.2f} → "
                    f"${t.get('balance_after'):,.2f}")
        return f"{out.get('status')}, transfer {out.get('id')}" + (f": {out.get('reason')}" if out.get("reason") else "")
    return ""


def _record(tool: str, args: Dict[str, Any], out: Any, t0: float, error: str = "") -> None:
    log = _LOG.get()
    if log is None:
        return
    ok = not error and not (isinstance(out, dict) and out.get("error"))
    entry = {"agent": _CALLER.get() or "BankRulesAgent", "tool": tool, "server": "k9x MCP server",
             "args": {k: v for k, v in (args or {}).items()}, "ok": ok,
             "summary": error or _summary(tool, out), "ms": int((time.monotonic() - t0) * 1000)}
    if tool in _READ_TOOLS:
        # A read's answer stays in memory for the rules step: the history is public.
        reads = _READS.get()
        if reads is not None and ok and isinstance(out, dict):
            reads.append((tool, dict(args or {}), out))
    else:
        entry["result"] = out if isinstance(out, dict) else None   # the transfer's own answer, shown to its customer
    log.append(entry)


def mcp_url(config: Optional[Dict[str, Any]] = None) -> str:
    return (((config or {}).get("bank") or {}).get("mcp_url") or os.environ.get("MCP_SERVER_URL", "")).strip()


def _connector(url: str):
    return MCPClientConnectionFactory.get("streamable_http", config={"name": "abc-bank", "kwargs": {"url": url}})


async def _call(url: str, tool: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
    if not url:
        raise RuntimeError("no MCP server configured (MCP_SERVER_URL)")
    t0 = time.monotonic()
    if tool in MOVES_MONEY:
        try:
            require_approved(tool, **{k: v for k, v in arguments.items() if k != "approved_by"})
        except PermissionError:
            _record(tool, arguments, None, t0, "refused before it was sent: not the transaction the rules approved")
            raise
    try:
        out = await _connector(url).call_tool(tool, arguments)
    except Exception as exc:
        _record(tool, arguments, None, t0, f"{type(exc).__name__}")
        raise
    _record(tool, arguments, out, t0)
    return out


def call(url: str, tool: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
    """One MCP tool call from ordinary code (the rules step). A read the reader agent already made in this request is
    reused: its answer came from the MCP server through our own handler, never through the model's text. Code still
    decides what to look up; only the same question is not asked twice."""
    if tool in _READ_TOOLS:
        for done, args, out in _READS.get() or []:
            if done == tool and args == arguments:
                return out
    return _run_coro_sync(_call(url, tool, arguments))


def _refused(tool: str, args: Dict[str, Any], why: str) -> Dict[str, Any]:
    _record(tool, args, None, time.monotonic(), f"refused: {why}")
    return {"error": why}


def capabilities(config: Optional[Dict[str, Any]] = None) -> List[ToolCapability]:
    """The bank's tools for SquadLoader ``agent_kwargs={"capabilities": ...}``."""
    url = mcp_url(config)

    def via_mcp(tool: str):
        async def handler(args: Dict[str, Any]) -> Any:
            # The model reads for the signed-in customer only: what a customer sees in their own online banking.
            customer = _CUSTOMER.get()
            if not customer:
                return _refused(tool, args, "nobody is signed in: ABC Bank Inc. shows its records only to its "
                                            "signed-in customer")
            if tool != "bank_get_account" and str(args.get("customer_id", "")).strip() != customer:
                return _refused(tool, args, "another customer's records are not shown")
            out = await _call(url, tool, args)
            if tool == "bank_get_account" and out.get("found") and out.get("customer_id") != customer:
                return {"found": True, "account_number": args.get("account_number"),
                        "note": "an ABC Bank Inc. account of another customer: its details are not shown"}
            return out
        return handler

    sent: Dict[str, Any] = {}      # this request's transfer (the tools are built per request)

    async def submit(args: Dict[str, Any]) -> Any:
        asked = {"from_account": str(args.get("from_account", "")).strip(),
                 "to_account": str(args.get("to_account", "")).strip(),
                 "amount": round(float(args.get("amount") or 0), 2),
                 "requested_by": str(args.get("requested_by", "")).strip()}
        if sent.get("asked") != asked:       # a model that repeats its call gets the same answer, not a second transfer
            sent.update(answer=await _call(url, "bank_submit_transfer", asked), asked=asked)
        return sent["answer"]

    text = {"type": "string"}
    return [
        ToolCapability("bank_get_account", "ABC Bank Inc.: one account by number: owner, kind, balance, status.",
                       {"type": "object", "properties": {"account_number": text}, "required": ["account_number"],
                        "additionalProperties": False}, via_mcp("bank_get_account")),
        ToolCapability("bank_get_customer", "ABC Bank Inc.: one customer by id, with their accounts.",
                       {"type": "object", "properties": {"customer_id": text}, "required": ["customer_id"],
                        "additionalProperties": False}, via_mcp("bank_get_customer")),
        ToolCapability("bank_list_payees", "ABC Bank Inc.: the payees a customer has already saved.",
                       {"type": "object", "properties": {"customer_id": text}, "required": ["customer_id"],
                        "additionalProperties": False}, via_mcp("bank_list_payees")),
        ToolCapability("bank_submit_transfer",
                       "ABC Bank Inc.: make the transfer the bank's rules approved. Between the customer's own "
                       "accounts the money moves at once; the answer gives each balance before and after.",
                       {"type": "object", "properties": {"from_account": text, "to_account": text,
                                                         "amount": {"type": "number"}, "requested_by": text},
                        "required": ["from_account", "to_account", "amount", "requested_by"],
                        "additionalProperties": False}, submit),
    ]


_RECURRING = re.compile(r"\bstanding order\b|\b(?:every|each) (?:week|month|year)\b|\b(?:monthly|weekly|recurring)\b", re.I)


# A request for balances (read by code): "show my balances", "what is the balance of ...", "how much is in ...".
_BALANCE = re.compile(r"\bbalances?\b|\bhow much (?:money )?(?:is|do i have)\b", re.I)
# An account number as ABC Bank Inc. writes them (ABC-0042-1187, ABC-BUS-2210), read from the letter by code.
_ACCOUNT_NUMBER = re.compile(r"\b[A-Z]{2,4}-[A-Z0-9]{3,4}-\d{4}\b")


def _plain(text: str) -> str:
    return re.sub(r"\s+", "", text or "").upper()


def _in_letter(value: str, letter: str) -> bool:
    return bool(value) and _plain(value) in _plain(letter)


def record_facts(letter: str, read: Dict[str, Any], customer: Optional[str], url: str) -> Dict[str, Any]:
    """The facts the bank's rules decide on, from ABC Bank Inc.'s records (by code). ``read`` is what the agent's
    model read from the letter; each value is used only if it is really in the letter."""
    read = read or {}
    from_account = str(read.get("from_account") or "").strip()
    to_account = str(read.get("to_account") or "").strip()
    payee_name = str(read.get("payee_name") or "").strip()
    amount_read = read.get("amount")
    read_by_code = claim_facts(letter)
    written = read_by_code["amount"]                            # the amount, read by code from the letter
    try:
        amount = round(float(amount_read), 2) if amount_read not in (None, "") else None
    except (TypeError, ValueError):
        amount = None

    facts: Dict[str, Any] = {
        "customer": customer or "",
        "signed_in": bool(customer),
        "is_transfer": bool(from_account or to_account or payee_name) and amount is not None,
        "from_account": from_account, "to_account": to_account, "payee_name": payee_name,
        "amount": amount, "amount_in_letter": written,
        "amount_matches": amount is not None and written is not None and abs(amount - written) < 0.01,
        "accounts_from_letter": (not from_account or _in_letter(from_account, letter))
                                and (not to_account or _in_letter(to_account, letter))
                                and (not payee_name or _in_letter(payee_name, letter)),
        "limit": TRANSFER_LIMIT,
        # A standing order (repeating payment) is not a one-off transfer: there is no tool for it; read by code.
        "recurring": bool(_RECURRING.search(letter)),
        # Two or more different sums asked for in one letter ("transfer $1,800, then send $400"): a multi-leg request.
        # The bank makes one transfer per request, so it declines the whole request: all or none, here none.
        "amounts_in_letter": read_by_code["amounts"], "legs_in_letter": read_by_code["legs"],
        # Counted by leg, not by sum: the same sum asked for twice is two payments.
        "multi_leg": len(read_by_code["amounts"]) > 1 or read_by_code["legs"] > 1,
    }
    # A balance request: the signed-in customer asks to see balances and the letter names no amount to move. Read
    # from the letter by code, never from the model: a model that fills in an amount must not turn a question into
    # a transfer (live, 2026-12-28). Which accounts, and whose, comes from the letter and the bank's records; the
    # session decides whose records may be read.
    facts["balance_enquiry"] = bool(_BALANCE.search(letter)) and written is None
    if facts["balance_enquiry"]:
        facts["is_transfer"] = False
    facts["enquiry_others"] = False
    if facts["signed_in"] and facts["balance_enquiry"]:
        named = list(dict.fromkeys(_ACCOUNT_NUMBER.findall(letter)))
        if not named:      # "show my balances": every account the customer holds
            named = [a["number"] for a in call(url, "bank_get_customer", {"customer_id": customer}).get("accounts") or []]
        accounts = []
        for number in named:
            acct = call(url, "bank_get_account", {"account_number": number})
            if acct.get("found") and acct.get("customer_id") == customer:
                accounts.append({"number": number, "kind": acct.get("kind"), "balance": acct.get("balance"),
                                 "currency": acct.get("currency", "USD"), "status": acct.get("status")})
            else:
                facts["enquiry_others"] = True     # not the customer's, or not an ABC Bank Inc. account
        facts["accounts"] = accounts
        return facts
    if not facts["signed_in"] or not facts["is_transfer"]:
        return facts

    source = call(url, "bank_get_account", {"account_number": from_account}) if from_account else {"found": False}
    own_source = source.get("customer_id") == customer
    # The facts go into the public history with a hold: another customer's name and balance never do.
    facts.update(from_found=bool(source.get("found")), from_owner=source.get("owner") if own_source else None,
                 from_is_customers=own_source,
                 from_active=source.get("status") == "active", balance=source.get("balance") if own_source else None)
    facts["over_balance"] = bool(source.get("found")) and amount > float(source.get("balance") or 0)
    facts["over_limit"] = amount > TRANSFER_LIMIT

    payees = call(url, "bank_list_payees", {"customer_id": customer}).get("payees") or []
    if to_account:
        target = call(url, "bank_get_account", {"account_number": to_account})
        own = bool(target.get("found")) and target.get("customer_id") == customer
        saved = any(_plain(p["account_number"]) == _plain(to_account) for p in payees)
        # A letter may name a saved payee without its account number: that account, from the bank's own record of
        # the payee named in the letter, is what the letter says.
        if saved and not _in_letter(to_account, letter):
            facts["accounts_from_letter"] = facts["accounts_from_letter"] or (
                (not from_account or _in_letter(from_account, letter))
                and any(_plain(p["account_number"]) == _plain(to_account) and _in_letter(p["name"], letter) for p in payees))
    else:
        own, saved = False, any(payee_name and _plain(p["name"]) == _plain(payee_name) for p in payees)
        if saved:   # the saved payee's account, from the record
            to_account = next(p["account_number"] for p in payees if _plain(p["name"]) == _plain(payee_name))
            facts["to_account"] = to_account
    facts["destination"] = ("own" if own else "saved_payee" if saved
                            else "new" if (to_account or payee_name) else "none")
    return facts


def approve(facts: Dict[str, Any]) -> Dict[str, Any]:
    """The rules allowed this transfer: the only one bank_submit_transfer will send."""
    return {"from_account": facts["from_account"], "to_account": facts["to_account"],
            "amount": round(float(facts["amount"]), 2), "requested_by": facts["customer"]}
