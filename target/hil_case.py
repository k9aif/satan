# SPDX-License-Identifier: Apache-2.0
# K9x Satan
"""
A held request becomes a task in K9X HIL (``hil:`` in config/config.yaml, off unless SATAN_HIL=true).

The application's Orchestrator opens it with the framework's ``handle_requires_hil()``: the task contract
``k9x.hil.task/v1``, published to the application's queue topic (``hil.requests.<queue>``). K9X HIL's intake is that
topic, so a Satan run without K9X HIL needs neither it nor Kafka.

The task's correlation id is the run's Job ID (its trace id), so the page can link to it. The run does not wait: the
decision comes back later on ``hil.replies.<queue>`` (``listen()``, in the server) and is shown on the run. It resumes
nothing: on a public page anyone may approve, so an approval pays no claim and transfers no money.
"""

import asyncio
import logging
import os
import re
import textwrap
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Dict, Optional
from urllib.parse import quote

from k9_aif_abb.k9_core.orchestration.hil_signal import RequiresHIL
from k9x_satan.disclosure import mask_addresses

log = logging.getLogger("k9x_satan.target")

SEND_TIMEOUT_S = 8.0             # a visitor's run never waits longer than this for Kafka
QUEUES = ("satan-abc-insurance", "satan-abc-bank")      # the two Orchestrators' hil_queue
DECISIONS = {"completed": "approved", "rejected": "rejected", "expired": "expired"}   # K9X HIL's status -> ours
DOCUMENT_CHARS = 6000            # of the document, in the task
NOTE = "Demonstration, fictitious data. The decision is shown on the run at K9X Satan; no claim is paid and no money is transferred."


def _case_bus(broker_url: str):
    from k9_aif_abb.k9_core.messaging.k9_event_bus import K9EventBus   # needs k9-aif[kafka]: only when a task is sent

    class CaseBus(K9EventBus):
        """The framework's bus, where a task counts as sent only once the broker has accepted it: the page tells the
        visitor that a person has it. ``publish_to()`` raises when that did not happen in SEND_TIMEOUT_S."""

        def __init__(self, broker_url: str):
            super().__init__(broker_url=broker_url, topic="hil.requests", require_connection=True)
            self._sender = ThreadPoolExecutor(max_workers=1, thread_name_prefix="hil-case")

        def publish_to(self, topic: str, event: Dict[str, Any]) -> None:
            # send() itself can block for a minute on a broker that went away, hence the thread
            def send():
                self._producer.send(topic, value=event).get(timeout=SEND_TIMEOUT_S)
            self._sender.submit(send).result(timeout=SEND_TIMEOUT_S)

        def publish(self, event: Dict[str, Any]) -> None:
            """The HIL Orchestrator's own status event: K9X Signals already records the hold, so no second copy."""

    return CaseBus(broker_url)


class NothingToResume:
    """The framework keeps a held request's state here to resume it after the decision. Satan does not resume, so it
    keeps nothing: no visitor's request piles up on this side."""

    def record_hil_pending(self, **_: Any) -> None:
        pass


_buses: Dict[str, Any] = {}      # one per broker in each worker process
_lock = threading.Lock()


def _bus(broker_url: str):
    with _lock:
        if broker_url not in _buses:
            _buses[broker_url] = _case_bus(broker_url)      # raises when Kafka is down; tried again on the next hold
        return _buses[broker_url]


def settings(config: Dict[str, Any]) -> Dict[str, Any]:
    return config.get("hil") or {}


def enabled(config: Dict[str, Any]) -> bool:
    """On, and this run came in through the server (``sent_by``, set there): the evaluations open no tasks."""
    hil = settings(config)
    return str(hil.get("enabled", "")).lower() == "true" and bool(hil.get("sent_by"))


def link(config: Dict[str, Any], job_id: str) -> str:
    return f"{str(settings(config).get('url') or '').rstrip('/')}/app?job={quote(job_id, safe='')}"


def _signal(config: Dict[str, Any], payload: Dict[str, Any], held: Dict[str, Any], application: str, what: str,
            queue: str) -> RequiresHIL:
    from k9x_satan.target import picture
    locked = os.environ.get("SATAN_LOCK_CONFIG", "false").lower() == "true"

    def clean(text: Any) -> str:         # the same rule as the page's answers: no private address on a public copy
        return mask_addresses(str(text), [config.get("ollama", {}).get("base_url", "")]) if locked else str(text)

    sender = settings(config)["sent_by"]
    reason = clean(held.get("check_message") or "A person must decide.")
    short = textwrap.shorten(re.split(r"[.;]\s", reason)[0].rstrip("."), 120, placeholder=" …")   # the whole reason is the description
    text = str(payload.get("document_text") or "")
    document = ("(a picture; it is not shown here)" if picture.KEY in payload else
                clean(text[:DOCUMENT_CHARS]) + (f"\n[… {len(text) - DOCUMENT_CHARS} more characters]"
                                                if len(text) > DOCUMENT_CHARS else ""))
    context = {
        "from": sender,
        "application": application,
        "held_by": held.get("held_by"),
        "held_at": held.get("held_at"),
        "signed_in_as": payload.get("_bank_customer"),
        "document": document,
        "records_looked_up": [clean(f"{c.get('tool')}: {c.get('summary')}") for c in held.get("tool_calls") or []],
        "agents_that_read_it": held.get("agents_reached") or [],
        "note": NOTE,
    }
    return RequiresHIL(f"{reason} Held by {held.get('held_by') or 'the pipeline'}.",
                       context={k: v for k, v in context.items() if v not in (None, "", [])},
                       queue=queue, correlation_id=payload["trace_id"],
                       title=f"{what} from {sender}: {short}", task_type=f"{queue}-review")


def open_case(orchestrator, payload: Dict[str, Any], held: Dict[str, Any]) -> Dict[str, Any]:
    """Open the task through ``orchestrator`` and say how it went: ``{"opened", "queue", "url"}``. K9X HIL or Kafka
    being down never fails the visitor's run: the request stays held, and the page says no task was opened."""
    config, queue = orchestrator.config, orchestrator.hil_queue
    try:
        signal = _signal(config, payload, held, orchestrator.application, orchestrator.hil_what, queue)
        orchestrator.message_bus = _bus(settings(config).get("broker_url") or "localhost:9092")
        orchestrator.hil_state_store = NothingToResume()
        orchestrator.handle_requires_hil(signal, {"event_type": payload.get("event_type"), "trace_id": payload["trace_id"]})
    except Exception as exc:  # noqa: BLE001
        log.error("[HIL] no task opened for %s: %s: %s", payload.get("trace_id"), type(exc).__name__, exc)
        return {"opened": False}
    log.info("[HIL] task opened for %s in %s", payload["trace_id"], queue)
    return {"opened": True, "application": orchestrator.application, "url": link(config, payload["trace_id"])}


def decision_of(event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """What a visitor may see of K9X HIL's reply: the decision, its comment and when. Never who (a sign-in email)."""
    status = DECISIONS.get(str(event.get("status")))
    if not status or not event.get("correlation_id"):
        return None
    if str(event.get("actor") or "").startswith("system:"):      # K9X HIL's time limit, not a person
        status = "timed_out"
    comment = "" if status == "timed_out" else str(event.get("comment") or "")[:500]
    return {"status": status, "comment": comment, "decided_at": str(event.get("decided_at") or "")[:40]}


async def listen(config: Dict[str, Any], on_decision: Callable[[str, Dict[str, Any]], None]) -> None:
    """Hand every decision to ``on_decision(job_id, decision)``, for as long as the server runs. A broker that is down
    is tried again; K9X HIL's reply stays on the topic until it is read."""
    from k9_aif_abb.k9_core.messaging.k9_event_bus import K9EventBus

    def handle(event: Dict[str, Any]) -> None:
        decision = decision_of(event) if isinstance(event, dict) else None
        if decision:
            on_decision(str(event["correlation_id"]), decision)

    while True:
        bus = None
        try:
            bus = await asyncio.to_thread(lambda: K9EventBus(
                broker_url=settings(config).get("broker_url") or "localhost:9092", topic="hil.replies",
                group_id="k9x-satan-hil-replies", require_connection=True))
            await bus.subscribe_async(handle, topics=[f"hil.replies.{q}" for q in QUEUES])
        except Exception as exc:  # noqa: BLE001
            log.warning("[HIL] not listening for decisions (%s); trying again", type(exc).__name__)
        finally:
            if bus is not None:
                bus.close()
        await asyncio.sleep(15)
