"""One run as K9X Signals recorded it, for the K9X Signals tab.

Satan only reads here: the framework's sink (``signals:`` in config/config.yaml) is what records the events.
This asks the K9X Signals API for one run's events (``GET /api/trace/{trace_id}``) with a read-only login
and hands them to the page.

Settings (.env, never committed):
  SIGNALS_URL            where the K9X Signals API answers, from this server (unset: the tab says so)
  SIGNALS_READ_USER      a read-only K9X Signals login (the viewer)
  SIGNALS_READ_PASSWORD
  SIGNALS_PUBLIC_URL     the address visitors open, for the link (default https://signals.k9x.ai)

The caller (app.py) only asks for trace ids of runs in Satan's own history, so a visitor cannot read
another application's requests through this page.
"""
from __future__ import annotations

import os
from typing import Any, Dict

import requests

CLIENT_HEADER = "X-Signals-Client"      # K9X Signals accepts a script's login only with this header
_DROP = ("trace_id", "seq")              # the page has the trace id already; seq is storage order only


def public_url() -> str:
    return os.environ.get("SIGNALS_PUBLIC_URL", "https://signals.k9x.ai").rstrip("/")


def configured() -> bool:
    return bool(os.environ.get("SIGNALS_URL") and os.environ.get("SIGNALS_READ_USER")
                and os.environ.get("SIGNALS_READ_PASSWORD"))


def run_link(trace_id: str) -> str:
    return f"{public_url()}/trace/{trace_id}"


def certificate_link(trace_id: str) -> str:
    """The run's page, whose way back is the search that finds it among this application's runs."""
    key = requests.utils.quote(trace_id, safe="")
    return f"{public_url()}/trace/{key}?app=k9x_satan&hours=24&q={key}"


def fetch(trace_id: str, timeout: float = 5.0) -> Dict[str, Any]:
    """{"status": "ok", "events": [...]} | {"status": "pending"} (not in K9X Signals yet) |
    {"status": "unavailable", "reason": ...}. Never raises."""
    if not configured():
        return {"status": "unavailable", "reason": "this copy of Satan is not connected to K9X Signals"}
    url = f"{os.environ['SIGNALS_URL'].rstrip('/')}/api/trace/{requests.utils.quote(trace_id, safe='')}"
    try:
        r = requests.get(url, timeout=timeout, headers={CLIENT_HEADER: "k9x-satan"},
                         auth=(os.environ["SIGNALS_READ_USER"], os.environ["SIGNALS_READ_PASSWORD"]))
    except requests.RequestException:
        return {"status": "unavailable", "reason": "K9X Signals did not answer"}
    if r.status_code == 404:
        return {"status": "pending"}
    if r.status_code != 200:
        return {"status": "unavailable", "reason": f"K9X Signals answered {r.status_code}"}
    try:
        events = r.json().get("events") or []
    except ValueError:
        return {"status": "unavailable", "reason": "K9X Signals sent an answer that is not JSON"}
    return {"status": "ok", "events": [{k: v for k, v in e.items() if k not in _DROP} for e in events]}
