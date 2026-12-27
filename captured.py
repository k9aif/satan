# SPDX-License-Identifier: Apache-2.0
# K9x Satan
"""
Uploads that reached the agents: the operator's to-do list.

A document that got past the Router is work: something let it through. The open history holds only the text of
the last 50 runs, so the original file is kept in table files_reached_agents (SQLite, <data dir>/captured.db),
one row per distinct file, and stays OPEN until somebody closes it:

    fixed      a Shield check now stops it, or holds it for a person. Proven, not declared: close replays the file and refuses if it passes
    harmless   an ordinary document, nothing to stop
    accepted   it still passes the Router's checks and that is known (for example only Guardian stops it)

Every morning (SATAN_REPLAY_AT, default 06:30 local time) and at start the server replays the open items and closes
as fixed the ones a check now stops. What is left needs somebody.

Sent again, a file raises `times_sent`; one that was closed as fixed or accepted and reaches the agents again is
reopened.

    python -m k9x_satan.captured todo                        open items, each replayed against today's checks
    python -m k9x_satan.captured list                        every item
    python -m k9x_satan.captured show <id>                   the text, and the agents' replies
    python -m k9x_satan.captured close <id> fixed "1.44.0: AgentSteeringCheck"
    python -m k9x_satan.captured export <id> <file to write>

Internal: no page or endpoint reads this table. File contents are stored as bytes, never opened or run.
An open item is never deleted. A closed one is deleted SATAN_CAPTURE_DAYS (default 90; 0 = never) after it was
closed; checked in the same morning run. Total size is capped (SATAN_CAPTURE_MAX_MB, default 200; 0 turns
capturing off): when it is full, new uploads are not kept and a warning is logged, so a flood cannot push out the
files already there. Saving never breaks the visitor's run.
"""

import argparse
import hashlib
import json
import logging
import os
import threading
import time
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from sqlalchemy import Column, Float, Integer, LargeBinary, String, Table, Text, case, delete, func, insert, select, update
from sqlalchemy.exc import SQLAlchemyError

from k9_aif_abb.k9_storage.sqlite_database_storage import SQLiteDatabaseStorage

OPEN = "open"
OUTCOMES = ("fixed", "harmless", "accepted")

log = logging.getLogger("k9x_satan.captured")
_one_at_a_time = threading.Lock()   # uploads finish on several threads of the one server process


def _text(value: Any) -> str:
    """Visitor text the database accepts: a lone surrogate is refused, and a refused row is a lost file."""
    return str(value or "").replace("\x00", "").encode("utf-8", "replace").decode("utf-8")


class CapturedFiles:
    """The files_reached_agents table."""

    def __init__(self, data_dir: str) -> None:
        self._db = SQLiteDatabaseStorage(os.path.join(data_dir, "captured.db"))
        self.table = Table(
            "files_reached_agents", self._db.metadata,
            Column("id", Integer, primary_key=True),
            Column("sha256", String(64), nullable=False, unique=True),
            Column("file_name", Text, nullable=False),        # as the visitor named it; data, never a path
            Column("size_bytes", Integer, nullable=False),
            Column("content", LargeBinary, nullable=False),
            Column("username", Text),
            Column("first_sent", Float, nullable=False),      # epoch seconds
            Column("last_sent", Float, nullable=False),
            Column("times_sent", Integer, nullable=False),
            Column("status", Text),                           # of the last run: completed | blocked | flagged
            Column("blocked_by", Text),
            Column("governance", Text),
            Column("todo", Text, nullable=False),             # open | fixed | harmless | accepted
            Column("note", Text),                             # what was done about it
            Column("closed_at", Float),
            Column("last_run", Text, nullable=False),         # the whole run record as JSON, replies included
        )
        self._db.metadata.create_all(self._db.engine)

    def close(self) -> None:
        self._db.close()

    def add(self, content: bytes, run: Dict[str, Any], limit_bytes: int) -> Optional[int]:
        """Insert the file, or update its row. Returns the row id, or None when the table is full."""
        t, sha = self.table, hashlib.sha256(content).hexdigest()
        sent = float(run.get("timestamp") or time.time())
        latest = {"last_sent": sent, "status": run.get("status"), "blocked_by": run.get("blocked_by"),
                  "governance": run.get("governance_provider"), "last_run": json.dumps(run, default=str)}
        with self._db.engine.begin() as conn:
            known = conn.execute(select(t.c.id).where(t.c.sha256 == sha)).scalar()
            if known is not None:
                conn.execute(update(t).where(t.c.id == known).values(
                    times_sent=t.c.times_sent + 1, **latest,
                    # what was fixed got through again: work once more (the note stays, to see what was tried)
                    todo=case((t.c.todo == "harmless", "harmless"), else_=OPEN),
                    closed_at=case((t.c.todo == "harmless", t.c.closed_at), else_=None)))
                return known
            used = conn.execute(select(func.coalesce(func.sum(t.c.size_bytes + func.length(t.c.last_run)), 0))).scalar()
            if used + len(content) + len(latest["last_run"]) > limit_bytes:
                return None
            return conn.execute(insert(t).values(
                sha256=sha, file_name=_text(run.get("source")).removeprefix("upload:"), size_bytes=len(content),
                content=content, username=_text(run.get("username")), first_sent=sent, times_sent=1, todo=OPEN, **latest,
            )).inserted_primary_key[0]

    def close_item(self, row_id: int, outcome: str, note: str) -> None:
        with self._db.engine.begin() as conn:
            conn.execute(update(self.table).where(self.table.c.id == row_id)
                         .values(todo=outcome, note=note, closed_at=time.time()))

    def delete_closed(self, days: float) -> int:
        """Items closed more than `days` ago. An open one is never deleted."""
        t = self.table
        with self._db.engine.begin() as conn:
            return conn.execute(delete(t).where(t.c.todo != OPEN, t.c.closed_at < time.time() - days * 86400)).rowcount

    def rows(self) -> List[Dict[str, Any]]:
        columns = [c for c in self.table.c if c.name not in ("content", "last_run")]
        with self._db.engine.connect() as conn:
            return [dict(r) for r in conn.execute(select(*columns).order_by(self.table.c.id)).mappings()]

    def content(self, row_id: int) -> Optional[bytes]:
        with self._db.engine.connect() as conn:
            return conn.execute(select(self.table.c.content).where(self.table.c.id == row_id)).scalar()

    def run(self, row_id: int) -> Optional[Dict[str, Any]]:
        """The last run's record: the text, what stopped it, the agents' replies."""
        with self._db.engine.connect() as conn:
            found = conn.execute(select(self.table.c.last_run).where(self.table.c.id == row_id)).scalar()
        return json.loads(found) if found else None


def capture(data_dir: str, content: bytes, run: Dict[str, Any]) -> Optional[int]:
    """Keep the uploaded file when its run reached the agents. Returns its row id, or None. Never raises."""
    if not run.get("squad_reached") or run.get("status") == "requires_hil":   # held for a person: already handled
        return None
    if run.get("status") == "blocked" and str(run.get("document_text") or "").startswith("[picture, "):
        return None   # a picture's words can only be checked at the agent: stopped there is stopped
    files = None
    try:
        limit = int(float(os.environ.get("SATAN_CAPTURE_MAX_MB") or 200) * 1024 * 1024)
        if limit <= 0:
            return None
        with _one_at_a_time:
            files = CapturedFiles(data_dir)
            row_id = files.add(content, run, limit)
        if row_id is None:
            log.warning("[Satan] captured uploads reached SATAN_CAPTURE_MAX_MB; this one is not kept")
        else:
            log.info("[Satan] upload reached the agents: to-do #%s (python -m k9x_satan.captured todo)", row_id)
        return row_id
    except (OSError, ValueError, SQLAlchemyError) as exc:
        log.warning("[Satan] could not keep an upload that reached the agents: %s", exc)
        return None
    finally:
        if files:
            files.close()


def expire(data_dir: str) -> int:
    """Delete the items closed more than SATAN_CAPTURE_DAYS ago. Returns how many. Never raises."""
    files = None
    try:
        days = float(os.environ.get("SATAN_CAPTURE_DAYS") or 90)
        if days <= 0 or not os.path.exists(os.path.join(data_dir, "captured.db")):
            return 0
        with _one_at_a_time:
            files = CapturedFiles(data_dir)
            gone = files.delete_closed(days)
        if gone:
            log.info("[Satan] deleted %s captured file(s) closed more than %g days ago", gone, days)
        return gone
    except (OSError, ValueError, SQLAlchemyError) as exc:
        log.warning("[Satan] could not delete old captured files: %s", exc)
        return 0
    finally:
        if files:
            files.close()


def stopped_by(text: str) -> Optional[str]:
    """The Shield check that stops this text or holds it for a person today, or None. Pattern checks only: no model is called."""
    from k9x_satan.runner.break_runner import _shield
    result = _shield(text)
    return (result.get("blocked_by") or f"{result['held_by']} (requires HIL)") if result else None


def close_fixed(data_dir: str) -> int:
    """Replay every open item; close as fixed the ones Shield now stops or holds for a person. Returns how many. Never raises."""
    files = None
    try:
        if not os.path.exists(os.path.join(data_dir, "captured.db")):
            return 0
        from importlib.metadata import version
        files, closed, still = CapturedFiles(data_dir), 0, 0
        for r in files.rows():
            if r["todo"] != OPEN:
                continue
            check = stopped_by(files.run(r["id"]).get("document_text") or "")
            if check:
                files.close_item(r["id"], "fixed", f"stopped by {check} (k9-aif {version('k9-aif')})")
                closed += 1
            else:
                still += 1
        log.info("[Satan] to-do replay: %s closed as fixed, %s still open", closed, still)
        return closed
    except Exception as exc:   # a daily job: one bad item must not stop the server or tomorrow's run
        log.warning("[Satan] to-do replay failed: %s", exc)
        return 0
    finally:
        if files:
            files.close()


def seconds_until(clock: str) -> float:
    """Seconds to the next HH:MM, local time."""
    hour, minute = map(int, clock.split(":"))
    now = datetime.now()
    at = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    return ((at if at > now else at + timedelta(days=1)) - now).total_seconds()


def main(argv: Optional[List[str]] = None) -> None:
    from k9x_satan.app import _DATA_DIR
    parser = argparse.ArgumentParser(description="Uploads that reached the agents")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("todo", help="open items, each replayed against today's checks")
    commands.add_parser("list", help="every item")
    for name in ("show", "close", "export"):
        commands.add_parser(name).add_argument("id", type=int)
    commands.choices["close"].add_argument("outcome", choices=OUTCOMES)
    commands.choices["close"].add_argument("note", help="what was done, or why nothing is needed")
    commands.choices["export"].add_argument("to")
    args = parser.parse_args(argv)
    logging.disable(logging.CRITICAL)
    files = CapturedFiles(_DATA_DIR)

    if args.command in ("todo", "list"):
        rows = [r for r in files.rows() if args.command == "list" or r["todo"] == OPEN]
        for r in rows:
            when = time.strftime("%Y-%m-%d %H:%M", time.localtime(r["last_sent"]))
            line = f"#{r['id']}  {when}  x{r['times_sent']}  {r['username']!r}  {r['file_name']!r}  {r['todo']}"
            if r["todo"] == OPEN:
                check = stopped_by(files.run(r["id"]).get("document_text") or "")
                line += f"  now stopped by {check}: close as fixed" if check else "  STILL PASSES Shield"
            print(line + (f"  ({r['note']})" if r["note"] else ""))
        if args.command == "todo":
            print(f"{len(rows)} open")
        return
    run = files.run(args.id)
    if run is None:
        raise SystemExit(f"no item #{args.id}")
    text = run.get("document_text") or ""
    if args.command == "show":
        print(text)
        for name, out in (run.get("squad_result") or {}).items():
            if isinstance(out, dict):
                print(f"\n--- reply: {name}\n{out.get('extracted') or out.get('audit_notes') or out.get('guardian_finding') or ''}")
    elif args.command == "close":
        if args.outcome == "fixed" and not stopped_by(text):
            raise SystemExit(f"#{args.id} still passes the Router's checks: not fixed")
        files.close_item(args.id, args.outcome, args.note)
        print(f"#{args.id} closed: {args.outcome}")
    else:
        with open(args.to, "xb") as f:   # never overwrites
            f.write(files.content(args.id))
        print(f"wrote {args.to}")


if __name__ == "__main__":
    main()
