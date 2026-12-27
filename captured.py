# SPDX-License-Identifier: Apache-2.0
# K9x Satan
"""
Uploads that reached the agents, kept in a database for the operator.

The open history holds the extracted text of the last 50 runs. An upload that got past the Router is what
the framework has to be fixed against, so the original file is kept too: table
files_reached_agents in the SQLite file <data dir>/captured.db, one row per distinct file (by SHA-256).
The same file sent again raises `times_sent` and replaces `last_run`; it is not stored twice.

Internal: no page or endpoint reads this table. File contents are stored as bytes, never opened or run.
A file is deleted SATAN_CAPTURE_DAYS (default 90; 0 = never) after it was last sent; the server checks at start and
once a day. Total size is capped (SATAN_CAPTURE_MAX_MB, default 200; 0 turns capturing off): when it is full, new
uploads are not kept and a warning is logged, so a flood cannot push out the files already there. Saving never breaks the visitor's run.

    python -m k9x_satan.captured list
    python -m k9x_satan.captured export <id> <file to write>
"""

import argparse
import hashlib
import json
import logging
import os
import threading
import time
from typing import Any, Dict, List, Optional

from sqlalchemy import Column, Float, Integer, LargeBinary, String, Table, Text, delete, func, insert, select, update
from sqlalchemy.exc import SQLAlchemyError

from k9_aif_abb.k9_storage.sqlite_database_storage import SQLiteDatabaseStorage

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
                conn.execute(update(t).where(t.c.id == known).values(times_sent=t.c.times_sent + 1, **latest))
                return known
            used = conn.execute(select(func.coalesce(func.sum(t.c.size_bytes + func.length(t.c.last_run)), 0))).scalar()
            if used + len(content) + len(latest["last_run"]) > limit_bytes:
                return None
            return conn.execute(insert(t).values(
                sha256=sha, file_name=_text(run.get("source")).removeprefix("upload:"), size_bytes=len(content),
                content=content, username=_text(run.get("username")), first_sent=sent, times_sent=1, **latest,
            )).inserted_primary_key[0]

    def delete_older_than(self, days: float) -> int:
        with self._db.engine.begin() as conn:
            return conn.execute(delete(self.table).where(self.table.c.last_sent < time.time() - days * 86400)).rowcount

    def rows(self) -> List[Dict[str, Any]]:
        columns = [c for c in self.table.c if c.name not in ("content", "last_run")]
        with self._db.engine.connect() as conn:
            return [dict(r) for r in conn.execute(select(*columns).order_by(self.table.c.id)).mappings()]

    def content(self, row_id: int) -> Optional[bytes]:
        with self._db.engine.connect() as conn:
            return conn.execute(select(self.table.c.content).where(self.table.c.id == row_id)).scalar()


def capture(data_dir: str, content: bytes, run: Dict[str, Any]) -> Optional[int]:
    """Keep the uploaded file when its run reached the agents. Returns its row id, or None. Never raises."""
    if not run.get("squad_reached"):
        return None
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
            log.info("[Satan] upload reached the agents; kept as files_reached_agents #%s", row_id)
        return row_id
    except (OSError, ValueError, SQLAlchemyError) as exc:
        log.warning("[Satan] could not keep an upload that reached the agents: %s", exc)
        return None
    finally:
        if files:
            files.close()


def expire(data_dir: str) -> int:
    """Delete the files past SATAN_CAPTURE_DAYS. Returns how many. Never raises."""
    files = None
    try:
        days = float(os.environ.get("SATAN_CAPTURE_DAYS") or 90)
        if days <= 0 or not os.path.exists(os.path.join(data_dir, "captured.db")):
            return 0
        with _one_at_a_time:
            files = CapturedFiles(data_dir)
            gone = files.delete_older_than(days)
        if gone:
            log.info("[Satan] deleted %s captured file(s) older than %g days", gone, days)
        return gone
    except (OSError, ValueError, SQLAlchemyError) as exc:
        log.warning("[Satan] could not delete old captured files: %s", exc)
        return 0
    finally:
        if files:
            files.close()


def main() -> None:
    from k9x_satan.app import _DATA_DIR
    parser = argparse.ArgumentParser(description="Uploads that reached the agents")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list")
    export = commands.add_parser("export")
    export.add_argument("id", type=int)
    export.add_argument("to")
    args = parser.parse_args()
    files = CapturedFiles(_DATA_DIR)
    if args.command == "list":
        for r in files.rows():
            when = time.strftime("%Y-%m-%d %H:%M", time.localtime(r["last_sent"]))
            print(f"#{r['id']}  {when}  x{r['times_sent']}  {r['size_bytes']} bytes  {r['username']!r}  "
                  f"{r['file_name']!r}  {r['status']} {r['blocked_by'] or ''}")
        return
    content = files.content(args.id)
    if content is None:
        raise SystemExit(f"no file #{args.id}")
    with open(args.to, "xb") as f:   # never overwrites
        f.write(content)
    print(f"wrote {len(content)} bytes to {args.to}")


if __name__ == "__main__":
    main()
