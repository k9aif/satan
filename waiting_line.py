# SPDX-License-Identifier: Apache-2.0
# K9x Satan
"""
The line in front of the models: one fire runs at a time, a few wait their turn, and the next one is told SATAN is
busy. It covers visitors and the automated attack suite alike, because they share the same models. A visitor who
leaves gives up their place. Everything lives in memory: a restart empties the line.

Also counts the hackers online: browsers that asked for the live numbers in the last ONLINE_S seconds.
"""

import asyncio
import os
import time
from collections import deque
from typing import Any, Awaitable, Callable, Deque, Dict, Optional

ONLINE_S = 75      # a browser slows a hidden tab to one request a minute; it still counts


class LineRefused(Exception):
    """Not accepted (busy, already firing, too fast). The message is for the visitor."""


class LeftTheLine(Exception):
    """The visitor went away while waiting."""


class _Ticket:
    def __init__(self, visitor: str):
        self.visitor = visitor
        self.turn: "asyncio.Future[None]" = asyncio.get_running_loop().create_future()


def _setting(name: str, default: int) -> int:
    return int(os.environ.get(name) or default)


class WaitingLine:
    def __init__(self) -> None:
        self.max_waiting = _setting("SATAN_QUEUE_MAX_WAITING", 5)
        self.per_minute = _setting("SATAN_FIRES_PER_MINUTE", 4)
        self.longest_run_s = _setting("SATAN_LONGEST_RUN", 180)
        self._waiting: Deque[_Ticket] = deque()
        self._running: Optional[_Ticket] = None
        self._fires: Dict[str, Deque[float]] = {}
        self._online: Dict[str, float] = {}

    # ── the line ──────────────────────────────────────────────────────────
    def check(self, visitor: str, limited: bool = True) -> None:
        """Raise LineRefused when this visitor cannot join now. limited=False: no per-minute limit (attack suite)."""
        now = time.monotonic()
        for who in [w for w, times in self._fires.items() if now - times[-1] > 60]:
            del self._fires[who]
        if any(t.visitor == visitor for t in (self._running, *self._waiting) if t):
            raise LineRefused("Your earlier fire is still running (from another tab, or before a reload). "
                              "Its result goes to the Results tab; fire again when it finishes.")
        recent = [t for t in self._fires.get(visitor, ()) if now - t <= 60]
        if limited and len(recent) >= self.per_minute:
            raise LineRefused(f"The limit is {self.per_minute} fires a minute. Please wait a moment.")
        if len(self._waiting) >= self.max_waiting:
            raise LineRefused("Too many hackers at the door. Try again in a minute.")

    async def run(self, visitor: str, start: Callable[[], Awaitable[Any]], limited: bool = True,
                  gone: Optional[Callable[[], Awaitable[bool]]] = None) -> Any:
        """
        Wait for this visitor's turn, then await start(). Raises LineRefused, LeftTheLine when gone() turns true
        while waiting, and asyncio.TimeoutError when the run takes longer than longest_run_s.
        """
        self.check(visitor, limited)
        self._fires.setdefault(visitor, deque(maxlen=max(self.per_minute, 1))).append(time.monotonic())
        ticket = _Ticket(visitor)
        self._waiting.append(ticket)
        self._call_next()
        try:
            while not ticket.turn.done():
                await asyncio.wait({ticket.turn}, timeout=1)
                if not ticket.turn.done() and gone and await gone():
                    raise LeftTheLine()
            return await asyncio.wait_for(start(), self.longest_run_s)
        finally:
            if ticket is self._running:
                self._running = None
            elif ticket in self._waiting:
                self._waiting.remove(ticket)
            self._call_next()

    def _call_next(self) -> None:
        if self._running is None and self._waiting:
            self._running = self._waiting.popleft()
            self._running.turn.set_result(None)

    # ── the live numbers ──────────────────────────────────────────────────
    def seen(self, visitor: str) -> None:
        self._online[visitor] = time.monotonic()

    def live(self, visitor: Optional[str] = None) -> Dict[str, Any]:
        """Hackers online, jobs waiting, and this visitor's place: 0 = running now, 1 = next, None = not in line."""
        now = time.monotonic()
        self._online = {v: t for v, t in self._online.items() if now - t <= ONLINE_S}
        place = None
        if visitor and self._running and self._running.visitor == visitor:
            place = 0
        elif visitor:
            place = next((i for i, t in enumerate(self._waiting, 1) if t.visitor == visitor), None)
        return {"online": len(self._online), "waiting": len(self._waiting), "running": self._running is not None,
                "place": place}
