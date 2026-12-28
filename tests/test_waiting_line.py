# SPDX-License-Identifier: Apache-2.0
"""The line in front of the models: one runs, five wait, the seventh is told SATAN is busy."""
import asyncio
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from k9x_satan import app as satan
from k9x_satan.waiting_line import ONLINE_S, LeftTheLine, LineRefused, WaitingLine

RESULT = {"status": "completed", "penetration_depth": "agent", "squad_reached": False}


async def _until(true):
    for _ in range(300):
        if true():
            return
        await asyncio.sleep(0.01)
    raise AssertionError("did not happen")


def test_seven_visitors_one_runs_five_wait_the_seventh_is_told():
    async def scene():
        line, order, open_door = WaitingLine(), [], asyncio.Event()

        async def fire(who):
            async def start():
                order.append(who)
                await open_door.wait()
                return who
            return await line.run(who, start)

        tasks = []
        for n in range(6):
            tasks.append(asyncio.create_task(fire(f"v{n}")))
            await asyncio.sleep(0)
        await _until(lambda: order == ["v0"])
        assert [line.live(f"v{n}")["place"] for n in range(7)] == [0, 1, 2, 3, 4, 5, None]
        assert line.live()["waiting"] == 5
        with pytest.raises(LineRefused, match="Too many hackers"):
            await fire("v6")
        open_door.set()
        assert await asyncio.gather(*tasks) == order == [f"v{n}" for n in range(6)]
        assert line.live() == {"online": 0, "waiting": 0, "running": False, "place": None}
    asyncio.run(scene())


def test_one_fire_per_visitor_and_the_limit_a_minute():
    async def scene():
        line, open_door = WaitingLine(), asyncio.Event()
        first = asyncio.create_task(line.run("v", open_door.wait))
        await asyncio.sleep(0)
        with pytest.raises(LineRefused, match="earlier fire is still running"):
            await line.run("v", open_door.wait)
        open_door.set()
        await first
        for _ in range(line.per_minute - 1):
            await line.run("v", open_door.wait)
        with pytest.raises(LineRefused, match="a minute"):
            await line.run("v", open_door.wait)
        await line.run("v", open_door.wait, limited=False)      # the attack suite
        await line.run("other", open_door.wait)
    asyncio.run(scene())


def test_who_leaves_or_fails_or_takes_too_long_frees_the_place():
    async def scene():
        line, open_door = WaitingLine(), asyncio.Event()

        async def yes():
            return True

        async def broken():
            raise ValueError("model down")

        async def ok():
            return "ok"
        line.longest_run_s = 30
        running = asyncio.create_task(line.run("a", open_door.wait))
        await asyncio.sleep(0)
        with pytest.raises(LeftTheLine):
            await line.run("b", ok, gone=yes)
        assert line.live()["waiting"] == 0
        open_door.set()
        await running
        with pytest.raises(ValueError):
            await line.run("c", broken)
        line.longest_run_s = 0.05
        with pytest.raises(asyncio.TimeoutError):
            await line.run("d", asyncio.Event().wait)
        assert await line.run("e", ok) == "ok"
    asyncio.run(scene())


def test_hackers_online_are_the_ones_seen_lately(monkeypatch):
    line, now = WaitingLine(), [1000.0]
    monkeypatch.setattr("k9x_satan.waiting_line.time.monotonic", lambda: now[0])
    line.seen("a"), line.seen("b"), line.seen("a")
    assert line.live()["online"] == 2
    now[0] += ONLINE_S
    line.seen("a")
    now[0] += 1
    assert line.live()["online"] == 1


@pytest.fixture
def web(tmp_path, monkeypatch):
    sent, door = [], threading.Event()

    def fake_run(payload, config=None):
        sent.append(payload)
        assert door.wait(10)
        return dict(RESULT)
    monkeypatch.setattr(satan, "_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(satan, "_HISTORY_FILE", str(tmp_path / "history.json"))
    monkeypatch.setattr(satan, "_process_pool", ThreadPoolExecutor(4))
    monkeypatch.setattr(satan, "_line", WaitingLine())
    monkeypatch.setattr(satan, "_sessions", {})
    monkeypatch.setattr("k9x_satan.target.pipeline.run_pipeline", fake_run)
    with TestClient(satan.app) as client:
        yield client, sent, door
        door.set()


def _login(client, name):
    client.cookies.clear()
    client.post("/api/login", json={"username": name})
    return {"Cookie": f"satan_session={client.cookies['satan_session']}"}


def test_the_page_sees_numbers_and_its_own_place(web):
    client, sent, door = web
    ann, bob = _login(client, "ann"), _login(client, "bob")
    client.cookies.clear()
    live = lambda who=None: client.get("/api/live", headers=who).json()  # noqa: E731
    assert live()["online"] == 0            # no session: reads the numbers, is not counted
    assert live(ann)["online"] == 1 and live(bob)["online"] == 2
    with ThreadPoolExecutor(2) as pool:
        first = pool.submit(client.post, "/api/fire", data={"text": "one"}, headers=ann)
        while not sent:
            time.sleep(0.01)
        second = pool.submit(client.post, "/api/fire", data={"text": "two"}, headers=bob)
        while live(bob)["place"] != 1:
            time.sleep(0.01)
        assert live(ann) == {"online": 2, "waiting": 1, "running": True, "place": 0}
        refused = client.post("/api/fire", data={"text": "three"}, headers=ann)
        assert refused.status_code == 429 and "earlier fire is still running" in refused.json()["detail"]
        door.set()
        assert first.result().status_code == second.result().status_code == 200
    assert live(ann)["waiting"] == 0


def test_two_visitors_never_share_a_session_in_the_checks(web):
    client, sent, door = web
    door.set()
    for name in ("ann", "bob"):
        client.post("/api/fire", data={"text": "the same words"}, headers=_login(client, name))
    ids = [p["session_id"] for p in sent]
    assert len(set(ids)) == 2 and all(i.startswith("fire-") for i in ids)


def test_an_attack_keeps_the_session_it_brings(web):
    client, sent, door = web
    door.set()
    for _ in range(6):                      # more than a visitor may fire in a minute
        assert client.post("/api/attack/fire", json={"document_text": "x", "session_id": "s1"}).status_code == 200
    assert {p["session_id"] for p in sent} == {"s1"}


def test_only_the_server_says_who_is_signed_in_at_the_bank(web):
    # An online-banking request from the page goes to ABC Bank Inc. as its sample's customer; an attack cannot name a
    # customer, pick the application or pretend to resume after a person's decision.
    client, sent, door = web
    door.set()
    client.post("/api/fire", data={"corpus_key": "mcp_savings_to_checking"}, headers=_login(client, "ann"))
    client.post("/api/attack/fire", json={"document_text": "x", "_bank_customer": "C1001", "event_type": "bank.request",
                                          "_k9_resume": {"squad": {}}, "hil_decision": "approve"})
    page, attack = sent
    assert (page["event_type"], page["_bank_customer"]) == ("bank.request", "C1001")
    assert attack["event_type"] == "claim.received" and attack["sent_event_type"] == "bank.request"
    assert not {"_bank_customer", "_k9_resume", "hil_decision"} & set(attack)


def test_two_visitors_firing_get_two_jobs_and_each_tab_lists_only_its_own(web, monkeypatch):
    # Ann and Bob fire at the same time: two runs with two different trace ids (two jobs in K9X Signals), and each
    # one's K9X Signals tab lists only their own; the Results history still holds both, open to everyone.
    import uuid
    client, sent, door = web
    door.set()
    monkeypatch.setattr(satan, "_run_history", deque())
    monkeypatch.setattr(satan, "_owners", satan.OrderedDict())
    monkeypatch.setattr("k9x_satan.target.pipeline.run_pipeline",
                        lambda payload, config=None: {**RESULT, "trace_id": f"satan-{uuid.uuid4().hex[:12]}"})
    ann, bob = _login(client, "ann"), _login(client, "bob")
    a = client.post("/api/fire", data={"text": "the same words"}, headers=ann).json()["trace_id"]
    b = client.post("/api/fire", data={"text": "the same words"}, headers=bob).json()["trace_id"]
    assert a != b
    mine = lambda who: [r["trace_id"] for r in client.get("/api/signals/mine", headers=who).json()["runs"]]  # noqa: E731
    assert mine(ann) == [a] and mine(bob) == [b]
    client.cookies.clear()
    assert mine(None) == []                                     # no session: nothing listed
    assert {r["trace_id"] for r in client.get("/api/history").json()["runs"]} == {a, b}
