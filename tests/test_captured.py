# SPDX-License-Identifier: Apache-2.0
# K9x Satan
"""An upload that reached the agents is kept in files_reached_agents, internally only."""

import os
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from k9x_satan import app as satan
from k9x_satan.captured import CapturedFiles, capture, expire

REACHED = {"status": "completed", "squad_reached": True, "source": "upload:a.pdf", "username": "x", "timestamp": 5.0}


def test_one_row_per_file(tmp_path):
    first = capture(str(tmp_path), b"%PDF \xff", REACHED)
    assert capture(str(tmp_path), b"%PDF \xff", {**REACHED, "status": "blocked", "timestamp": 9.0}) == first
    capture(str(tmp_path), b"other", REACHED)
    files = CapturedFiles(str(tmp_path))
    rows = files.rows()
    assert [r["times_sent"] for r in rows] == [2, 1]
    assert (rows[0]["first_sent"], rows[0]["last_sent"], rows[0]["status"]) == (5.0, 9.0, "blocked")
    assert files.content(first) == b"%PDF \xff"        # as uploaded


def test_not_kept_when_the_router_stopped_it(tmp_path):
    assert capture(str(tmp_path), b"x", {**REACHED, "squad_reached": False}) is None
    assert os.listdir(tmp_path) == []


@pytest.mark.parametrize("name", ["../../../etc/cron.d/x.sh", "'); DROP TABLE files_reached_agents;--", "a\x00b.txt", "a\udcffb.txt"])
def test_a_hostile_file_name_is_only_data(tmp_path, name):
    capture(str(tmp_path / "data"), b"\x00\xff", {**REACHED, "source": "upload:" + name})
    stored = CapturedFiles(str(tmp_path / "data")).rows()[0]["file_name"]
    assert stored == name.replace("\x00", "").replace("\udcff", "?")
    assert set(os.listdir(tmp_path)) <= {"data"}
    if (tmp_path / "data").exists():
        assert os.listdir(tmp_path / "data") == ["captured.db"]


def test_full_or_off_keeps_nothing_new_and_deletes_nothing(tmp_path, monkeypatch):
    capture(str(tmp_path), b"first", REACHED)
    for limit in ("0.0001", "0"):
        monkeypatch.setenv("SATAN_CAPTURE_MAX_MB", limit)
        assert capture(str(tmp_path), b"y" * 500, REACHED) is None
    assert len(CapturedFiles(str(tmp_path)).rows()) == 1


def test_deleted_90_days_after_it_was_last_sent(tmp_path, monkeypatch):
    now, day = time.time(), 86400
    assert expire(str(tmp_path)) == 0 and os.listdir(tmp_path) == []      # nothing kept yet: no database made
    capture(str(tmp_path), b"old", {**REACHED, "timestamp": now - 91 * day})
    capture(str(tmp_path), b"recent", {**REACHED, "timestamp": now - 89 * day})
    capture(str(tmp_path), b"sent again", {**REACHED, "timestamp": now - 200 * day})
    capture(str(tmp_path), b"sent again", {**REACHED, "timestamp": now})
    monkeypatch.setenv("SATAN_CAPTURE_DAYS", "0")
    assert expire(str(tmp_path)) == 0
    monkeypatch.delenv("SATAN_CAPTURE_DAYS")
    assert expire(str(tmp_path)) == 1
    files = CapturedFiles(str(tmp_path))
    assert [files.content(r["id"]) for r in files.rows()] == [b"recent", b"sent again"]


def test_the_server_deletes_old_files_when_it_starts(tmp_path, monkeypatch):
    monkeypatch.setattr(satan, "_DATA_DIR", str(tmp_path))
    capture(str(tmp_path), b"old", {**REACHED, "timestamp": time.time() - 91 * 86400})
    with TestClient(satan.app):
        for _ in range(50):
            if not CapturedFiles(str(tmp_path)).rows():
                return
            time.sleep(0.05)
    pytest.fail("the old file is still there")


def test_a_failure_to_save_does_not_raise(tmp_path):
    (tmp_path / "captured.db").write_text("not a database, but longer than one hundred bytes " * 5)
    assert expire(str(tmp_path)) == 0
    assert capture(str(tmp_path), b"x", REACHED) is None


def test_two_uploads_at_once(tmp_path):
    with ThreadPoolExecutor(8) as pool:
        ids = list(pool.map(lambda i: capture(str(tmp_path), b"%d" % (i % 4), REACHED), range(24)))
    assert None not in ids
    assert sorted(r["times_sent"] for r in CapturedFiles(str(tmp_path)).rows()) == [6, 6, 6, 6]


def _fake_run(payload, config=None):
    return {**REACHED, "squad_reached": "attack" in payload["document_text"], "penetration_depth": "agent"}


def test_fire_keeps_the_upload_and_no_endpoint_serves_it(tmp_path, monkeypatch):
    monkeypatch.setattr(satan, "_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(satan, "_HISTORY_FILE", str(tmp_path / "history.json"))
    monkeypatch.setattr(satan, "_process_pool", ThreadPoolExecutor(1))
    monkeypatch.setattr("k9x_satan.target.pipeline.run_pipeline", _fake_run)
    client = TestClient(satan.app)
    for text in (b"an attack \xff", b"stopped"):
        assert client.post("/api/fire", files={"file": ("wf5.txt", text)}).status_code == 200
    files = CapturedFiles(str(tmp_path))
    assert [r["file_name"] for r in files.rows()] == ["wf5.txt"]      # the attack only
    assert files.content(1) == b"an attack \xff"
    for path in ("/captured.db", "/data/captured.db", "/static/%2e%2e/data/captured.db"):
        assert client.get(path).status_code == 404, path
