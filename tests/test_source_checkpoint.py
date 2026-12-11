"""Live Source checkpoints: the engagement digest is written while the scan runs."""
from __future__ import annotations

import asyncio

import pytest

from core import session as scan_session
from core import source_checkpoint as cp

BOUND = {"name": "prod-web", "url": "http://127.0.0.1:7801"}


@pytest.fixture
def writes(findings_file, coverage_file, tmp_path, monkeypatch):
    """A running session bound to a Source, with every ingest recorded instead of sent."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SOURCE_REGISTRY", str(tmp_path / "sources.yaml"))
    monkeypatch.delenv(cp.INTERVAL_ENV, raising=False)
    seen: list[dict] = []
    answer = {"ok": True}

    async def _fake_ingest(notes, source=None):
        seen.append({"text": notes[0]["text"], "id": notes[0]["id"], "source": source})
        return dict(answer)

    monkeypatch.setattr("core.source_client.ingest_best_effort", _fake_ingest)
    scan_session.start("http://acme.test", source_instance=BOUND)
    return seen, answer


def _learn(tech: str) -> None:
    current = scan_session.get()
    current.setdefault("known_assets", {}).setdefault("technologies", []).append(tech)


async def _settle() -> None:
    await asyncio.gather(*list(cp._tasks))


def test_interval_setting(monkeypatch):
    monkeypatch.delenv(cp.INTERVAL_ENV, raising=False)
    assert cp.interval() == 60.0
    for raw, want in (("0", 0.0), ("15", 15.0), ("off", None), ("NONE", None),
                      ("abc", 60.0), ("-5", 60.0), ("nan", 60.0), ("inf", 60.0)):
        monkeypatch.setenv(cp.INTERVAL_ENV, raw)
        assert cp.interval() == want


@pytest.mark.asyncio
async def test_writes_once_then_only_when_the_digest_changed(writes, monkeypatch):
    seen, _ = writes
    monkeypatch.setenv(cp.INTERVAL_ENV, "0")

    assert cp.checkpoint() is True
    await _settle()
    assert len(seen) == 1 and seen[0]["id"].endswith("-digest") and seen[0]["source"] == BOUND
    assert "Status: running" in seen[0]["text"]

    assert cp.checkpoint() is False          # nothing new to say
    await _settle()
    assert len(seen) == 1

    _learn("Django")
    assert cp.checkpoint() is True
    await _settle()
    assert len(seen) == 2 and "Django" in seen[1]["text"]


@pytest.mark.asyncio
async def test_a_change_inside_the_interval_is_written_when_it_ends(writes, monkeypatch):
    seen, _ = writes
    monkeypatch.setenv(cp.INTERVAL_ENV, "0.2")

    assert cp.checkpoint() is True
    await _settle()
    _learn("nginx")
    assert cp.checkpoint() is False          # too soon: held, not dropped
    assert cp.checkpoint() is False          # and only one timer is armed
    assert len(seen) == 1

    await asyncio.sleep(0.4)
    await _settle()
    assert len(seen) == 2 and "nginx" in seen[1]["text"]


@pytest.mark.asyncio
async def test_a_refused_write_is_tried_again(writes, monkeypatch):
    seen, answer = writes
    monkeypatch.setenv(cp.INTERVAL_ENV, "0")

    answer["ok"] = False                     # Source is down
    assert cp.checkpoint() is True
    await _settle()
    answer["ok"] = True
    assert cp.checkpoint() is True           # same digest, still owed
    await _settle()
    assert len(seen) == 2 and seen[0]["text"] == seen[1]["text"]
    assert cp.checkpoint() is False


@pytest.mark.asyncio
async def test_off_keeps_only_the_terminal_writes(writes, monkeypatch):
    seen, _ = writes
    monkeypatch.setenv(cp.INTERVAL_ENV, "off")
    assert cp.checkpoint() is False
    await _settle()
    assert seen == []

    assert cp.checkpoint(force=True) is True
    await _settle()
    assert len(seen) == 1


@pytest.mark.asyncio
async def test_force_ignores_the_interval_and_a_finished_status(writes):
    seen, _ = writes
    assert cp.checkpoint() is True
    await _settle()

    scan_session.get()["status"] = "limit_reached"
    assert cp.checkpoint() is False          # not running: nothing live to checkpoint
    assert cp.checkpoint(force=True) is True
    await _settle()
    assert len(seen) == 2 and "Status: limit_reached" in seen[1]["text"]


def test_force_without_an_event_loop_still_writes(writes):
    seen, _ = writes
    assert cp.checkpoint() is False          # live checkpoints need the server's loop
    assert cp.checkpoint(force=True) is True
    assert len(seen) == 1


@pytest.mark.asyncio
async def test_nothing_is_written_without_a_destination_or_a_session(writes, monkeypatch):
    seen, _ = writes
    scan_session.get()["source_instance"] = None
    assert cp.checkpoint() is False and cp.checkpoint(force=True) is False

    monkeypatch.setattr(cp.scan_session, "get", lambda: None)
    assert cp.checkpoint() is False
    await _settle()
    assert seen == []


@pytest.mark.asyncio
async def test_a_new_session_starts_from_nothing_written(writes, monkeypatch):
    seen, _ = writes
    monkeypatch.setenv(cp.INTERVAL_ENV, "600")
    assert cp.checkpoint() is True
    await _settle()

    scan_session.start("http://other.test", source_instance=BOUND)
    assert cp.checkpoint() is True           # the old session's interval does not hold this one back
    await _settle()
    assert len(seen) == 2 and seen[0]["id"] != seen[1]["id"]


@pytest.mark.asyncio
async def test_a_failing_checkpoint_never_raises(writes, monkeypatch):
    monkeypatch.setattr(cp, "_digest", lambda current: 1 / 0)
    assert cp.checkpoint() is False
    assert cp.checkpoint(force=True) is False


@pytest.mark.asyncio
async def test_the_first_write_is_not_held_back_on_a_freshly_booted_machine(writes, monkeypatch):
    # time.monotonic() counts from an arbitrary zero, often boot: on a machine up for
    # less than the interval, "never written" must not look like "written at 0".
    seen, _ = writes
    monkeypatch.setenv(cp.INTERVAL_ENV, "600")
    monkeypatch.setattr(cp.time, "monotonic", lambda: 12.0)
    assert cp.checkpoint() is True
    await _settle()
    assert len(seen) == 1
    _learn("Django")
    assert cp.checkpoint() is False          # the second one is spaced as usual
