import asyncio
from datetime import datetime, timezone

import pytest

from app.routers import blockchain_history as history


def test_monitor_recovers_after_temporary_cycle_failure(monkeypatch):
    async def run_test():
        calls = {"cycle": 0, "sleep": 0}

        def fake_root():
            return "unused-test-root"

        async def fake_to_thread(function, root):
            calls["cycle"] += 1
            if calls["cycle"] == 1:
                raise ConnectionError("temporary RPC outage")
            return {
                "checked": 1,
                "updated": 1,
                "pending": 0,
                "confirmed": 1,
                "errors": 0,
            }

        async def fake_sleep(interval):
            calls["sleep"] += 1
            if calls["sleep"] == 2:
                raise asyncio.CancelledError()

        monkeypatch.setattr(history.audit_trust_anchor, "_default_anchor_root", fake_root)
        monkeypatch.setattr(history.asyncio, "to_thread", fake_to_thread)
        monkeypatch.setattr(history.asyncio, "sleep", fake_sleep)
        monkeypatch.setenv("NOEXIF_BLOCKCHAIN_MONITOR_INTERVAL_SECONDS", "10")

        history._monitor_state.update({
            "running": True,
            "last_run": None,
            "last_successful_run": None,
            "last_result": None,
            "last_error": None,
            "consecutive_failures": 0,
        })

        with pytest.raises(asyncio.CancelledError):
            await history._monitor_loop()

        assert calls["cycle"] == 2
        assert history._monitor_state["last_error"] is None
        assert history._monitor_state["consecutive_failures"] == 0
        assert history._monitor_state["last_successful_run"] is not None
        assert history._monitor_state["last_result"]["confirmed"] == 1
        assert history._monitor_state["running"] is False


def test_monitor_status_reports_degraded_after_failure_threshold(monkeypatch):
    monkeypatch.setenv("NOEXIF_BLOCKCHAIN_MONITOR_FAILURE_THRESHOLD", "3")
    history._monitor_state.update({
        "running": True,
        "last_successful_run": datetime.now(timezone.utc).isoformat(),
        "consecutive_failures": 3,
    })

    class ActiveTask:
        def done(self):
            return False

    monkeypatch.setattr(history, "_monitor_task", ActiveTask())
    status = history.get_blockchain_monitor_status()

    assert status["task_active"] is True
    assert status["health"] == "degraded"
    assert status["consecutive_failures"] == 3


def test_monitor_status_reports_healthy_after_success(monkeypatch):
    history._monitor_state.update({
        "running": True,
        "last_successful_run": datetime.now(timezone.utc).isoformat(),
        "consecutive_failures": 0,
    })

    class ActiveTask:
        def done(self):
            return False

    monkeypatch.setattr(history, "_monitor_task", ActiveTask())
    status = history.get_blockchain_monitor_status()

    assert status["health"] == "healthy"
    assert status["consecutive_failures"] == 0


def test_monitor_status_reports_stopped_without_active_task(monkeypatch):
    monkeypatch.setattr(history, "_monitor_task", None)
    history._monitor_state.update({
        "running": False,
        "consecutive_failures": 0,
    })

    status = history.get_blockchain_monitor_status()

    assert status["task_active"] is False
    assert status["health"] == "stopped"
