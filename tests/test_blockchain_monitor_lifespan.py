from fastapi.testclient import TestClient

from app import main
from app.routers import blockchain_history


def test_app_lifespan_starts_and_stops_receipt_monitor(monkeypatch):
    calls = []

    async def fake_start():
        calls.append("start")

    async def fake_stop():
        calls.append("stop")

    monkeypatch.setattr(blockchain_history, "start_blockchain_receipt_monitor", fake_start)
    monkeypatch.setattr(blockchain_history, "stop_blockchain_receipt_monitor", fake_stop)

    with TestClient(main.app) as client:
        assert client.get("/health").status_code == 200
        assert calls == ["start"]

    assert calls == ["start", "stop"]


def test_monitor_status_reports_task_activity_field():
    response = TestClient(main.app).get("/blockchain/monitor/status")
    assert response.status_code == 200
    assert "task_active" in response.json()
