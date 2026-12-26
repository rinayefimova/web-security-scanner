import os

import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from app.storage import Store


@pytest.fixture
def client(tmp_path):
    store = Store("sqlite:///" + str(tmp_path / "test.db"))
    with TestClient(create_app(store)) as test_client:
        yield test_client


def test_health_dashboard(client):
    assert client.get("/api/health").json() == {"status": "ok", "storage": "sqlite"}
    assert client.get("/").status_code == 200
    assert "Website audit" in client.get("/").text
    assert client.get("/api/config").status_code == 404


def test_scan_history_report_download(client):
    assert client.get("/api/scans").json() == []
    response = client.post("/api/demo")
    assert response.status_code == 201
    scan = response.json()
    assert scan["mode"] == "demo"
    assert client.get("/api/scans").json()[0]["id"] == scan["id"]
    assert client.get("/api/scans/" + scan["id"]).json() == scan
    export = client.get("/api/scans/" + scan["id"] + "/report")
    assert export.status_code == 200
    assert "attachment" in export.headers["content-disposition"]
    assert export.json() == scan


@pytest.mark.parametrize("payload", [
    {"url": "https://example.com", "authorized": False},
    {"url": "https://example.com/?action=delete", "authorized": True},
    {"url": "http://127.0.0.1", "authorized": True},
])
def test_live_scan_rejects_unauthorized_or_invalid_requests(client, payload):
    assert client.post("/api/scans", json=payload).status_code == 400


def test_unknown_scan(client):
    assert client.get("/api/scans/00000000-0000-0000-0000-000000000000").status_code == 404


@pytest.mark.parametrize("target", ["example.com", "other.example"])
def test_live_request_uses_scanner_without_host_configuration(client, monkeypatch, target):
    from app.demo import demo_report
    calls = []
    def fake_scan(url):
        calls.append(url)
        report = demo_report()
        report["url"] = url
        return report
    monkeypatch.setattr("app.main.crawl", fake_scan)
    response = client.post("/api/scans", json={"url": target, "authorized": True})
    assert response.status_code == 201
    assert response.json()["mode"] == "live"
    assert calls == [f"https://{target}/"]
    assert response.json()["url"] == f"https://{target}/"


@pytest.mark.skipif(not os.getenv("TEST_DATABASE_URL"), reason="Optional PostgreSQL integration")
def test_postgres_roundtrip():
    from app.demo import demo_report
    store = Store(os.environ["TEST_DATABASE_URL"])
    store.initialize()
    record = store.save(demo_report(), "demo")
    assert store.get(record["id"]) == record
    assert any(item["id"] == record["id"] for item in store.list(10))
