import os
import tempfile

import pytest

os.environ.setdefault("BNK_DATA_DIR", tempfile.mkdtemp())
os.environ["ADMIN_TOKEN"] = "test-owner-token"
os.environ["INGEST_TOKEN"] = "test-agent-token"

from fastapi.testclient import TestClient  # noqa: E402

from app.config import settings  # noqa: E402
from app.main import app  # noqa: E402

needs_model = pytest.mark.skipif(not (settings.model_dir / "ids_model.joblib").exists(),
                                 reason="run ml/train.py first")


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def test_health_and_security_headers(client):
    r = client.get("/api/health")
    assert r.status_code == 200 and r.json()["ok"]
    page = client.get("/")
    assert page.status_code == 200
    csp = page.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "frame-ancestors 'none'" in csp
    assert page.headers["x-content-type-options"] == "nosniff"


def test_scan_rejects_bad_input(client):
    assert client.post("/api/scans", json={"domain": "127.0.0.1"}).status_code == 400
    assert client.post("/api/scans", json={"domain": "nope"}).status_code == 400
    assert client.get("/api/scans/does-not-exist").status_code == 404


def test_owner_endpoints_need_token(client):
    assert client.post("/api/watchlist", json={"domain": "example.com"}).status_code == 401
    bad = {"Authorization": "Bearer wrong"}
    assert client.get("/api/owner/check", headers=bad).status_code == 401
    ok = {"Authorization": "Bearer test-owner-token"}
    assert client.get("/api/owner/check", headers=ok).status_code == 200
    assert client.get("/api/watchlist").status_code == 200  # public read


@needs_model
def test_metrics_and_upload(client):
    m = client.get("/api/model/metrics").json()
    assert m["experiments"]["deployed"]["features"] == 38
    sample = client.get("/api/traffic/sample.csv")
    assert sample.status_code == 200
    r = client.post("/api/traffic/analyse", content=sample.content, headers={"Content-Type": "text/csv"})
    body = r.json()
    assert r.status_code == 200, body
    assert body["has_truth"] and body["accuracy"] > 0.9
    bad = client.post("/api/traffic/analyse", content=b"a,b\n1,2\n", headers={"Content-Type": "text/csv"})
    assert bad.status_code == 400 and "missing" in bad.json()["detail"]


@needs_model
def test_agent_ingest_requires_token(client):
    flow = {"features": {"Flow Duration": 1000}, "src": "203.0.113.4", "dst": "192.0.2.1", "sport": 1, "dport": 22}
    assert client.post("/api/traffic/ingest", json={"flows": [flow]}).status_code == 401
    r = client.post("/api/traffic/ingest", json={"flows": [flow]},
                    headers={"Authorization": "Bearer test-agent-token"})
    assert r.status_code == 200 and r.json()["accepted"] == 1


def test_traffic_status(client):
    s = client.get("/api/traffic/status").json()
    assert "live" in s and "replay" in s["channels"]


def _job_events(client, job_id):
    import json
    import time

    from app.apps.routes import jobs

    deadline = time.time() + 60
    while time.time() < deadline:
        j = jobs.jobs[job_id]
        if j.done:
            return [(e, json.loads(json.dumps(d))) for e, d in j.events]
        time.sleep(0.2)
    raise AssertionError("job did not finish")


def test_apk_demo_end_to_end(client):
    r = client.post("/api/apps/apk/demo")
    assert r.status_code == 200
    events = _job_events(client, r.json()["job_id"])
    done = [d for e, d in events if e == "done"]
    assert done and done[0]["level"] == "critical"


def test_apk_upload_rejects_garbage(client):
    r = client.post("/api/apps/apk", content=b"this is not an apk" * 20,
                    headers={"Content-Type": "application/vnd.android.package-archive"})
    assert r.status_code == 200
    events = _job_events(client, r.json()["job_id"])
    assert any(e == "error" and "not an APK" in d["msg"] for e, d in events)


def test_apk_upload_too_small_and_search_validation(client):
    assert client.post("/api/apps/apk", content=b"PK").status_code == 400
    assert client.post("/api/apps/search", json={"query": "<script>"}).status_code == 400
    assert client.post("/api/apps/search", json={"query": "x"}).status_code == 422
    assert client.get("/api/apps/jobs/nope/events").status_code == 404


@needs_model
def test_visitor_session_flow(client):
    s = client.post("/api/traffic/sessions").json()
    assert s["token"].startswith("bnk_") and not s["connected"]
    flow = {"features": {"Flow Duration": 1000}, "src": "192.168.1.20", "dst": "142.250.1.1", "sport": 50000, "dport": 443}
    auth = {"Authorization": f"Bearer {s['token']}"}
    r = client.post("/api/traffic/ingest", json={"agent": "pc", "flows": [flow]}, headers=auth)
    assert r.status_code == 200 and r.json()["session"] is True
    info = client.get(f"/api/traffic/sessions/{s['id']}").json()
    assert info["connected"] and info["flows"] == 1 and info["agent"] == "pc"
    # the session token cannot be used to guess or read another channel
    assert client.get("/api/traffic/stream?channel=s-nope").status_code == 404
    assert client.delete(f"/api/traffic/sessions/{s['id']}").status_code == 200
    assert client.post("/api/traffic/ingest", json={"flows": []}, headers=auth).status_code == 401
    assert client.get(f"/api/traffic/sessions/{s['id']}").status_code == 404


def test_agent_zip_is_self_contained(client):
    import io
    import zipfile

    r = client.get("/api/agent/bnk-agent.zip")
    assert r.status_code == 200
    names = set(zipfile.ZipFile(io.BytesIO(r.content)).namelist())
    assert {"bnk-agent/agent/bnk_agent.py", "bnk-agent/app/traffic/flows.py",
            "bnk-agent/app/traffic/capture.py", "bnk-agent/requirements.txt"} <= names
    assert not any("config" in n or ".env" in n for n in names)
