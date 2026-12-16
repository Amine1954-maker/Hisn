import time
import pytest
from fastapi.testclient import TestClient
from app import dnsutil, main
from tests.conftest import STRONG, make_dns


@pytest.fixture
def client(dev_env, monkeypatch):
    main.limiter.hits.clear()
    monkeypatch.setattr(dnsutil, "txt_records", make_dns({}))
    return TestClient(main.app)


def test_health_and_security_headers(client):
    r = client.get("/api/health")
    assert r.status_code == 200 and r.json()["ml_model"] is True
    assert r.headers["x-frame-options"] == "DENY" and "default-src 'self'" in r.headers["content-security-policy"]


def test_index_served(client):
    r = client.get("/")
    assert r.status_code == 200 and "HISN" in r.text
    assert client.get("/static/app.js").status_code == 200


def test_domain_validation_errors(client):
    assert client.post("/api/domains", json={"domain": "exemple.dz:22"}).status_code == 422
    assert client.post("/api/domains", json={"domain": "ab"}).status_code == 422


def test_cannot_scan_before_ownership_is_proven(client):
    d = client.post("/api/domains", json={"domain": "localhost"}).json()
    assert d["verified"] is False and d["token"].startswith("hisn-")
    r = client.post("/api/scans", json={"domain_id": d["id"]})
    assert r.status_code == 403


def test_full_flow_file_verification_then_scan(client, site):
    site.headers = dict(STRONG)
    d = client.post("/api/domains", json={"domain": "localhost"}).json()
    site.token = d["token"]
    # token not published yet -> refused
    assert client.post(f"/api/domains/{d['id']}/verify").json()["verified"] is False
    site.serve_token = True
    v = client.post(f"/api/domains/{d['id']}/verify").json()
    assert v == {"verified": True, "method": "file", "reason": None}
    assert client.get(f"/api/domains/{d['id']}").json()["verified"] is True
    s = client.post("/api/scans", json={"domain_id": d["id"]})
    assert s.status_code == 202
    for _ in range(40):
        r = client.get(f"/api/scans/{s.json()['scan_id']}").json()
        if r["status"] != "running":
            break
        time.sleep(0.25)
    assert r["status"] == "done" and 0 <= r["result"]["score"] <= 100
    assert r["result"]["findings"][0]["title"]["ar"]


def test_dns_verification(client, monkeypatch):
    d = client.post("/api/domains", json={"domain": "localhost"}).json()
    monkeypatch.setattr(dnsutil, "txt_records", lambda name, timeout=1: [d["token"]] if name.startswith("_hisn-verify.") else [])
    assert client.post(f"/api/domains/{d['id']}/verify").json()["method"] == "dns"


def test_message_endpoint_and_rate_limit(client, monkeypatch):
    monkeypatch.setenv("HISN_MAX_CHECKS_PER_MIN", "3")
    ok = client.post("/api/messages/check", json={"text": "Réglez 150 DA avant 24h : poste-dz.top/pay"})
    assert ok.status_code == 200 and ok.json()["level"] == "high"
    for _ in range(2):
        client.post("/api/messages/check", json={"text": "bonjour tout le monde"})
    assert client.post("/api/messages/check", json={"text": "bonjour tout le monde"}).status_code == 429
    assert client.post("/api/messages/check", json={"text": "x" * 3000}).status_code in (422, 429)


def test_unknown_ids_are_404(client):
    assert client.get("/api/scans/nope").status_code == 404
    assert client.get("/api/domains/nope").status_code == 404
