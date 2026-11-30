import base64

from fastapi.testclient import TestClient

from api.main import app


def _basic(password):
    return {"Authorization": "Basic " + base64.b64encode(f"u:{password}".encode()).decode()}


def test_site_password_guards_everything_but_healthz(monkeypatch):
    client = TestClient(app)
    assert client.get("/settings").status_code == 200
    monkeypatch.setenv("SITE_PASSWORD", "mật-khẩu")
    assert client.get("/healthz").status_code == 200
    assert client.get("/settings").status_code == 401
    assert client.get("/settings", headers=_basic("sai")).status_code == 401
    assert client.get("/settings", headers={"Authorization": "Basic !!!"}).status_code == 401
    assert client.get("/settings", headers=_basic("mật-khẩu")).status_code == 200
