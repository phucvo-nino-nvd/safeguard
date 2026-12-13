from fastapi.testclient import TestClient

import api.router as api_main
import common.store.main as store_main
from api.router import app


def test_each_user_only_sees_and_opens_their_own_cases(tmp_path, monkeypatch):
    monkeypatch.setattr(store_main, "ROOT", tmp_path)
    monkeypatch.setenv("CLERK_SECRET_KEY", "sk_test")
    monkeypatch.setattr(api_main, "_clerk_user", lambda r, s: {"Bearer ta": "user_a", "Bearer tb": "user_b"}.get(r.headers.get("authorization", "")))
    c = TestClient(app)
    a, b = {"authorization": "Bearer ta"}, {"authorization": "Bearer tb"}
    sid = c.post("/assistant/sessions", data={"title": "vụ của A"}, headers=a).json()["id"]
    c.post("/assistant/sessions", data={"title": "vụ của B"}, headers=b)
    assert [s["title"] for s in c.get("/assistant/sessions", headers=a).json()["sessions"]] == ["vụ của A"]
    assert [s["title"] for s in c.get("/assistant/sessions", headers=b).json()["sessions"]] == ["vụ của B"]
    assert c.get(f"/assistant/session/{sid}", headers=a).status_code == 200
    for method, path in [("get", f"/assistant/session/{sid}"), ("delete", f"/assistant/session/{sid}"),
                         ("get", f"/assess/{sid}"), ("get", f"/assess/{sid}/stream")]:
        assert getattr(c, method)(path, headers=b).status_code == 404, path
    assert c.post("/assistant/chat", json={"session_id": sid, "message": "hi"}, headers=b).status_code == 404
    assert c.post("/extract", json={"session_id": sid}, headers=b).status_code == 404
    assert c.get(f"/assistant/session/{sid}", headers=a).status_code == 200
    assert c.get("/assistant/sessions").status_code == 401
    assert c.get("/assistant/sessions", headers={"x-user-id": "user_a"}).status_code == 401
    assert c.get("/healthz").status_code == 200


def test_deployed_backend_without_clerk_key_refuses_instead_of_opening(monkeypatch):
    monkeypatch.delenv("CLERK_SECRET_KEY", raising=False)
    monkeypatch.setenv("RAILWAY_ENVIRONMENT", "production")
    c = TestClient(app)
    assert c.get("/assistant/sessions").status_code == 503
    assert c.get("/healthz").status_code == 200


def test_browser_session_token_with_azp_is_accepted_unless_parties_exclude_it(monkeypatch):
    from types import SimpleNamespace as NS
    state = NS(is_signed_in=True, payload={"sub": "user_a", "azp": "https://safeguard-foru.vercel.app"})
    monkeypatch.setattr(api_main, "authenticate_request", lambda r, o: state)
    monkeypatch.delenv("CLERK_AUTHORIZED_PARTIES", raising=False)
    assert api_main._clerk_user(None, "sk") == "user_a"
    monkeypatch.setenv("CLERK_AUTHORIZED_PARTIES", "https://safeguard-foru.vercel.app")
    assert api_main._clerk_user(None, "sk") == "user_a"
    monkeypatch.setenv("CLERK_AUTHORIZED_PARTIES", "https://other.app")
    assert api_main._clerk_user(None, "sk") is None


def test_client_chosen_case_id_is_used_once(tmp_path, monkeypatch):
    monkeypatch.setattr(store_main, "ROOT", tmp_path)
    c = TestClient(app)
    sid = "0123456789abcdef"
    assert c.post("/assistant/sessions", data={"id": sid}).json()["id"] == sid
    assert c.post("/assistant/sessions", data={"id": sid}).status_code == 409
    assert c.post("/assistant/sessions", data={"id": "../x"}).status_code == 422
