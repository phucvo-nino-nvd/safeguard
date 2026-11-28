import pytest


@pytest.fixture(autouse=True)
def _no_real_api_keys(monkeypatch):
    for name in (
        "DATALAB_API_KEY",
        "OPENROUTER_API_KEY",
        "OPENAI_API_KEY",
        "VIRUSTOTAL_API_KEY",
        "URLHAUS_AUTH_KEY",
        "SAFE_BROWSING_API_KEY",
        "GOOGLE_PLACE_API_KEY",
        "GOOGLE_VISION_API_KEY",
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(autouse=True)
def _no_real_network(monkeypatch):
    import requests

    def refuse(*a, **k):
        raise requests.ConnectionError("network disabled in tests")

    monkeypatch.setattr(requests.Session, "request", refuse)
    monkeypatch.setattr("socket.getaddrinfo", refuse)
    monkeypatch.setattr("socket.create_connection", refuse)
