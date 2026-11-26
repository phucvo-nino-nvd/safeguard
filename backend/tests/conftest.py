import pytest


@pytest.fixture(autouse=True)
def _no_real_api_keys(monkeypatch):
    for name in ("DATALAB_API_KEY", "OPENROUTER_API_KEY", "OPENAI_API_KEY", "VIRUSTOTAL_API_KEY", "URLHAUS_AUTH_KEY"):
        monkeypatch.delenv(name, raising=False)
