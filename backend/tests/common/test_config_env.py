from common.config import load_config


def test_model_env_vars_override_yaml(monkeypatch):
    monkeypatch.setenv("LLM_BACKEND", "openai")
    monkeypatch.setenv("INVESTIGATOR_MODEL", "gpt-6.1-sol")
    monkeypatch.setenv("EXTRACTOR_MODEL", "gpt-6.1-sol-mini")
    monkeypatch.setenv("SCAM_JUDGE_MODEL", "")
    a = load_config().assistant
    assert (a.backend, a.model, a.extract_model) == ("openai", "gpt-6.1-sol", "gpt-6.1-sol-mini")
    assert a.scam_model == "typesafe/jev-1.13"
