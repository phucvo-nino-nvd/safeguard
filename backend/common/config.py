from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import yaml
from dotenv import load_dotenv
from pydantic import BaseModel, Field

ROOT = Path(__file__).resolve().parent
load_dotenv(ROOT.parent / ".env")



class AnalyzerToggles(BaseModel):
    url_analyzer: bool = True
    scam_patterns: bool = True
    platform_verify: bool = True
    web_live: bool = True
    threat_intel: bool = True


class ScoringConfig(BaseModel):
    weights: dict[str, float] = Field(
        default_factory=lambda: {
            "header": 1.0,
            "auth": 1.2,
            "url": 1.15,
            "attachment": 1.25,
            "content": 0.9,
            "scam": 1.2,
            "web": 1.15,
            "brand": 1.3,
            "intel": 1.35,
        }
    )
    severity_points: dict[str, float] = Field(
        default_factory=lambda: {
            "info": 0.0,
            "low": 6.0,
            "medium": 16.0,
            "high": 30.0,
            "critical": 55.0,
        }
    )
    low_risk_threshold: float = 10.0
    suspicious_threshold: float = 25.0
    likely_phishing_threshold: float = 60.0
    enable_ml: bool = False


class UrlAnalyzerConfig(BaseModel):
    allow_network: bool = True
    resolve_redirects: bool = True
    request_timeout: float = 5.0
    max_redirects: int = 5
    host_allowlist: list[str] = Field(default_factory=list)
    shorteners: list[str] = Field(
        default_factory=lambda: [
            "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
            "buff.ly", "rebrand.ly", "cutt.ly", "t.ly", "rb.gy", "shorturl.at",
        ]
    )


class OcrConfig(BaseModel):

    preprocess: bool = True
    enable_qr: bool = True
    decode_qr_lib: str = "opencv"
    dark_luminance_threshold: int = 110
    low_ocr_threshold: float = 0.45
    confidence_floor: float = 0.6


class WebLiveConfig(BaseModel):

    allow_network: bool = False
    enable_dns: bool = True
    enable_rdap: bool = True
    enable_crtsh: bool = True
    enable_tls: bool = True
    enable_fetch: bool = True
    request_timeout: float = 6.0
    crtsh_timeout: float = 20.0
    max_fetch_bytes: int = 1_500_000
    max_redirects: int = 5
    user_agent: str = "Scop3/0.2 (+defensive-anti-fraud; contact: local)"


class PlatformVerifyConfig(BaseModel):

    official_domains_path: str = "data/official_domains.yaml"
    enable_live_check: bool = True
    max_permutations: int = 64


class ThreatIntelConfig(BaseModel):

    db_path: str = "store/data/threat_intel.sqlite"
    snapshot_path: str = "data/feeds_snapshot.jsonl"
    user_agent: str = "Scop3/0.2 (+defensive-anti-fraud)"
    feeds: list[str] = Field(default_factory=lambda: [
        "openphish", "phishing_database", "phishunt", "chongluadao", "tranco",
    ])
    sync_timeout: float = 30.0


class PhishAgentConfig(BaseModel):

    enabled: bool = True
    llm_model: str = "qwen/qwen3-235b-a22b-2507"
    mllm_model: str = "openai/gpt-4o"
    temperature: float = 0.0
    top_k: int = 5
    search_k: int = 5
    bkb_path: str = "data/phish_agent/bkb.jsonl"
    merge_official_domains: bool = False
    clip_model: str = "openai/clip-vit-large-patch14"
    retriever_checkpoint: str = ""
    logo_cfg_path: str = "data/phish_agent/faster_rcnn.yaml"
    logo_weights_path: str = "data/phish_agent/rcnn_bet365.pth"
    logo_threshold: float = 0.05
    html_max_chars: int = 6000
    viewport_width: int = 1920
    viewport_height: int = 1080
    page_timeout_ms: int = 30000


class AssistantConfig(BaseModel):

    enable_assistant: bool = True
    backend: str = "openrouter"
    model: str = "openai/gpt-oss-120b"
    vision_model: str = "qwen3.5:4b"
    cloud_vision_model: str = "google/gemini-3.5-flash-lite"
    extract_model: str = ""
    scam_model: str = "typesafe/jev-1.13"
    local_model: str = "qwen3.5:4b"
    base_url: str = "http://localhost:11434"
    temperature: float = 0.1
    timeout: float = 120.0
    num_ctx: int = 8192
    max_iterations: int = 6
    memory_enabled: bool = True
    allow_network: bool = True
    allow_web_search: bool = True
    allow_web_fetch: bool = True
    allow_cloud_ocr: bool = True
    allowed_tools: list[str] = Field(default_factory=lambda: [
        "analyze_content", "fetch_page", "web_search", "check_url_reputation", "expand_short_link",
        "check_official_domain", "lookup_threat_intel", "check_bank_account", "check_market_price",
        "parse_vietqr", "find_place",
    ])
    searxng_url: str = ""
    web_search_provider: str = "duckduckgo"
    max_search_results: int = 5
    max_upload_bytes: int = 15 * 1024 * 1024
    db_path: str = "store/data/sessions.sqlite"
    settings_path: str = "store/data/settings.json"
    verdict_mode: str = "agent"
    agent_memory_path: str = "store/data/agent_memory.sqlite"


class Config(BaseModel):
    language: str = Field("vi", description="Default UI/report language: 'vi' | 'en'")
    analyzers: AnalyzerToggles = Field(default_factory=AnalyzerToggles)
    scoring: ScoringConfig = Field(default_factory=ScoringConfig)
    url: UrlAnalyzerConfig = Field(default_factory=UrlAnalyzerConfig)
    ocr: OcrConfig = Field(default_factory=OcrConfig)
    web_live: WebLiveConfig = Field(default_factory=WebLiveConfig)
    platform_verify: PlatformVerifyConfig = Field(default_factory=PlatformVerifyConfig)
    threat_intel: ThreatIntelConfig = Field(default_factory=ThreatIntelConfig)
    phish_agent: PhishAgentConfig = Field(default_factory=PhishAgentConfig)
    assistant: AssistantConfig = Field(default_factory=AssistantConfig)
    brands: list[str] = Field(
        default_factory=lambda: [
            "microsoft", "office365", "outlook", "google", "gmail", "apple", "icloud",
            "amazon", "aws", "paypal", "netflix", "meta", "facebook", "instagram",
            "linkedin", "dhl", "fedex", "ups", "viettelpost", "ghtk", "vietcombank",
            "techcombank", "momo", "shopee", "zalo", "docusign", "adobe", "dropbox", "coinbase", "binance",
        ],
    )

    def cloud_ocr_allowed(self) -> bool:
        a = self.assistant
        return bool(a.allow_network and a.allow_cloud_ocr and os.environ.get("DATALAB_API_KEY"))


_ENV_MODELS = {
    "LLM_BACKEND": "backend",
    "INVESTIGATOR_MODEL": "model",
    "EXTRACTOR_MODEL": "extract_model",
    "SCAM_JUDGE_MODEL": "scam_model",
    "VISION_MODEL": "vision_model",
    "CLOUD_VISION_MODEL": "cloud_vision_model",
    "LOCAL_MODEL": "local_model",
}


def load_config() -> Config:
    data: dict[str, Any] = {}
    cfg_path = ROOT / "config.yaml"
    if cfg_path.is_file():
        with open(cfg_path, "r", encoding="utf-8") as fh:
            loaded = yaml.safe_load(fh) or {}
        if not isinstance(loaded, dict):
            raise ValueError(f"{cfg_path}: top level must be a mapping")
        data = loaded
    assistant = dict(data.get("assistant") or {})
    for env, field in _ENV_MODELS.items():
        if os.getenv(env):
            assistant[field] = os.environ[env]
    return Config.model_validate({**data, "assistant": assistant})


EDITABLE_KEYS: frozenset[str] = frozenset({
    "enable_assistant", "backend", "model", "vision_model", "cloud_vision_model", "extract_model", "local_model",
    "base_url", "temperature", "timeout",
    "num_ctx", "max_iterations", "memory_enabled", "allow_network", "allow_web_search",
    "allow_web_fetch", "allow_cloud_ocr", "allowed_tools", "searxng_url", "web_search_provider",
    "max_search_results", "max_upload_bytes",
})
_VALID_LANGS = ("vi", "en")


def _settings_file(config: Config) -> Path:
    return ROOT / config.assistant.settings_path


def load_overrides(config: Config) -> dict[str, Any]:
    path = _settings_file(config)
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001 — a corrupt overlay must never break startup
        return {}
    allowed = EDITABLE_KEYS | {"language"}
    return {k: v for k, v in data.items() if k in allowed} if isinstance(data, dict) else {}


def apply_overrides(config: Config) -> Config:
    overrides = load_overrides(config)
    if not overrides:
        return config
    updated = config.model_copy(deep=True)
    asst_over = {k: v for k, v in overrides.items() if k in EDITABLE_KEYS}
    if asst_over:
        merged = {**config.assistant.model_dump(), **asst_over}
        try:
            updated.assistant = AssistantConfig.model_validate(merged)
        except Exception:  # noqa: BLE001 — bad overlay -> fall back to base config
            return config
    if overrides.get("language") in _VALID_LANGS:
        updated.language = overrides["language"]
    return updated


def effective_assistant(config: Config) -> dict[str, Any]:
    data = config.assistant.model_dump()
    return {k: data[k] for k in EDITABLE_KEYS if k in data}


def save_overrides(config: Config, patch: dict[str, Any]) -> dict[str, Any]:
    patch = patch or {}
    clean = {k: v for k, v in patch.items() if k in EDITABLE_KEYS}
    if patch.get("language") is not None:
        if patch["language"] not in _VALID_LANGS:
            raise ValueError(f"invalid language: {patch['language']!r}")
        clean["language"] = patch["language"]
    if not clean:
        raise ValueError("no editable settings in patch")
    combined_overlay = {**load_overrides(config), **clean}
    asst_subset = {k: v for k, v in combined_overlay.items() if k in EDITABLE_KEYS}
    validated = AssistantConfig.model_validate({**config.assistant.model_dump(), **asst_subset})
    path = _settings_file(config)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(combined_overlay, indent=2), encoding="utf-8")
    out = {k: getattr(validated, k) for k in EDITABLE_KEYS}
    if "language" in clean:
        out["language"] = clean["language"]
    return out


def local_when_offline(config: Config) -> Config:
    from common.llm.internet import PROVIDERS
    a = config.assistant
    if a.allow_network or a.backend not in PROVIDERS:
        return config
    out = config.model_copy(deep=True)
    out.assistant.backend = "ollama"
    out.assistant.model = a.local_model or a.model
    out.assistant.extract_model = ""
    return out


CONFIG: Config = load_config()
_saved: Config = apply_overrides(CONFIG)
_effective: Config = local_when_offline(_saved)


def effective() -> Config:
    return _effective


def saved() -> Config:
    return _saved


def reload() -> None:
    global _saved, _effective
    _saved = apply_overrides(CONFIG)
    _effective = local_when_offline(_saved)
