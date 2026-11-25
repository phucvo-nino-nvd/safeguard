"""Configuration loading for Scop3.

Precedence (low -> high): built-in defaults  <  ``config.yaml``  <  environment.

Secrets (API keys) are **only ever** read from environment variables named in the config;
they are never stored in ``config.yaml`` and never logged. This keeps the repo safe to
publish under a real identity.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Optional

import yaml
from pydantic import BaseModel, Field

# --------------------------------------------------------------------------- #
# Typed config schema
# --------------------------------------------------------------------------- #


class AnalyzerToggles(BaseModel):
    header_forensics: bool = True
    url_analyzer: bool = True
    attachment_analyzer: bool = True
    content_nlp: bool = True
    ai_authorship: bool = True
    # v3 multichannel analyzers
    scam_patterns: bool = True
    platform_verify: bool = True
    web_live: bool = True
    threat_intel: bool = True


class ScoringConfig(BaseModel):
    # Category weights: how much each analyzer's signal counts toward the 0-100 score.
    weights: dict[str, float] = Field(
        default_factory=lambda: {
            "header": 1.0,
            "auth": 1.2,
            "url": 1.15,
            "attachment": 1.25,
            "content": 0.9,
            "ai_authorship": 0.6,
            "scam": 1.2,
            "web": 1.15,
            "brand": 1.3,
            "intel": 1.35,
        }
    )
    # Points contributed by a finding of each severity (pre-weight).
    severity_points: dict[str, float] = Field(
        default_factory=lambda: {
            "info": 0.0,
            "low": 6.0,
            "medium": 16.0,
            "high": 30.0,
            "critical": 55.0,
        }
    )
    # Verdict thresholds on the final 0-100 score.
    suspicious_threshold: float = 30.0
    likely_phishing_threshold: float = 60.0
    enable_ml: bool = False


class UrlAnalyzerConfig(BaseModel):
    # Network is OFF by default: static analysis needs no egress. Turning it on enables
    # SAFE redirect resolution only (HEAD, no JS, no body download).
    allow_network: bool = False
    resolve_redirects: bool = False
    request_timeout: float = 5.0
    max_redirects: int = 5
    host_allowlist: list[str] = Field(default_factory=list)
    shorteners: list[str] = Field(
        default_factory=lambda: [
            "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
            "buff.ly", "rebrand.ly", "cutt.ly", "t.ly", "rb.gy", "shorturl.at",
        ]
    )
    enable_whois: bool = False
    enable_tls_intel: bool = False
    newly_registered_days: int = 90


class AttachmentConfig(BaseModel):
    enable_virustotal: bool = False
    max_scan_bytes: int = 25 * 1024 * 1024


class AiAuthorshipConfig(BaseModel):
    enable_perplexity: bool = False  # needs transformers+torch (heavy)
    perplexity_model: str = "gpt2"
    enable_judge: bool = False  # needs a reachable LLM backend
    min_chars: int = 200


class LlmJudgeConfig(BaseModel):
    backend: str = Field("ollama", description="'ollama' or 'openai'")
    model: str = "llama3.1"
    base_url: str = "http://localhost:11434"
    temperature: float = 0.0
    timeout: float = 60.0
    openai_key_env: str = "OPENAI_API_KEY"


class OcrConfig(BaseModel):
    """OCR ingest for chat / social / web screenshots. Engines are optional (heavy)."""

    engine_order: list[str] = Field(default_factory=lambda: ["easyocr", "paddleocr", "tesseract"])
    languages: list[str] = Field(default_factory=lambda: ["vi", "en"])
    preprocess: bool = True          # OpenCV/Pillow: upscale, denoise, contrast, deskew
    min_confidence: float = 0.3      # drop OCR tokens below this per-token confidence
    enable_qr: bool = True           # decode QR codes in the image (quishing)
    decode_qr_lib: str = "opencv"    # 'opencv' (no extra dep) | 'pyzbar' (needs zbar system lib)
    tesseract_cmd: Optional[str] = None  # explicit path to tesseract.exe (Windows); else PATH
    dark_luminance_threshold: int = 110  # mean luminance below this -> treat as dark theme, invert
    low_ocr_threshold: float = 0.45  # below this mean confidence -> emit OCR_LOW_CONFIDENCE
    confidence_floor: float = 0.6    # lowest multiplier applied to findings on very poor OCR


class WebLiveConfig(BaseModel):
    """Live web analysis. All egress OFF by default; each check individually gated."""

    allow_network: bool = False
    enable_dns: bool = True          # only fires when allow_network is also true
    enable_rdap: bool = True         # domain age via RDAP (free, no key)
    enable_crtsh: bool = True        # Certificate Transparency via crt.sh (free JSON)
    enable_tls: bool = True          # TLS cert issuer/dates
    enable_fetch: bool = True        # SAFE static GET: no JS, no form submit, size-capped
    request_timeout: float = 6.0
    max_fetch_bytes: int = 1_500_000
    max_redirects: int = 5
    user_agent: str = "Scop3/0.2 (+defensive-anti-fraud; contact: local)"


class PlatformVerifyConfig(BaseModel):
    """Official-domain verification + typosquat generation."""

    official_domains_path: str = "data/official_domains.yaml"
    enable_live_check: bool = False  # DNS/RDAP check of which typosquats are registered
    max_permutations: int = 64


class ThreatIntelConfig(BaseModel):
    """Offline-first reputation. Local SQLite is always used; keyed APIs are opt-in."""

    db_path: str = "data/scop3_intel.sqlite"
    snapshot_path: str = "data/feeds_snapshot.jsonl"
    user_agent: str = "Scop3/0.2 (+defensive-anti-fraud)"
    feeds: list[str] = Field(default_factory=lambda: [
        "openphish", "phishing_database", "phishunt", "phishstats", "tranco",
    ])
    sync_timeout: float = 30.0
    # Keyed APIs — OFF by default, graceful degradation when key absent.
    enable_urlhaus: bool = False
    enable_virustotal: bool = False
    enable_safebrowsing: bool = False
    enable_abuseipdb: bool = False
    # Keyless IP geolocation providers (tried in order).
    geoip_providers: list[str] = Field(default_factory=lambda: [
        "ip-api.com", "freeipapi.com", "ipwho.is",
    ])


class AssistantConfig(BaseModel):
    """Optional local-LLM phishing analyst. Everything OFF by default; egress gated.

    A UI settings panel edits a runtime JSON overlay (``settings_path``) applied on top of this
    — see ``backend.core.settings_store``. Secrets are never stored here (the openai backend reuses
    ``Config.openai_key()``); the panel cannot set keys.
    """

    enable_assistant: bool = False          # master switch
    backend: str = "ollama"                 # 'ollama' | 'openai' | 'mock'
    model: str = "scop3-phish"              # the shipped Modelfile tag (docs/scop3-phish.Modelfile)
    vision_model: str = "llama3.2-vision"
    base_url: str = "http://localhost:11434"
    temperature: float = 0.1
    timeout: float = 120.0
    num_ctx: int = 8192
    max_iterations: int = 6
    memory_enabled: bool = True
    stream: bool = True
    # --- permissions (all OFF; network-touching tools also require allow_network) ---
    allow_network: bool = False             # master egress gate for the assistant's tools
    allow_web_search: bool = False
    allow_web_fetch: bool = False
    allow_vision: bool = False
    allowed_tools: list[str] = Field(default_factory=lambda: [
        "analyze_content", "lookup_reputation", "check_brand", "geoip", "generate_typosquats",
    ])
    # --- web search (keyless) ---
    searxng_url: str = ""                    # '' -> DuckDuckGo HTML
    web_search_provider: str = "duckduckgo"  # 'duckduckgo' | 'searxng'
    max_search_results: int = 5
    # --- storage ---
    max_upload_bytes: int = 15 * 1024 * 1024
    db_path: str = "data/scop3_sessions.sqlite"
    settings_path: str = "data/scop3_settings.json"


class SecretsConfig(BaseModel):
    """Names of env vars to read secrets from — never the secrets themselves."""

    virustotal_key_env: str = "VIRUSTOTAL_API_KEY"
    openai_key_env: str = "OPENAI_API_KEY"
    urlhaus_key_env: str = "URLHAUS_AUTH_KEY"
    abuseipdb_key_env: str = "ABUSEIPDB_API_KEY"
    safebrowsing_key_env: str = "GOOGLE_SAFEBROWSING_KEY"


class Config(BaseModel):
    language: str = Field("vi", description="Default UI/report language: 'vi' | 'en'")
    analyzers: AnalyzerToggles = Field(default_factory=AnalyzerToggles)
    scoring: ScoringConfig = Field(default_factory=ScoringConfig)
    url: UrlAnalyzerConfig = Field(default_factory=UrlAnalyzerConfig)
    attachment: AttachmentConfig = Field(default_factory=AttachmentConfig)
    ai_authorship: AiAuthorshipConfig = Field(default_factory=AiAuthorshipConfig)
    llm_judge: LlmJudgeConfig = Field(default_factory=LlmJudgeConfig)
    ocr: OcrConfig = Field(default_factory=OcrConfig)
    web_live: WebLiveConfig = Field(default_factory=WebLiveConfig)
    platform_verify: PlatformVerifyConfig = Field(default_factory=PlatformVerifyConfig)
    threat_intel: ThreatIntelConfig = Field(default_factory=ThreatIntelConfig)
    assistant: AssistantConfig = Field(default_factory=AssistantConfig)
    secrets: SecretsConfig = Field(default_factory=SecretsConfig)
    brands: list[str] = Field(
        default_factory=lambda: [
            "microsoft", "office365", "outlook", "google", "gmail", "apple", "icloud",
            "amazon", "aws", "paypal", "netflix", "meta", "facebook", "instagram",
            "linkedin", "dhl", "fedex", "ups", "viettelpost", "ghtk", "vietcombank",
            "techcombank", "momo", "shopee", "zalo", "docusign", "adobe", "dropbox", "coinbase", "binance",
        ],
    )

    # --- secret access helpers (env-only) ---
    def virustotal_key(self) -> Optional[str]:
        return os.environ.get(self.secrets.virustotal_key_env) or None

    def openai_key(self) -> Optional[str]:
        return os.environ.get(self.secrets.openai_key_env) or None

    def urlhaus_key(self) -> Optional[str]:
        return os.environ.get(self.secrets.urlhaus_key_env) or None

    def abuseipdb_key(self) -> Optional[str]:
        return os.environ.get(self.secrets.abuseipdb_key_env) or None

    def safebrowsing_key(self) -> Optional[str]:
        return os.environ.get(self.secrets.safebrowsing_key_env) or None


# --------------------------------------------------------------------------- #
# Loading
# --------------------------------------------------------------------------- #
# backend/core: config.yaml lives here and relative data paths (data/...) resolve against it.
ROOT = Path(__file__).resolve().parent
DEFAULT_CONFIG_NAME = "config.yaml"


def _find_default_config() -> Optional[Path]:
    """Look for config.yaml at the repo root (two levels up from this file)."""
    here = Path(__file__).resolve()
    for parent in here.parents:
        candidate = parent / DEFAULT_CONFIG_NAME
        if candidate.is_file():
            return candidate
    return None


def load_config(path: Optional[str | Path] = None) -> Config:
    """Load config from ``path`` (or the repo's config.yaml, or built-in defaults)."""
    data: dict[str, Any] = {}
    cfg_path = Path(path) if path else _find_default_config()
    if cfg_path and cfg_path.is_file():
        with open(cfg_path, "r", encoding="utf-8") as fh:
            loaded = yaml.safe_load(fh) or {}
        if not isinstance(loaded, dict):
            raise ValueError(f"{cfg_path}: top level must be a mapping")
        data = loaded
    return Config.model_validate(data)
