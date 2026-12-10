from __future__ import annotations

from pathlib import Path

from detectors.platform_verify import (
    PlatformVerifyAnalyzer,
    generate_permutations,
)
from common.config import Config
from common.schema import Category, Severity
from common.schema import SourceType, UrlItem
from phases.extractor.preprocess.parser import parse_file
from phases.extractor.preprocess.intake import ingest_text

FIXTURES = Path(__file__).parents[1] / "fixtures"


def _run(artifact, config=None):
    return PlatformVerifyAnalyzer().analyze(artifact, config or Config())


def _ids(findings) -> set[str]:
    return {f.id for f in findings}


def _by_id(findings, fid):
    return [f for f in findings if f.id == fid]


def test_permutations_include_classic_typos():
    perms = generate_permutations("paypal.com", limit=2000)
    assert "paypa1.com" in perms
    assert "paypall.com" in perms
    assert "paypl.com" in perms
    assert "paypal.co" in perms
    assert "paypal.net" in perms
    assert "paypal.com" not in perms


def test_permutations_are_capped_and_deterministic():
    a = generate_permutations("microsoft.com", limit=10)
    b = generate_permutations("microsoft.com", limit=10)
    assert len(a) <= 10
    assert a == b


def test_permutations_empty_on_bad_input():
    assert generate_permutations("", 50) == set()
    assert generate_permutations("paypal.com", 0) == set()


def test_spoofed_paypal_impersonation_high():
    art = parse_file(str(FIXTURES / "spoofed_paypal.eml"))
    findings = _run(art)
    imp = _by_id(findings, "BRAND_IMPERSONATION")
    assert imp, "expected a BRAND_IMPERSONATION finding"
    f = imp[0]
    assert f.severity == Severity.HIGH
    assert f.category == Category.BRAND
    assert f.evidence["evoked_brand"] == "paypal"
    assert f.evidence["registrable_domain"] == "secure-verify-desk.com"
    assert "paypal.com" in f.evidence["official_domains"]
    assert f.attack_technique == "T1656"
    assert f.defense_ref == "D3-HD"
    assert "[.]" in f.evidence["url"]


def test_viettelpost_smishing_chat_impersonation():
    text = (FIXTURES / "chat_giao_hang_gia.txt").read_text(encoding="utf-8")
    art = ingest_text(text, SourceType.CHAT)
    findings = _run(art)
    imp = _by_id(findings, "BRAND_IMPERSONATION")
    assert imp, "expected impersonation on viettelpost.vn-giaolai.com"
    f = imp[0]
    assert f.evidence["evoked_brand"] == "viettelpost"
    assert f.evidence["registrable_domain"] == "vn-giaolai.com"
    assert f.severity == Severity.HIGH


def test_official_paypal_url_is_verified_not_high():
    from common.schema import EmailArtifact

    art = EmailArtifact(
        artifact_id="test-official",
        source_type=SourceType.URL,
        urls=[UrlItem(href="https://www.paypal.com/", host="www.paypal.com", scheme="https")],
    )
    findings = _run(art)
    assert "BRAND_VERIFIED_OFFICIAL" in _ids(findings)
    v = _by_id(findings, "BRAND_VERIFIED_OFFICIAL")[0]
    assert v.severity == Severity.INFO
    assert v.evidence["registrable_domain"] == "paypal.com"
    assert v.evidence["brand"] == "paypal"
    assert not any(Severity(f.severity).rank >= Severity.HIGH.rank for f in findings)


def test_typosquat_fires_on_leet_lookalike():
    from common.schema import EmailArtifact

    art = EmailArtifact(
        artifact_id="test-typo",
        source_type=SourceType.URL,
        urls=[UrlItem(href="http://paypa1.com/login", host="paypa1.com", scheme="http")],
    )
    findings = _run(art)
    assert "BRAND_TYPOSQUAT" in _ids(findings)
    t = _by_id(findings, "BRAND_TYPOSQUAT")[0]
    assert t.severity == Severity.HIGH
    assert t.evidence["official_domain"] == "paypal.com"
    assert t.attack_technique == "T1656"


def test_benign_transactional_no_high():
    art = parse_file(str(FIXTURES / "benign_transactional.eml"))
    findings = _run(art)
    assert not any(Severity(f.severity).rank >= Severity.HIGH.rank for f in findings), \
        f"benign message produced high findings: {_ids(findings)}"
    assert all(f.category == Category.BRAND for f in findings)


def test_missing_dataset_emits_info(tmp_path):
    cfg = Config()
    cfg.platform_verify.official_domains_path = str(tmp_path / "does_not_exist.yaml")
    art = ingest_text("visit https://paypal.com.evil.com/login", SourceType.CHAT)
    findings = PlatformVerifyAnalyzer().analyze(art, cfg)
    assert _ids(findings) == {"BRAND_DATASET_MISSING"}
    assert findings[0].severity == Severity.INFO


def test_email_domain_in_chat_is_brand_checked_but_freemail_is_not():
    spoof = _ids(_run(ingest_text("Liên hệ hotro@sh0pee.vn để nhận hoàn tiền", SourceType.CHAT)))
    assert "BRAND_IMPERSONATION" in spoof
    plain = _ids(_run(ingest_text("Liên hệ nguyenvana@gmail.com", SourceType.CHAT)))
    assert plain == {"BRAND_NO_MATCH"}


def test_brand_name_on_freemail_is_flagged_without_false_positives():
    def flagged(addr):
        return "BRAND_FREEMAIL_IMPERSONATION" in _ids(_run(ingest_text(f"Liên hệ {addr}", SourceType.CHAT)))

    for addr in ("hotro.shopee@gmail.com", "vietc0mbank_cskh@gmail.com", "momo123@yahoo.com",
                 "facebookads.vn@gmail.com"):
        assert flagged(addr), addr
    for addr in ("nguyenvana@gmail.com", "pineapple@gmail.com", "call.me@gmail.com", "hotro@shopee.vn"):
        assert not flagged(addr), addr
