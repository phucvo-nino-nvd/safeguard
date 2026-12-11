from __future__ import annotations

import sys
from pathlib import Path

import pytest

from common.schema import EmailArtifact
from phases.extractor.preprocess.parser import parse_bytes, parse_file

FIXTURES = Path(__file__).parents[1] / "fixtures"


@pytest.fixture(params=sorted(FIXTURES.glob("*.eml")), ids=lambda p: p.name)
def artifact(request) -> EmailArtifact:
    return parse_file(request.param)


def test_parses_without_exception(artifact):
    assert artifact.artifact_id


def test_json_round_trip_lossless(artifact):
    assert EmailArtifact.model_validate_json(artifact.model_dump_json()) == artifact


def test_href_and_display_text_kept_separate():
    a = parse_file(FIXTURES / "spoofed_paypal.eml")
    html_links = [u for u in a.urls if u.source == "html"]
    assert html_links, "expected an html link"
    u = html_links[0]
    assert "secure-verify-desk.com" in u.href
    assert u.display_text and "paypal.com" in u.display_text
    assert u.href != u.display_text


def test_received_ips_parsed():
    a = parse_file(FIXTURES / "benign_transactional.eml")
    assert len(a.received_ips) == 2
    assert a.received_ips[0] == "198.51.100.24"


def test_attachment_extracted_with_hash():
    a = parse_file(FIXTURES / "ai_written_phish.eml")
    assert len(a.attachments) == 1
    at = a.attachments[0]
    assert at.filename == "Invoice_Review.docm"
    assert at.sha256 and len(at.sha256) == 64


def test_missing_headers_do_not_crash():
    a = parse_bytes(b"Subject: bare\r\n\r\nbody only, no from/to/date\r\n")
    assert a.subject == "bare"
    assert a.from_addr is None



def test_msg_upload_goes_through_the_outlook_decoder(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient

    from api.router import app
    from common.config import Config
    from common.store.main import open_session_store

    cfg = Config()
    cfg.assistant.db_path = str(tmp_path / "s.sqlite")
    monkeypatch.setattr("common.config.effective", lambda: cfg)
    monkeypatch.setitem(sys.modules, "extract_msg", None)
    with open_session_store() as st:
        sid = st.create_session()["id"]
    r = TestClient(app).post(f"/cases/{sid}/evidence", files={"file": ("mail.msg", b"\xd0\xcf\x11\xe0 fake", "application/vnd.ms-outlook")})
    assert r.status_code == 501 and "extract-msg" in r.json()["detail"]
