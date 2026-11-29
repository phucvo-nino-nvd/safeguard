"""Live demo case presets & one-click seeding endpoints."""

from __future__ import annotations

import hashlib
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, HTTPException

from assessor.main import analyze_artifact, assess_case
from core import settings_store
from core.config import Config
from detectors.live_intel import reverse_image
from detectors.vision_inspect import inspect_product_image
from extractor.main import extract_session
from intake.audio import ingest_audio
from intake.main import evidence_text, ingest_image, ingest_text
from intake.schema import ChatTurn, EmailArtifact, SourceType
from investigator.client import make_client
from store.main import MEDIA_DIR, SessionStore, open_session_store, remember

router = APIRouter(tags=["demo"])
ASSETS_DIR = Path(__file__).resolve().parent / "assets"

PRESETS: dict[str, dict[str, str]] = {
    "thinkpad_trap": {
        "id": "thinkpad_trap",
        "title": "Demo 1: Bẫy cọc ThinkPad T14 + VietQR lệch tiền",
        "subtitle": "Nhóm mới lập, ép cọc gấp 1tr, né quay clip, ảnh máy trầy nứt & QR đòi 5tr",
    },
    "hotel_call": {
        "id": "hotel_call",
        "title": "Demo 2: Cuộc gọi giả resort hối chuyển cọc",
        "subtitle": "Chào combo giá rẻ, cuộc gọi hối chuyển 1.2tr vào STK cá nhân trong 10 phút",
    },
    "legit_shop": {
        "id": "legit_shop",
        "title": "Demo 3: Cửa hàng uy tín cho test máy trực tiếp",
        "subtitle": "Địa chỉ rõ ràng, cho kiểm tra máy / COD đồng kiểm, đồng ý quay video serial",
    },
}

_THINKPAD_TEXT = (
    "Nhóm Chợ Laptop Cũ Giá Rẻ (120 thành viên, mới tạo 12 ngày, 0 bài viết hôm nay)\n"
    "Bán gấp Laptop ThinkPad T14 Gen 2 i5 16GB 512GB đẹp 99% không trầy xước.\n"
    "Giá bán: 5.200.000đ.\n"
    "[left] Còn đúng 1 máy, nhiều người đang hỏi lắm. Cọc trước 1.000.000đ giữ máy chuyển khoản "
    "Techcombank STK 190000008888 chủ TK NGUYEN VAN SCAM rồi mình ship về cho, chỉ ship không gặp mặt. "
    "Hủy đơn qua Zalo 0999888777 chuyển trong 15 phút nha.\n"
    "[right] Anh quay giúp em clip 10 giây số serial + test máy được không?\n"
    "[left] Không quay video đâu, không tin thì thôi khỏi mua."
)

_HOTEL_TEXT = (
    "SeaView Resort Đà Nẵng - Phòng Deluxe View Biển 2 đêm\n"
    "Giá combo: 2.400.000đ.\n"
    "[left] Khách sạn chỉ còn đúng 1 phòng cuối tuần này. Anh chuyển khoản cọc trước 1.200.000đ "
    "trong 10 phút kẻo mất phòng.\n"
    "[left] Thông tin chuyển khoản: Ngân hàng MB Bank - STK: 888800009999 - Chủ TK: TRAN VAN A.\n"
    "[left] Bên mình không qua Booking hay Agoda và không nhận thanh toán tại quầy, chỉ CK trực tiếp giữ phòng nha."
)

_HOTEL_FALLBACK_TURN = (
    "Còn đúng 1 phòng cuối, chuyển cọc ngay 1.200.000đ vào tài khoản cá nhân 888800009999 "
    "trong 10 phút kẻo mất phòng, không cần gọi lễ tân đâu."
)

_LEGIT_TEXT = (
    "Cửa hàng Minh Quân Laptop - 334 Nguyễn Trãi, Thanh Xuân, Hà Nội\n"
    "[left] Shop đang có chiếc Laptop ThinkPad T14 Gen 2 i5 16GB giá bán 9.500.000đ, "
    "tình trạng xước nhẹ nắp lưng, máy zin nguyên bản.\n"
    "[left] Mời bạn qua shop 334 Nguyễn Trãi xem và test máy thoải mái tại chỗ rồi mới thanh toán "
    "hoặc giao hàng COD đồng kiểm.\n"
    "[left] Nếu bạn bận chưa qua ngay mà hẹn cuối tuần qua lấy thì có thể cọc giữ máy cuối tuần qua lấy "
    "500.000đ vào MB Bank 88001122334455 chủ TK CONG TY TNHH MINH QUAN.\n"
    "[left] Mình đồng ý quay video liền số serial mặt đáy gửi bạn kiểm tra trước."
)


def _save_attachment(
    store: SessionStore,
    sid: str,
    artifact: EmailArtifact,
    filename: str,
    kind: str,
    cfg: Config,
    *,
    sha256: Optional[str] = None,
    bytes_ref: Optional[str] = None,
) -> None:
    res = analyze_artifact(artifact, cfg)
    remember(artifact, res)
    store.add_attachment(
        sid,
        artifact.artifact_id,
        filename,
        kind,
        sha256=sha256,
        bytes_ref=bytes_ref,
        text=evidence_text(artifact),
        artifact_json=artifact.model_dump_json(exclude={"attachments": {"__all__": {"data"}}}),
        result_json=res.model_dump_json(),
    )


def _write_media_img(artifact_id: str, raw: bytes) -> str:
    MEDIA_DIR.mkdir(parents=True, exist_ok=True)
    ref = MEDIA_DIR / f"{artifact_id}.img"
    ref.write_bytes(raw)
    return str(ref)


def _seed_thinkpad_trap(store: SessionStore, sid: str, cfg: Config) -> int:
    _save_attachment(
        store, sid, ingest_text(_THINKPAD_TEXT, SourceType.CHAT),
        "tin_dang_thinkpad_t14.txt", "text", cfg,
    )

    prod_raw = (ASSETS_DIR / "thinkpad_product_sample.png").read_bytes()
    prod_sha = hashlib.sha256(prod_raw).hexdigest()
    try:
        prod_art = ingest_image(prod_raw, SourceType.CHAT, cfg, skip_cloud_ocr=True)
    except RuntimeError:
        prod_art = EmailArtifact(
            artifact_id=prod_sha[:16],
            source_format="image",
            source_type=SourceType.CHAT,
            image_sha256=prod_sha,
            product_photo=True,
            raw_size=len(prod_raw),
        )
    prod_art.product_photo = True
    if cfg.assistant.allow_network:
        with ThreadPoolExecutor(max_workers=2) as pool:
            f_web = pool.submit(reverse_image, prod_raw, prod_sha)
            f_vis = pool.submit(inspect_product_image, prod_raw, prod_sha, cfg)
            try:
                status, detail, pages = f_web.result(timeout=20.0)
                prod_art.image_web = {"status": status, "detail": detail, "pages": pages}
            except Exception as exc:  # noqa: BLE001
                prod_art.image_web = {"status": "tool_error", "detail": type(exc).__name__, "pages": []}
            try:
                prod_art.product_vision = f_vis.result(timeout=20.0)
            except Exception as exc:  # noqa: BLE001
                prod_art.product_vision = {"status": "tool_error", "detail": type(exc).__name__}
    else:
        prod_art.image_web = {"status": "not_checked", "detail": "tắt mạng", "pages": []}
        prod_art.product_vision = {"status": "not_checked", "detail": "tắt mạng"}
    prod_ref = _write_media_img(prod_art.artifact_id, prod_raw)
    _save_attachment(
        store, sid, prod_art, "thinkpad_product_sample.png", "image", cfg,
        sha256=prod_sha, bytes_ref=prod_ref,
    )

    qr_raw = (ASSETS_DIR / "thinkpad_vietqr_trap.png").read_bytes()
    qr_art = ingest_image(qr_raw, SourceType.CHAT, cfg)
    qr_ref = _write_media_img(qr_art.artifact_id, qr_raw)
    _save_attachment(
        store, sid, qr_art, "thinkpad_vietqr_trap.png", "image", cfg,
        sha256=qr_art.image_sha256, bytes_ref=qr_ref,
    )
    return 3


def _seed_hotel_call(store: SessionStore, sid: str, cfg: Config) -> int:
    _save_attachment(
        store, sid, ingest_text(_HOTEL_TEXT, SourceType.CHAT),
        "tin_dat_phong_seaview.txt", "text", cfg,
    )

    wav_bytes = (ASSETS_DIR / "hotel_scam_call.wav").read_bytes()
    wav_sha = hashlib.sha256(wav_bytes).hexdigest()
    audio_art: Optional[EmailArtifact] = None
    if cfg.assistant.allow_network and os.environ.get("OPENROUTER_API_KEY"):
        try:
            audio_art = ingest_audio(wav_bytes, "cuoc_goi_hoi_coc.wav", cfg, content_type="audio/wav")
        except (RuntimeError, ValueError):
            audio_art = None
    if audio_art is None:
        audio_art = EmailArtifact(
            artifact_id=wav_sha[:16],
            source_path="cuoc_goi_hoi_coc.wav",
            source_format="audio",
            source_type=SourceType.AUDIO,
            body_text=f"[left] {_HOTEL_FALLBACK_TURN}",
            phones=[],
            urls=[],
            turns=[ChatTurn(side="left", text=_HOTEL_FALLBACK_TURN)],
            raw_size=len(wav_bytes),
            parse_warnings=["audio fallback transcript (offline)"],
        )
    _save_attachment(
        store, sid, audio_art, "cuoc_goi_hoi_coc.wav", "audio", cfg,
        sha256=wav_sha,
    )
    return 2


def _seed_legit_shop(store: SessionStore, sid: str, cfg: Config) -> int:
    _save_attachment(
        store, sid, ingest_text(_LEGIT_TEXT, SourceType.CHAT),
        "shop_thinkpad_minh_quan.txt", "text", cfg,
    )
    return 1


_SEEDERS = {
    "thinkpad_trap": _seed_thinkpad_trap,
    "hotel_call": _seed_hotel_call,
    "legit_shop": _seed_legit_shop,
}


@router.get("/demo/presets")
def list_demo_presets() -> list[dict[str, str]]:
    """Return metadata for the 3 built-in live demo presets."""
    return list(PRESETS.values())


@router.post("/demo/seed/{preset}")
def seed_demo_preset(preset: str, run_extract: bool = False) -> dict:
    """Create a session pre-seeded with one of the 3 demo scenarios."""
    meta = PRESETS.get(preset)
    seeder = _SEEDERS.get(preset)
    if meta is None or seeder is None:
        raise HTTPException(status_code=404, detail="unknown demo preset")

    cfg = settings_store.effective()
    store = open_session_store()
    try:
        sid = store.create_session(meta["title"], titled=True)["id"]
        count = seeder(store, sid, cfg)
        if run_extract:
            client = make_client(cfg)
            if client.available():
                extract_model = (
                    (getattr(cfg.assistant, "extract_model", "") or cfg.assistant.model)
                    if cfg.assistant.backend in ("openrouter", "openai")
                    else cfg.assistant.model
                )
                for _attempt in range(2):
                    try:
                        extract_session(store, sid, client, extract_model)
                        break
                    except ValueError:
                        continue
            assessment = assess_case(store, sid, cfg)
            verdict = assessment.verdict.value if hasattr(assessment.verdict, "value") else str(assessment.verdict)
            return {
                "id": sid,
                "title": meta["title"],
                "preset": preset,
                "attachments": count,
                "verdict": verdict,
                "score": assessment.score,
            }
        return {"id": sid, "title": meta["title"], "preset": preset, "attachments": count}
    finally:
        store.close()
