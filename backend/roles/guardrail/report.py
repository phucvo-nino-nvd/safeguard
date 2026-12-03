"""Case report page: the verdict, why, and WHERE — the evidence re-drawn with suspicious words marked.

Server-rendered, self-contained HTML (no scripts). Evidence text is seller/OCR content, so every
dynamic string is escaped and the page is served with a CSP that forbids scripts and remote loads.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from html import escape

from common.schema import CaseAssessment, CaseVerdict
from common.textutils import fold_vi
from common.vietqr import format_vnd

CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'"

_VERDICT = {
    CaseVerdict.HIGH_RISK: ("Rủi ro cao", "#cf222e"),
    CaseVerdict.SUSPICIOUS: ("Đáng ngờ", "#d4600b"),
    CaseVerdict.VERIFICATION_REQUIRED: ("Cần kiểm chứng thêm", "#9a6700"),
    CaseVerdict.LOW_RISK: ("Rủi ro thấp", "#1a7f37"),
}
_SEV = {"critical": ("Nghiêm trọng", "#cf222e", 4), "high": ("Cao", "#e8590c", 3),
        "medium": ("Trung bình", "#d4a017", 2), "low": ("Thấp", "#8c959f", 1)}
_MISSING = {
    "facts_not_extracted": "Chưa trích xuất dữ kiện từ bằng chứng (chạy trích xuất hoặc hỏi trợ lý).",
    "product": "Chưa rõ món hàng: model, cấu hình, tình trạng.",
    "asking_price": "Chưa rõ giá bán.",
    "payment_method": "Chưa rõ cách thanh toán: COD, gặp trực tiếp hay chuyển khoản trước.",
    "seller_identity": "Chưa rõ người bán là ai: tên, số điện thoại, trang cá nhân.",
}
_NOT_CHECKED = {
    "bank_account_reputation": "Số tài khoản chưa được tra trong danh sách lừa đảo.",
    "market_price": "Giá chưa được so với giá thị trường.",
    "reverse_image": "Ảnh sản phẩm chưa được tìm ngược xem có bị lấy từ nơi khác.",
}
_TAG = re.compile(r"^\[(left|right|center)\] ?(.*)$")
_TAG_ANY = re.compile(r"\n|\[(?:left|right|center)\]")


def _spans(content: str, marks: list[tuple[str, int, str]]) -> list[tuple[int, int, int, str]]:
    """(start, end, rank, title) of each mark found in ``content``, accent/space/case-insensitive."""
    folded, nfc = fold_vi(content)
    folded = folded.lower()
    if len(folded) != len(nfc):  # lower() changed the length (rare letters): skip, never mis-mark
        return []
    out = []
    for quote, rank, title in marks:
        for part in _TAG_ANY.split(quote):  # a quote may span lines / carry [side] tags
            words = fold_vi(part)[0].lower().split()
            if not words:
                continue
            for m in re.finditer(r"\s+".join(map(re.escape, words)), folded):
                out.append((m.start(), m.end(), rank, title))
    return out


def _highlight(content: str, marks: list[tuple[str, int, str]]) -> str:
    nfc = fold_vi(content)[1]
    best: list[tuple[int, str]] = [(0, "")] * len(nfc)
    for s, e, rank, title in _spans(content, marks):
        for i in range(s, e):
            if rank > best[i][0]:
                best[i] = (rank, title)
    html, i = [], 0
    while i < len(nfc):
        j = i
        while j < len(nfc) and best[j] == best[i]:
            j += 1
        chunk = escape(nfc[i:j])
        rank, title = best[i]
        if rank:
            color = next(c for _, c, r in _SEV.values() if r == rank)
            chunk = f'<mark style="--m:{color}" title="{escape(title)}">{chunk}</mark>'
        html.append(chunk)
        i = j
    return "".join(html)


def _transcript(text: str, marks: list[tuple[str, int, str]]) -> str:
    rows = []
    for line in (text or "").split("\n"):
        m = _TAG.match(line)
        side, content = (m.group(1), m.group(2)) if m else ("plain", line)
        if content.strip():
            rows.append(f'<div class="b {side}">{_highlight(content, marks)}</div>')
    return "".join(rows) or '<div class="b plain muted">(không có chữ)</div>'


def _dossier_html(a: CaseAssessment, facts=None, vietqrs=None) -> str:
    """Build XSS-escaped transaction identity dossier table for emergency reporting."""
    vlist = vietqrs or []
    gate = a.transfer_gate
    exported_at = datetime.now(timezone(timedelta(hours=7))).strftime("%H:%M %d/%m/%Y (UTC+7)")

    bank = (
        (gate.bank_name if gate else None)
        or (facts.bank_name.value if facts and facts.bank_name else None)
        or next((q.get("bank_name") for q in vlist if q.get("bank_name")), None)
    )
    stk = (
        (gate.account_number if gate else None)
        or (facts.bank_account_number.value if facts and facts.bank_account_number else None)
        or next((q.get("account_number") for q in vlist if q.get("account_number")), None)
    )
    holder = (
        (gate.account_holder if gate else None)
        or (facts.account_holder.value if facts and facts.account_holder else None)
        or next((q.get("receiver_name") for q in vlist if q.get("receiver_name")), None)
    )
    seller = facts.seller_name.value if facts and facts.seller_name else None

    price_parts = []
    if facts and facts.deposit:
        dep = format_vnd(facts.deposit_vnd) if facts.deposit_vnd else facts.deposit.value
        price_parts.append(f"Cọc: {dep}")
    elif facts and facts.deposit_vnd:
        price_parts.append(f"Cọc: {format_vnd(facts.deposit_vnd)}")
    if facts and facts.asking_price:
        ask = format_vnd(facts.asking_price_vnd) if facts.asking_price_vnd else facts.asking_price.value
        price_parts.append(f"Giá rao: {ask}")
    elif facts and facts.asking_price_vnd:
        price_parts.append(f"Giá rao: {format_vnd(facts.asking_price_vnd)}")
    price_str = " / ".join(price_parts) if price_parts else None

    qr_amt = (
        (gate.qr_amount_vnd if gate else None)
        or next((q.get("amount_vnd") for q in vlist if q.get("amount_vnd") is not None), None)
    )
    qr_amt_str = format_vnd(qr_amt) if qr_amt is not None else None

    indicators: list[str] = []
    if facts and facts.seller_contacts:
        for c in facts.seller_contacts:
            if c.value and c.value not in indicators:
                indicators.append(c.value)
    for chk in a.checks:
        if chk.kind in ("phone", "email", "address", "link", "domain") and chk.target:
            if chk.target not in indicators:
                indicators.append(chk.target)
    indicators_str = ", ".join(indicators) if indicators else None

    rows = [
        ("Mã vụ", a.session_id),
        ("Thời điểm xuất", exported_at),
        ("Ngân hàng", bank or "Chưa rõ"),
        ("Số tài khoản", stk or "Chưa rõ"),
        ("Chủ tài khoản", holder or "Chưa rõ"),
        ("Tên người bán", seller or "Chưa rõ"),
        ("Số tiền cọc / Giá rao", price_str or "Chưa rõ"),
        ("Số tiền nhúng trong QR", qr_amt_str or "Không có"),
        ("SĐT / Email / Địa chỉ / Link đã kiểm tra", indicators_str or "Chưa có"),
    ]
    trs = "".join(
        f'<tr><th>{escape(label)}</th><td>{escape(str(val))}</td></tr>'
        for label, val in rows
    )
    return (
        '<h2>Hồ sơ định danh giao dịch (tóm tắt trình báo)</h2>'
        f'<table class="dossier"><tbody>{trs}</tbody></table>'
        '<section class="emergency">'
        '<h2>Quy trình 15 phút vàng nếu đã lỡ chuyển tiền</h2>'
        '<ol>'
        '<li>Gọi ngay tổng đài ngân hàng chuyển tiền hoặc hotline MoMo <b>1900 5454 41</b> '
        'yêu cầu tra soát / phong tỏa giao dịch nghi vấn lừa đảo.</li>'
        '<li>Tuyệt đối <b>KHÔNG</b> chuyển thêm bất kỳ khoản nào được gọi là '
        '“phí mở khóa”, “phí hoàn tiền”, hay “thuế xác minh”.</li>'
        '<li>Nhấn <b>Ctrl + P</b> (hoặc Lưu PDF) trang hồ sơ này, đính kèm ảnh biên lai / '
        'sao kê chuyển khoản và toàn bộ ảnh chat gốc.</li>'
        '<li>Trình báo ngay tại <b>canhbao.ncsc.gov.vn</b> và cơ quan Công an phường/xã '
        'gần nhất (hoặc Phòng An ninh mạng địa phương).</li>'
        '</ol></section>'
    )


def render_report(a: CaseAssessment, attachments: list[dict], *, facts=None, vietqrs=None) -> str:
    vlabel, vcolor = _VERDICT[CaseVerdict(a.verdict)]
    scores = {e.evidence_id: e for e in a.evidence}

    marks: dict[str, list[tuple[str, int, str]]] = {}
    for r in a.reasons:
        _, _, rank = _SEV.get(r.severity, ("", "", 1))
        for loc in r.where:
            if loc.quote:
                marks.setdefault(loc.evidence_id, []).append((loc.quote, rank, r.title))

    reasons = []
    for r in a.reasons:
        slabel, scolor, _ = _SEV.get(r.severity, (r.severity, "#8c959f", 1))
        where = "".join(
            f'<li><span class="file">{escape(loc.file or loc.evidence_id)}</span>'
            + (f' — “{escape(loc.quote)}”' if loc.quote else " — toàn bộ bằng chứng") + "</li>"
            for loc in r.where)
        reasons.append(
            f'<li class="reason" style="--s:{scolor}"><div class="rh"><span class="chip">{escape(slabel)}</span>'
            f'<b>{escape(r.title)}</b></div><p>{escape(r.explanation)}</p>'
            + (f'<p class="advice">→ {escape(r.advice)}</p>' if r.advice else "")
            + (f'<ul class="where">{where}</ul>' if where else "") + "</li>")

    gaps = [_MISSING.get(m) or m for m in a.missing]
    if a.facts_stale:
        gaps.append("Có bằng chứng mới chưa được trích xuất lại.")
    checks = [_NOT_CHECKED.get(c) or c for c in a.not_checked]

    cards = []
    for att in attachments:
        ev = scores.get(att["artifact_id"])
        score = "chưa phân tích được" if ev is None or ev.score is None else f"{ev.score:.0f}/100"
        cards.append(
            f'<section class="card"><div class="ch"><b>{escape(att.get("filename") or att["artifact_id"])}</b>'
            f'<span class="muted">{escape(att.get("kind") or "")} · riêng bằng chứng này: {score}</span></div>'
            f'<div class="chat">{_transcript(att.get("text") or "", marks.get(att["artifact_id"], []))}</div>'
            "</section>")

    def _list(items: list[str], empty: str) -> str:
        if not items:
            return f'<p class="muted">{escape(empty)}</p>'
        return "<ul>" + "".join(f"<li>{escape(x)}</li>" for x in items) + "</ul>"

    reasons_html = ('<ul class="reasons">' + "".join(reasons) + "</ul>") if reasons else (
        '<p class="muted">Chưa phát hiện dấu hiệu nào. Điều này không có nghĩa là giao dịch an toàn.</p>')
    return f"""<!doctype html>
<html lang="vi"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>SafeGuard · Báo cáo vụ</title>
<style>
:root {{ --bg:#f6f8fa; --card:#fff; --ink:#1f2328; --muted:#59636e; --line:#d1d9e0; --left:#eef1f4; --right:#dbeafe; }}
@media (prefers-color-scheme: dark) {{
  :root {{ --bg:#0d1117; --card:#161b22; --ink:#e6edf3; --muted:#9198a1; --line:#30363d; --left:#21262d; --right:#1c2d4a; }} }}
* {{ box-sizing:border-box; }}
body {{ margin:0; background:var(--bg); color:var(--ink);
  font:15px/1.55 "Inter","Segoe UI",system-ui,-apple-system,Roboto,"Noto Sans",Arial,sans-serif; }}
main {{ max-width:960px; margin:0 auto; padding:24px 16px 48px; }}
h2 {{ font-size:17px; margin:28px 0 10px; }}
.muted {{ color:var(--muted); }}
.verdict {{ background:var(--card); border:1px solid var(--line); border-left:6px solid {vcolor};
  border-radius:12px; padding:18px 20px; }}
.verdict .v {{ font-size:24px; font-weight:700; color:{vcolor}; }}
.verdict .s {{ margin-top:4px; }}
ul {{ padding-left:20px; margin:6px 0; }}
.reasons {{ list-style:none; padding:0; }}
.reason {{ background:var(--card); border:1px solid var(--line); border-left:4px solid var(--s);
  border-radius:10px; padding:12px 16px; margin:10px 0; }}
.reason p {{ margin:6px 0; }}
.rh {{ display:flex; gap:10px; align-items:center; flex-wrap:wrap; }}
.chip {{ background:var(--s); color:#fff; border-radius:999px; padding:1px 10px; font-size:12px; font-weight:600; }}
.advice {{ font-weight:600; }}
.where {{ font-size:13.5px; color:var(--muted); }}
.file {{ font-weight:600; color:var(--ink); }}
.card {{ background:var(--card); border:1px solid var(--line); border-radius:12px; margin:12px 0; overflow:hidden; }}
.ch {{ display:flex; justify-content:space-between; gap:12px; flex-wrap:wrap; padding:10px 16px;
  border-bottom:1px solid var(--line); }}
.chat {{ display:flex; flex-direction:column; gap:6px; padding:14px 16px; }}
.b {{ max-width:78%; padding:7px 12px; border-radius:14px; overflow-wrap:anywhere; white-space:pre-wrap; }}
.b.left {{ align-self:flex-start; background:var(--left); border-bottom-left-radius:4px; }}
.b.right {{ align-self:flex-end; background:var(--right); border-bottom-right-radius:4px; }}
.b.center {{ align-self:center; font-size:12.5px; color:var(--muted); }}
.b.plain {{ max-width:100%; background:var(--left); }}
mark {{ background:color-mix(in srgb, var(--m) 28%, transparent); color:inherit; border-bottom:2px solid var(--m);
  border-radius:3px; padding:0 1px; }}
.legend {{ font-size:13px; }}
.dossier {{ width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--line);
  border-radius:10px; overflow:hidden; margin:8px 0 18px; }}
.dossier th, .dossier td {{ text-align:left; padding:8px 12px; border-bottom:1px solid var(--line);
  vertical-align:top; overflow-wrap:anywhere; }}
.dossier th {{ width:34%; font-weight:600; color:var(--muted); }}
.dossier tr:last-child th, .dossier tr:last-child td {{ border-bottom:none; }}
.emergency {{ background:var(--card); border:1px solid var(--line); border-left:4px solid #cf222e;
  border-radius:10px; padding:14px 18px; margin:18px 0; }}
.emergency h2 {{ margin:0 0 8px; color:#cf222e; }}
.emergency ol {{ padding-left:20px; margin:6px 0; }}
.emergency li {{ margin:6px 0; }}
footer {{ margin-top:32px; font-size:13px; color:var(--muted); }}
</style></head>
<body><main>
<div class="verdict"><div class="v">{escape(vlabel)}</div><div class="s">{escape(a.summary)}</div>
<div class="muted">Điểm rủi ro {a.score:.0f}/100 · {len(a.reasons)} điểm khả nghi · {len(attachments)} bằng chứng</div></div>

{_dossier_html(a, facts=facts, vietqrs=vietqrs)}

<h2>Những điểm khả nghi</h2>
{reasons_html}

<h2>Còn thiếu thông tin</h2>
{_list(gaps, "Không thiếu dữ kiện chính.")}

<h2>Chưa được kiểm tra</h2>
{_list(checks, "Không có.")}

<h2>Bằng chứng</h2>
<p class="legend muted">Bên trái: người bán (bên kia cuộc trò chuyện) · bên phải: bạn · chữ được tô màu là chỗ khả nghi,
màu theo mức độ.</p>
{"".join(cards) or '<p class="muted">Chưa có bằng chứng nào.</p>'}

<footer>Kết luận do code tính từ bằng chứng đã tải lên; SafeGuard không có mức “an toàn”.
Không tự liên hệ người bán, không chuyển tiền hay gửi mã OTP theo yêu cầu của họ.</footer>
</main></body></html>"""
