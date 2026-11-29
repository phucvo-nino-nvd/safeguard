"""Localised (VI + EN) messaging-scam pattern library, tuned for fraud in Vietnam.

Where the ``content_nlp`` analyzer scores *generic* pretext cues (urgency, authority,
credential-asks), this analyzer recognises the concrete **scam scripts** that flood Vietnamese
SMS, Zalo and Messenger: fake courier fee / held parcel smishing (Viettel Post, GHTK, J&T…),
bank / OTP / "chuyển nhầm" fraud, the "người thân vay tiền / số mới" family-in-distress con,
romance and crypto-investment lures, fake prize, tech-support / fake-app installs, "việc nhẹ
lương cao" task scams and fake rentals. It runs over the **universal** artifact, so an
``.eml``, an OCR'd Zalo screenshot, a pasted chat or a bare URL are all scored the same way.

Vietnamese lexicons are written **unaccented** and matched on ``fold_vi(text)``, so both
"chuyển khoản" and the filter-evading "chuyen khoan" match; evidence keeps the accents.

WHY these cue *combinations* are the highest-signal (severity scales with co-occurrence of
*independent* coercion signals, never with a single keyword):

  * FAMILY-IN-DISTRESS: the tell is the stack — a **new number / hacked account** ("số mới",
    "zalo bị hack") or kinship claim ("mẹ ơi") + a **money move** (chuyển khoản / mượn tiền) +
    **urgency** + a **secrecy** nudge ("đừng nói với bố"). That combination reaches HIGH.
  * PARCEL smishing wins on **brand + fee/hold + urgency + off-brand link**. Brand + parcel
    words alone (a real shipping notice) stay quiet; a *fee under a deadline pointing
    off-domain* escalates to HIGH.
  * BANK / OTP wins on **credential/OTP-or-transfer ask + urgency/threat**. Sharing a
    one-time code or "confirming your data" via a link is the literal objective of the fraud;
    a legitimate bank never asks for it out of band.
  * INVESTMENT/CRYPTO, ROMANCE, PRIZE, TECH-SUPPORT, FAKE-JOB, FAKE-RENTAL each need their
    core script phrase; severity then scales with corroborating coercion signals (a link, a
    money/credential ask, an anomalous sender — freemail from_addr, foreign/short-code phone).

Detection is pure, read-only and needs no network. It reads only text the ingest layer has
already extracted (``body_text`` + subject, ``from_addr``, ``phones``, ``handles``, ``urls``),
so it runs unchanged on the fully INSTALLED base stack. When there is simply no text to score
it emits a single INFO finding and never raises. Every surfaced link is defanged so a report
can never render a live destination.

MITRE mapping: phishing via a service/message -> ``T1566.002`` (spearphishing via service),
with ``T1660`` (mobile "Phishing" over SMS/chat) when the artifact arrived on a chat/SMS
channel. Defensive ref ``D3-MA`` (Message Analysis).
"""

from __future__ import annotations

import re

from detectors.analyzers.base import BaseAnalyzer
from core.config import Config
from core.domains import (
    FREEMAIL as _FREEMAIL,
    domain_of_email,
    is_private_ip,
    registered_domain,
)
from detectors.schema import Category, Finding, Severity
from intake.schema import EmailArtifact, SourceType
from core.textutils import defang, fold_vi, match_phrases


def _rx(*patterns: str) -> list[re.Pattern[str]]:
    return [re.compile(p, re.IGNORECASE) for p in patterns]


# Courier / marketplace brands abused by parcel smishing in Vietnam (folded, lowercase).
_PARCEL_BRANDS = {
    "viettel post", "vnpost", "vietnam post", "buu dien", "giao hang tiet kiem", "ghtk",
    "giao hang nhanh", "ghn", "j&t", "jt express", "ninja van", "best express",
    "shopee express", "spx", "shopee", "lazada", "tiki", "tiktok shop", "ahamove",
    "dhl", "ups", "fedex", "amazon", "aliexpress", "temu",
}
# Banks / e-wallets / authorities abused by OTP & transfer fraud in Vietnam (folded, lowercase).
_BANK_BRANDS = {
    "vietcombank", "vcb", "techcombank", "bidv", "agribank", "vietinbank", "mb bank",
    "mbbank", "acb", "tpbank", "vpbank", "sacombank", "hdbank", "seabank", "momo",
    "zalopay", "zalo pay", "vnpay", "viettel money", "shopeepay", "paypal", "ngan hang",
    "ngan hang nha nuoc", "cong an", "co quan thue", "cuc thue", "bao hiem xa hoi",
    "dich vu cong",
}
# Real-estate context for the fake-rental script. Not "coc" (every second-hand sale has a deposit)
# and not a bare "thue" (folds both "thuê" and "thuế").
_PROPERTY = (r"(?=.*\b(?:thue\s+(?:nha|phong|can\s+ho|chung\s+cu)|phong\s+tro|can\s+ho|chung\s+cu"
             r"|chia\s+khoa|nha\s+nguyen\s+can)\b)")

# --------------------------------------------------------------------------- #
# Shared coercion signals (bilingual). These corroborate a family script.
# --------------------------------------------------------------------------- #
_URGENCY = _rx(
    r"\burgent(?:ly)?\b",
    r"\bimmediately\b",
    r"\bwithin\s+\d+\s+hours?\b",
    r"\bnow\b(?=.*\b(pay|verify|confirm|code)\b)",
    r"\bngay\s+lap\s+tuc\b",
    r"\bngay\s+bay\s+gio\b",
    r"\bkhan\s+cap\b",
    r"\bcang\s+som\s+cang\s+tot\b",
    r"\btrong\s+(?:vong\s+)?\d+\s*(?:gio|h|tieng|phut)\b",
    r"\btruoc\s+\d{1,2}\s*(?:h|gio)(?:\s*\d{2})?\b",
    r"\b24\s*h\b",
    r"\b(?:chuyen|coc|ck)\s+gap\b",
    r"\bgap\s+lam\b",
    r"\bcan\s+tien\s+gap\b",
    r"\bkeo\s+(?:mat|het|nguoi\s+khac)\b",
    r"\b(?:hom\s+nay|toi\s+nay)\b(?=.*\b(chuyen|coc|thanh toan|ck|otp)\b)",
)
# The money / credential / OTP objective — the actual point of the con.
_MONEY = _rx(
    r"\btransfer\b",
    r"\bpay(?:ment)?\b",
    r"\bcustoms?\s+fee\b",
    r"\bredelivery\s+fee\b",
    r"\bchuyen\s+(?:khoan|tien)\b",
    r"\bck\b",
    r"\bstk\b",
    r"\bso\s+tai\s+khoan\b",
    r"\bnap\s+tien\b",
    r"\bthanh\s+toan\b",
    r"\b(?:dat|tien)\s+coc\b",
    r"\bcoc\s+(?:truoc|giu)\b",
    r"\bphi\s+(?:hai\s+quan|ship|van\s+chuyen|giao\s+hang|xu\s+ly|kich\s+hoat|bao\s+hiem|thu\s+tuc)\b",
    r"\bthue\s+hai\s+quan\b",
    r"\b(?:muon|vay)\s+(?:tam\s+)?(?:\w+\s+)?tien\b",
    r"\b(?:momo|zalo\s*pay|vnpay|viettel\s*money|shopee\s*pay)\b",
    r"\b\d{1,3}(?:[.,]\d{3})+\s*(?:d|vnd|dong)\b",
    r"\b\d+(?:[.,]\d+)?\s*(?:k|tr|trieu|ngan|nghin)\b",
    r"\b\d+[.,]\d{2}\s*(?:usd|\$)",
    r"[$]\s*\d",
)
_CREDENTIAL = _rx(
    r"\botp\b",
    r"\bone[-\s]?time\s+(?:code|password)\b",
    r"\bverify\s+your\s+(?:account|identity|details)\b",
    r"\bconfirm\s+your\s+(?:details|account|identity)\b",
    r"\bma\s+(?:xac\s+thuc|xac\s+nhan|bao\s+mat|kich\s+hoat|giao\s+dich)\b",
    r"\b(?:cung\s+cap|doc)\s+(?:giup\s+\w+\s+|cho\s+\w+\s+)?(?:ma|mat\s+khau|otp)\b",
    r"\bmat\s+khau\b",
    r"\bxac\s+minh\s+(?:tai\s+khoan|danh\s+tinh|thong\s+tin)\b",
    r"\bcap\s+nhat\s+(?:thong\s+tin|sinh\s+trac\s+hoc|tai\s+khoan)\b",
    r"\bdang\s+nhap\s+(?:vao\s+|tai\s+)?(?:link|duong\s+link|duong\s+dan)\b",
    r"\b(?:anh|hinh|chup)\s+(?:2\s+mat\s+)?(?:cccd|can\s+cuoc|cmnd)\b",
)


class ScamPatternsAnalyzer(BaseAnalyzer):
    """Detect concrete VI+EN messaging-scam scripts and score them by co-occurring coercion.

    Emits at most one finding per detected family (SCAM_PARCEL_SMISHING,
    SCAM_BANK_OTP, SCAM_FAMILY_IN_DISTRESS, SCAM_INVESTMENT_CRYPTO,
    SCAM_PRIZE_LOTTERY, SCAM_TECH_SUPPORT, SCAM_ROMANCE, SCAM_FAKE_JOB,
    SCAM_FAKE_RENTAL). Severity is a function of how many *independent* coercion signals
    co-fire alongside the family's core script, so a lone brand word or a benign shipping
    notice never reaches HIGH.
    """

    name = "scam_patterns"
    category = Category.SCAM

    # -- family core scripts (each list is the family's defining triggers) ----
    _PARCEL = _rx(
        r"\b(?:don\s+hang|kien\s+hang|buu\s+pham|buu\s+kien|goi\s+hang)\b(?=.*\b(?:tam\s+giu|bi\s+giu|that\s+lac|hai\s+quan|khong\s+(?:the\s+)?giao|giao\s+(?:khong\s+thanh\s+cong|that\s+bai)|phi\s+luu\s+kho)\b)",
        r"\b(?:hen|dat|xep)\s+lai\s+(?:lich\s+)?giao(?:\s+hang)?\b",
        r"\bgiao\s+hang\s+(?:khong\s+thanh\s+cong|that\s+bai)\b",
        r"\bphi\s+(?:hai\s+quan|luu\s+kho|giao\s+lai)\b",
        r"\bthue\s+hai\s+quan\b",
        r"\bpackage\s+(?:is\s+)?on\s+hold\b",
        r"\bpackage\s+(?:could\s+not|couldn't)\s+be\s+delivered\b",
        r"\bredelivery\s+fee\b",
        r"\bschedule\s+(?:your\s+)?(?:re)?delivery\b",
        r"\bcustoms?\s+(?:fee|charge|duty)\b",
        r"\bunpaid\s+shipping\b",
    )
    _BANK = _rx(
        r"\btai\s+khoan\s+(?:cua\s+(?:ban|quy\s+khach)\s+)?(?:da\s+|dang\s+|se\s+)?bi\s+(?:khoa|tam\s+khoa|dong\s+bang|han\s+che|tam\s+ngung|vo\s+hieu)\b",
        r"\bgiao\s+dich\s+(?:bat\s+thuong|dang\s+ngo|nghi\s+van|khong\s+xac\s+dinh)\b",
        r"\bxac\s+minh\s+tai\s+khoan\b",
        r"\bcap\s+nhat\s+(?:thong\s+tin\s+)?(?:sinh\s+trac\s+hoc|tai\s+khoan\s+ngan\s+hang)\b",
        r"\bma\s+(?:xac\s+thuc|otp|giao\s+dich)\b",
        r"\botp\b",
        r"\bchuyen\s+nham\b",
        r"\b(?:hoan|tra)\s+lai\s+(?:giup\s+)?(?:so\s+)?tien\b(?=.*\b(nham|chuyen)\b)",
        r"\bone[-\s]?time\s+(?:code|password)\b",
        r"\bverify\s+your\s+account\b",
        r"\bconfirm\s+your\s+(?:banking\s+)?details\b",
        r"\baccount\s+(?:has\s+been\s+)?(?:blocked|suspended|locked)\b",
        r"\bsuspicious\s+(?:transaction|activity|login)\b",
    )
    # New-number / broken-phone opener.
    _NEW_NUMBER = _rx(
        r"\b(?:so|sim)\s+moi\b",
        r"\bdoi\s+(?:so|sim|dien\s+thoai)\b",
        r"\b(?:dien\s+thoai|may)\s+(?:cua\s+)?(?:con|em|minh|to|anh|chi)\s+(?:bi\s+)?(?:hong|hu|mat|vo|rot)\b",
        r"\b(?:con|em|minh|to)\s+(?:bi\s+)?mat\s+(?:dien\s+thoai|may|sim)\b",
        r"\bnhan\s+tin\s+(?:bang|tu|qua)\s+so\s+(?:nay|khac|moi)\b",
        r"\bluu\s+(?:lai\s+)?so\s+(?:nay|moi)\b",
        r"\b(?:zalo|nick|facebook|fb)\s+moi\b",
        r"\b(?:zalo|nick|facebook|fb)\s+(?:cu\s+)?bi\s+hack\b",
        r"\bthis\s+is\s+my\s+new\s+number\b",
        r"\bi\s+(?:got|have)\s+a\s+new\s+(?:phone|number)\b",
        r"\bmy\s+phone\s+(?:broke|is\s+broken)\b",
    )
    # Claiming to be a close relative.
    _KINSHIP = _rx(
        r"\b(?:me|ma|bo|ba|cha)\s+oi\b",
        r"\bcon\s+(?:cua\s+)?(?:me|bo|ba|ma)\s+day\b",
        r"\bcon\s+day\s+(?:me|bo|ba|ma)\b",
        r"\b(?:anh|chi)\s+oi,?\s+em\s+day\b",
        r"\bchau\s+day\b",
        r"\bhi\s+mum\b",
        r"\bhi\s+mom\b",
        r"\bhey\s+dad\b",
        r"\bit'?s\s+(?:me\s*,?\s*)?your\s+(?:son|daughter)\b",
    )
    _SECRECY = _rx(
        r"\b(?:dung|khong\s+duoc)\s+(?:noi|ke|bao)\s+(?:voi\s+|cho\s+)?(?:ai|bo|me|ba|ma|anh|chi)\b",
        r"\b(?:dung|khong)\s+(?:de|cho)\s+(?:ai|bo|me|ba|ma)\s+biet\b",
        r"\bgiu\s+bi\s+mat\b",
        r"\bdon'?t\s+tell\b",
    )
    _INVEST = _rx(
        r"\bdau\s+tu\s+(?:dam\s+bao|chac\s+chan|khong\s+(?:rui\s+ro|lo)|an\s+toan)\b",
        r"\bloi\s+nhuan\s+(?:dam\s+bao|\d+\s*%|cao|khung|on\s+dinh)\b",
        r"\blai\s+(?:suat\s+)?\d+\s*%\s*(?:/\s*|mot\s+|moi\s+)?(?:ngay|tuan|thang)\b",
        r"\btien\s+(?:ao|dien\s+tu|ma\s+hoa)\b",
        r"\busdt\b",
        r"\bsan\s+(?:forex|ngoai\s+hoi|coin|tien\s+ao)\b",
        r"\bnhan\s+(?:doi|ba)\s+(?:so\s+)?(?:tien|von)\b",
        r"\bcrypto\b",
        r"\btrading\b",
        r"\bbitcoin\b",
        r"\bguaranteed\s+(?:returns?|profit)\b",
        r"\broi\s+of\s+\d+\s*%\b",
        r"\bdouble\s+your\s+(?:money|investment)\b",
    )
    _PRIZE = _rx(
        r"\btrung\s+(?:thuong|giai)\b",
        r"\bgiai\s+thuong\b",
        r"\b(?:qua\s+tang|phan\s+qua)\s+tri\s+an\b",
        r"\bquay\s+so\s+may\s+man\b",
        r"\bnhan\s+(?:thuong|qua|giai)\b",
        r"\bban\s+(?:da\s+)?(?:duoc\s+chon|may\s+man)\b",
        r"\bkhach\s+hang\s+may\s+man\b",
        r"\byou'?ve\s+won\b",
        r"\byou\s+have\s+won\b",
        r"\b(?:free\s+)?gift\s+card\b",
        r"\blottery\b",
        r"\bclaim\s+your\s+prize\b",
    )
    _TECH = _rx(
        r"\bho\s+tro\s+ky\s+thuat\b",
        r"\b(?:may|dien\s+thoai|thiet\s+bi|may\s+tinh)\s+(?:cua\s+(?:ban|quy\s+khach)\s+)?(?:da\s+)?(?:bi\s+)?(?:nhiem|dinh)\s+(?:virus|ma\s+doc)\b",
        r"\bphat\s+hien\s+(?:virus|ma\s+doc)\b",
        r"\b(?:cai|tai)\s+(?:dat\s+)?(?:ung\s+dung|app|phan\s+mem)\b(?=.*\b(link|duong dan|dich vu cong|vneid|ho tro|apk)\b)",
        r"\b(?:goi|lien\s+he)\s+(?:ngay\s+)?(?:so|hotline|tong\s+dai)\b(?=.*\b(ky thuat|ho tro|virus|khoa)\b)",
        r"\bmicrosoft\s+support\b",
        r"\btech(?:nical)?\s+support\b",
        r"\byour\s+(?:computer|device|pc)\s+(?:is\s+)?(?:infected|compromised|at\s+risk)\b",
        r"\bwe\s+detected\s+(?:a\s+)?virus\b",
        r"\bcall\s+(?:this\s+number|support)\s+(?:now|immediately)\b",
    )
    _ROMANCE = _rx(
        r"\b(?:em|anh)\s+yeu\b(?=.*\b(tien|chuyen|gui|giup|hai quan|phi)\b)",
        r"\bchua\s+(?:tung\s+)?gap\s+(?:nhau|mat)\b",
        r"\b(?:quan\s+nhan|si\s+quan|bac\s+si)\s+(?:my|anh|quan\s+doi|lien\s+hop\s+quoc)\b",
        r"\bgui\s+(?:qua|hang|kien\s+hang)\s+(?:ve\s+)?(?:cho|tang)\s+(?:em|anh)\b(?=.*\b(hai quan|phi|thue)\b)",
        r"\bmilitary\s+(?:base|deployment|mission)\b",
        r"\bmy\s+(?:love|darling|dear)\b(?=.*\b(money|send|help|transfer|customs)\b)",
        r"\bwe'?ve\s+never\s+met\b",
        r"\bwidow(?:er)?\b(?=.*\b(inheritance|fund|money)\b)",
    )
    _JOB = _rx(
        r"\bviec\s+(?:lam\s+)?(?:nhe|tai\s+nha|online|onl|thoi\s+vu)\b(?=.*\b(\d|luong|thu nhap|hoa hong)\b)",
        r"\b(?:thu\s+nhap|luong|kiem)\s+(?:tu\s+|len\s+den\s+|den\s+)?\d+\s*(?:k|tr|trieu|ngan|nghin)?\s*(?:/\s*|mot\s+|moi\s+)?(?:ngay|gio)\b",
        r"\bcong\s+tac\s+vien\b(?=.*\b(hoa hong|nhiem vu|chot don|thu nhap)\b)",
        r"\blam\s+nhiem\s+vu\b",
        r"\b(?:chot|tang)\s+don\s+(?:ao|ho)\b",
        r"\b(?:tha\s+tim|like|follow)\s+(?:video|bai|san\s+pham)\b(?=.*\b(hoa hong|thu nhap|tien|\d+\s*k)\b)",
        r"\bkhong\s+can\s+kinh\s+nghiem\b(?=.*\b(thu nhap|trieu|zalo|telegram|\d+\s*k)\b)",
        r"\bhoa\s+hong\s+(?:\d+\s*%|cao|hap\s+dan)\b",
        r"\bwork\s+from\s+home\b(?=.*\b(\$|\d+\s*(?:usd|per\s+day|daily|weekly))\b)",
        r"\bearn\s+(?:up\s+to\s+)?\$?\d+\s*(?:per\s+day|daily|a\s+day)\b",
        r"\bmoney\s+mule\b",
        r"\bpayment\s+(?:agent|processor)\b(?=.*\b(commission|home)\b)",
    )
    _WARNING = _rx(
        r"\bcanh\s+bao\s+(?:cho\s+)?(?:cac\s+ban|moi\s+nguoi|ae|anh\s+em|ca\s+nha)\b",
        r"\b(?:nen\s+)?ne\s+(?:cong\s+ty|shop|ben|page|trang|chi|anh|thang|con)\b",
        r"\b(?:dung|khong\s+nen)\s+(?:apply|ung\s+tuyen|mua\s+(?:o|cua|ben)|giao\s+dich\s+voi)\b",
        r"\bbao\s+(?:suc|cong|lao\s+dong)\b",
        r"\bboc\s+lot\b",
        r"\bquyt\s+(?:luong|tien|no|coc)\b",
        r"\bbi\s+(?:lua|lua\s+dao|scam)\b",
        r"\b(?:boc\s+phot|to\s+cao)\b",
    )
    _COMPLAINT = _rx(
        r"\blua\s+dao\b", r"\bscam(?:mer)?\b", r"\b(?:lua|lua\s+dao)\s+(?:tien|khach|nguoi)\b",
        r"\b(?:khong|chua|ko|k)\s+(?:nhan\s+duoc|thay|giao)\s+hang\b",
        r"\b(?:chan|block)\s+(?:zalo|facebook|fb|so|sdt|lien\s+lac|tin\s+nhan|minh|em|toi)\b",
        r"\bhang\s+(?:gia|nhai|fake|dom)\b", r"\bmat\s+(?:tien|coc)\b",
        r"\b(?:1|mot)\s+sao\b", r"\b(?:dung|khong\s+nen)\s+(?:mua|chuyen\s+tien|tin)\b",
    )
    _COMPLAINT_CONTEXT = re.compile(
        r"\b(?:canh\s+bao|phong\s+(?:chong|tranh)|chong|tranh\s+bi|nhan\s+dien|thu\s+doan)\s+(?:cac\s+)?(?:hinh\s+thuc\s+)?(?:lua\s+dao|lua|scam)\b",
        re.IGNORECASE,
    )
    _LOAN_PROMISE = _rx(
        r"\bbao\s+no\s+xau\b",
        r"\bbao\s+duyet\b",
        r"\b(?:ho\s+so|no)\s+xau\s+(?:van\s+)?(?:duoc\s+)?(?:duyet|gop|mua|vay)\b",
        r"\b(?:gop|tra\s+gop)\s+0\s*(?:d|dong)?\b",
        r"\bkhong\s+(?:can\s+)?(?:chung\s+minh\s+thu\s+nhap|tham\s+dinh|xet\s+no\s+xau)\b",
    )
    _UPFRONT = _rx(
        r"\b(?:dua|dat|tra|chuyen|nop|ung)\s+truoc\s+(?!0+\s*(?:d|dong)?\b)\d+(?:[.,]\d+)?\s*(?:tr|trieu|cu|k|nghin|d|dong)?\d*",
        r"\bphi\s+(?:ho\s+so|tham\s+dinh|duyet|giai\s+ngan|mo\s+khoan\s+vay|bao\s+hiem\s+khoan\s+vay)\b",
    )
    _RENTAL = _rx(
        r"\bcho\s+thue\s+(?:nha|phong(?:\s+tro)?|can\s+ho|chung\s+cu)\b",
        r"\b(?:dat|tien)\s+coc\b" + _PROPERTY,
        r"\b(?:dang\s+)?o\s+(?:nuoc\s+ngoai|xa)\b" + _PROPERTY,
        r"\bkhong\s+(?:the\s+)?(?:dan\s+)?(?:xem|di\s+xem)\s+(?:nha|phong|can\s+ho)\b",
        r"\bwestern\s+union\b(?=.*\b(rent|deposit|apartment|keys?)\b)",
        r"\bi'?m\s+(?:currently\s+)?abroad\b(?=.*\b(apartment|flat|rent|keys?|deposit)\b)",
        r"\bcan'?t\s+show\s+(?:you\s+)?the\s+(?:apartment|flat)\b",
        r"\bsend\s+the\s+deposit\b(?=.*\b(before|keys?|abroad|western)\b)",
    )

    # ------------------------------------------------------------------ #
    def analyze(self, artifact: EmailArtifact, config: Config) -> list[Finding]:
        qr = self._qr_findings(artifact)  # quishing: fires even on a text-less QR screenshot
        text = "\n".join(p for p in (artifact.body_text, artifact.subject) if p)
        if not text.strip():
            reason = "no text body to evaluate for scam patterns"
            return qr or [self.finding(
                id="SCAM_PATTERNS_SKIPPED", severity=Severity.INFO,
                title="Scam-pattern analysis skipped",
                description=f"Scam-pattern scoring was skipped: {reason}.",
                evidence={"reason": reason}, confidence=1.0,
                tags=["degraded", "scam"], defense_ref="D3-MA",
            )]

        # --- shared corroborating signals (computed once) ------------------
        urgency = match_phrases(text, _URGENCY)
        money = match_phrases(text, _MONEY)
        credential = match_phrases(text, _CREDENTIAL)
        link_ev = self._link_evidence(artifact)
        sender = self._sender_anomaly(artifact)

        has_link = bool(link_ev)
        has_money = bool(money)
        has_cred = bool(credential)
        has_urgency = bool(urgency)
        has_sender_anom = bool(sender)

        findings: list[Finding] = list(qr)

        # ============================ PARCEL ==============================
        parcel = match_phrases(text, self._PARCEL)
        parcel_brand = self._brands_present(text, _PARCEL_BRANDS)
        # A courier notice needs a scam hook (fee/hold/reschedule wording), not just a name.
        if parcel:
            # A legitimate courier notice virtually always carries the courier's OWN tracking
            # link, so the mere presence of a link is not a scam signal — only an OFF-brand link
            # (offdomain) is. Counting any link here made real courier notices escalate to HIGH.
            signals = dict(
                brand=bool(parcel_brand), urgency=has_urgency,
                money=has_money, sender=has_sender_anom,
                offdomain=self._link_offbrand(artifact, _PARCEL_BRANDS),
            )
            sev = self._scale(signals, floor=Severity.MEDIUM)
            findings.append(self._make(
                artifact,
                id="SCAM_PARCEL_SMISHING",
                severity=sev,
                title="Parcel-delivery smishing script (courier fee / held package)",
                description=(
                    "The message mimics a courier (Viettel Post/GHTK/GHN/J&T/Shopee…) claiming a held "
                    "or undeliverable parcel that needs a small fee or a redelivery reschedule "
                    "through a link — a dominant SMS/Zalo fraud in Vietnam. Real couriers "
                    "do not collect customs fees via a texted link."
                ),
                evidence={
                    "matched_phrases": parcel, "brands": parcel_brand,
                    "signals": self._signal_names(signals),
                    "urgency": urgency, "money_terms": money, **link_ev,
                },
                confidence=0.85,
                recommendation="Do not pay or open the link. Track the parcel only from the "
                               "courier's official app/site typed by hand.",
                tags=["scam", "smishing", "parcel", "vi"],
            ))

        # ============================ BANK / OTP ==========================
        bank = match_phrases(text, self._BANK)
        bank_brand = self._brands_present(text, _BANK_BRANDS)
        # A bank name next to STK / "chuyển khoản" is how a normal sale is paid, so brand + money
        # alone does not fire: it needs a bank-scam phrase, or the brand AND an OTP/password ask.
        if bank or (bank_brand and has_cred):
            # A link to the bank's OWN domain is not a coercion signal — a real "suspicious
            # activity, review your account" alert links to the bank. Only an off-brand link
            # corroborates.
            off_brand = self._link_offbrand(artifact, _BANK_BRANDS)
            signals = dict(
                brand=bool(bank_brand),
                link=(has_link and off_brand),
                urgency=has_urgency, credential=has_cred, money=has_money,
                sender=has_sender_anom,
            )
            sev = self._scale(signals, floor=Severity.MEDIUM)
            # A bank name + a 'verify your account' phrase alone reads exactly like a legitimate
            # bank security alert. Require a HARD tell (off-brand link, OTP/money ask, urgency, or
            # anomalous sender) before calling it HIGH; otherwise cap at MEDIUM.
            hard = off_brand or has_money or has_urgency or has_sender_anom
            if not hard and sev == Severity.HIGH:
                sev = Severity.MEDIUM
            findings.append(self._make(
                artifact,
                id="SCAM_BANK_OTP",
                severity=sev,
                title="Bank / OTP / transfer fraud script",
                description=(
                    "The message impersonates a bank, e-wallet or authority (Vietcombank, "
                    "Techcombank, MoMo, công an…) and pushes the recipient to share an OTP, 'confirm "
                    "their data', or move money. Banks never request one-time codes or "
                    "transfers out of band."
                ),
                evidence={
                    "matched_phrases": (bank or []) + credential, "brands": bank_brand,
                    "signals": self._signal_names(signals),
                    "urgency": urgency, "money_terms": money, **link_ev,
                },
                confidence=0.85,
                recommendation="Never share an OTP or confirm data via a link. Contact the "
                               "bank through its official app or the number on your card.",
                tags=["scam", "bank", "otp", "vi"],
            ))

        # ======================= FAMILY IN DISTRESS =======================
        new_number = match_phrases(text, self._NEW_NUMBER)
        kinship = match_phrases(text, self._KINSHIP)
        secrecy = match_phrases(text, self._SECRECY)
        if kinship or new_number:
            # This script's DNA: relative claim OR new-number opener, plus a money move.
            signals = dict(
                kinship=bool(kinship), new_number=bool(new_number),
                money=has_money, urgency=has_urgency, secrecy=bool(secrecy),
            )
            # Money move (transfer/e-wallet/amount) is what turns this from a text into a con.
            sev = Severity.LOW
            if has_money:
                sev = Severity.HIGH if (has_urgency or secrecy or (kinship and new_number)) else Severity.MEDIUM
            elif kinship and new_number:
                sev = Severity.MEDIUM
            findings.append(self._make(
                artifact,
                id="SCAM_FAMILY_IN_DISTRESS",
                severity=sev,
                title="Family-in-distress / new-number scam ('người thân vay tiền')",
                description=(
                    "The message poses as a close relative writing from a new/unknown number "
                    "(broken phone / hacked Zalo or Facebook) and urgently asks to borrow money — "
                    "typically a bank transfer — often with a plea for secrecy. A top "
                    "Zalo/Messenger/SMS fraud in Vietnam."
                ),
                evidence={
                    "kinship_claim": kinship, "new_number_opener": new_number,
                    "secrecy_plea": secrecy, "money_terms": money, "urgency": urgency,
                    "signals": self._signal_names(signals),
                    "sender_phones": artifact.phones[:5],
                },
                confidence=0.85 if has_money else 0.6,
                recommendation="Call the relative on their known number before sending "
                               "anything. Verify with a question only they could answer.",
                tags=["scam", "family-in-distress", "vi"],
            ))

        # ======================= INVESTMENT / CRYPTO ======================
        invest = match_phrases(text, self._INVEST)
        if invest:
            signals = dict(
                script=True, money=has_money, link=has_link, urgency=has_urgency,
                sender=has_sender_anom,
            )
            sev = self._scale(signals, floor=Severity.LOW)
            findings.append(self._make(
                artifact,
                id="SCAM_INVESTMENT_CRYPTO",
                severity=sev,
                title="Investment / crypto 'guaranteed returns' lure",
                description=(
                    "The message promises guaranteed or unrealistic returns from crypto or "
                    "trading. Guaranteed profit does not exist; this is the entry hook of "
                    "pig-butchering and fake-broker fraud."
                ),
                evidence={
                    "matched_phrases": invest, "signals": self._signal_names(signals),
                    "money_terms": money, "urgency": urgency, **link_ev,
                },
                confidence=0.7,
                recommendation="Ignore unsolicited investment offers; verify any 'broker' "
                               "against the CNMV register before engaging.",
                tags=["scam", "investment", "crypto"],
            ))

        # =========================== PRIZE / LOTTERY ======================
        prize = match_phrases(text, self._PRIZE)
        if prize:
            signals = dict(
                script=True, link=has_link, urgency=has_urgency,
                credential=has_cred, sender=has_sender_anom,
            )
            sev = self._scale(signals, floor=Severity.LOW)
            findings.append(self._make(
                artifact,
                id="SCAM_PRIZE_LOTTERY",
                severity=sev,
                title="Prize / lottery / gift-card lure",
                description=(
                    "The message claims the recipient won a prize, lottery, or gift card they "
                    "never entered — an advance-fee / data-harvesting hook."
                ),
                evidence={
                    "matched_phrases": prize, "signals": self._signal_names(signals),
                    "urgency": urgency, **link_ev,
                },
                confidence=0.65,
                recommendation="You cannot win a lottery you never entered. Do not click or "
                               "provide any personal or payment details.",
                tags=["scam", "prize", "lottery"],
            ))

        # ============================ TECH SUPPORT ========================
        tech = match_phrases(text, self._TECH)
        if tech:
            signals = dict(
                script=True, link=has_link, urgency=has_urgency,
                phone=bool(artifact.phones), sender=has_sender_anom,
            )
            sev = self._scale(signals, floor=Severity.LOW)
            findings.append(self._make(
                artifact,
                id="SCAM_TECH_SUPPORT",
                severity=sev,
                title="Fake tech-support / 'your device is infected' scare",
                description=(
                    "The message claims the recipient's device is infected/compromised and "
                    "urges calling a number or clicking a link for 'support' — a classic "
                    "tech-support scam to seize remote access or payment."
                ),
                evidence={
                    "matched_phrases": tech, "signals": self._signal_names(signals),
                    "callback_phones": artifact.phones[:5], **link_ev,
                },
                confidence=0.65,
                recommendation="Legitimate vendors do not cold-contact you about infections. "
                               "Do not call the number or grant remote access.",
                tags=["scam", "tech-support"],
            ))

        # =============================== ROMANCE ==========================
        romance = match_phrases(text, self._ROMANCE)
        if romance:
            signals = dict(script=True, money=has_money, urgency=has_urgency)
            sev = Severity.MEDIUM if has_money else Severity.LOW
            findings.append(self._make(
                artifact,
                id="SCAM_ROMANCE",
                severity=sev,
                title="Romance-scam script (affection + eventual money ask)",
                description=(
                    "The message pairs romantic/affectionate language with a never-met "
                    "premise (deployed soldier, stuck abroad, widow) leading toward a money "
                    "request — the romance-scam pattern."
                ),
                evidence={
                    "matched_phrases": romance, "signals": self._signal_names(signals),
                    "money_terms": money,
                },
                confidence=0.6,
                recommendation="Never send money to someone you have not met in person. Reverse-"
                               "image-search their photos.",
                tags=["scam", "romance"],
            ))

        # ============================== FAKE JOB ==========================
        job = match_phrases(text, self._JOB)
        if job:
            signals = dict(
                script=True, money=has_money, link=has_link,
                handle=bool(artifact.handles), sender=has_sender_anom,
            )
            sev = self._scale(signals, floor=Severity.LOW)
            findings.append(self._make(
                artifact,
                id="SCAM_FAKE_JOB",
                severity=sev,
                title="Fake job offer (money-mule / easy-money recruitment)",
                description=(
                    "The message advertises implausible easy earnings, work-from-home with no "
                    "experience, or a 'payment agent' role — recruitment for money-muling or "
                    "an advance-fee job scam."
                ),
                evidence={
                    "matched_phrases": job, "signals": self._signal_names(signals),
                    "contact_handles": artifact.handles[:5], **link_ev,
                },
                confidence=0.6,
                recommendation="Do not accept roles that route money through your account. "
                               "Verify the employer independently.",
                tags=["scam", "fake-job", "money-mule"],
            ))

        # ============================= FAKE RENTAL ========================
        rental = match_phrases(text, self._RENTAL)
        if rental:
            signals = dict(script=True, money=has_money, urgency=has_urgency)
            sev = Severity.MEDIUM if has_money else Severity.LOW
            findings.append(self._make(
                artifact,
                id="SCAM_FAKE_RENTAL",
                severity=sev,
                title="Fake rental (deposit-before-viewing) scam",
                description=(
                    "The listing/message asks for a deposit or 'fianza' before viewing, with "
                    "the owner conveniently abroad and unable to show the property — the fake-"
                    "rental advance-fee pattern."
                ),
                evidence={
                    "matched_phrases": rental, "signals": self._signal_names(signals),
                    "money_terms": money,
                },
                confidence=0.6,
                recommendation="Never pay a deposit before viewing in person. Off-platform "
                               "payment requests are a red flag.",
                tags=["scam", "fake-rental"],
            ))

        # ========================== INSTALLMENT ADVANCE FEE ===============
        promise = match_phrases(text, self._LOAN_PROMISE)
        upfront = match_phrases(text, self._UPFRONT)
        if promise:
            findings.append(self._make(
                artifact,
                id="SCAM_LOAN_UPFRONT",
                severity=Severity.HIGH if upfront else Severity.LOW,
                title="Bao duyệt trả góp nhưng đòi tiền trước" if upfront else "Hứa bao duyệt trả góp cho nợ xấu",
                description=(
                    "Người bán hứa duyệt trả góp kể cả khi hồ sơ xấu nhưng đòi đưa tiền trước để được duyệt. "
                    "Đây là kiểu lừa phổ biến: nhận tiền 'phí hồ sơ' rồi không giao máy, hoặc làm hợp đồng vay đứng tên người mua."
                    if upfront else
                    "Người bán hứa duyệt trả góp kể cả khi có nợ xấu. Bên cho vay thật luôn thẩm định hồ sơ: "
                    "đọc kỹ hợp đồng và không trả bất kỳ khoản nào trước khi có máy."
                ),
                evidence={"matched_phrases": upfront + promise,
                          "phrase_notes": {**{p: "Lời hứa bao duyệt dù hồ sơ xấu" for p in promise},
                                           **{p: "Đòi đưa tiền trước để được duyệt" for p in upfront}}},
                confidence=0.85 if upfront else 0.5,
                recommendation="Không đưa tiền trước để 'bao duyệt'. Chỉ trả khi đã cầm máy và hợp đồng trả góp có tên công ty tài chính thật.",
                tags=["scam", "advance-fee", "installment"],
            ))

        # ========================== COMMUNITY WARNING =====================
        warning = match_phrases(text, self._WARNING)
        if warning:
            findings.append(self._make(
                artifact,
                id="SCAM_COMMUNITY_WARNING",
                severity=Severity.MEDIUM if len(warning) >= 2 else Severity.LOW,
                title="Có người cảnh báo về bên này",
                description=(
                    "Bằng chứng có bài cảnh báo từ người khác (bị lừa, bị bóc lột, khuyên né). "
                    "Đây là lời kể chưa được xác minh, nhưng nên tìm thêm các phản ánh khác trước khi giao dịch."
                ),
                evidence={"matched_phrases": warning},
                confidence=0.6,
                recommendation="Tìm tên, số điện thoại, tài khoản của bên này kèm từ 'lừa đảo' và đọc các phản ánh khác.",
                tags=["scam", "community-report"],
            ))

        if artifact.source_type in (SourceType.URL, SourceType.WEB, SourceType.SOCIAL):
            findings.extend(self._complaints(artifact, text))

        return findings

    def _complaints(self, artifact: EmailArtifact, text: str) -> list[Finding]:
        folded, nfc = fold_vi(text)
        folded = self._COMPLAINT_CONTEXT.sub(lambda m: " " * len(m.group(0)), folded)
        lines: dict[int, str] = {}
        kinds: set[int] = set()
        hits = 0
        for i, rx in enumerate([*self._COMPLAINT, *self._WARNING]):
            for m in rx.finditer(folded):
                hits += 1
                kinds.add(i)
                start = folded.rfind("\n", 0, m.start()) + 1
                end = folded.find("\n", m.end())
                lines.setdefault(start, " ".join(nfc[start:end if end >= 0 else len(nfc)].split())[:200])
        if hits < 3 or len(kinds) < 2:
            return []
        return [self._make(
            artifact,
            id="SCAM_PAGE_COMPLAINTS",
            severity=Severity.HIGH if hits >= 6 and len(lines) >= 3 else Severity.MEDIUM,
            title=f"Bình luận, đánh giá có {hits} lần tố lừa đảo hoặc không nhận được hàng",
            description=(
                "Phần bình luận, đánh giá trên trang này có nhiều người kể bị lừa, không nhận được hàng, "
                "bị chặn liên lạc hoặc nhận hàng giả. Đây là lời kể chưa được xác minh, nhưng càng nhiều "
                "người khác nhau phản ánh thì càng đáng lo."
            ),
            evidence={"hits": hits, "lines": len(lines), "samples": list(lines.values())[:5]},
            confidence=0.7,
            recommendation="Đọc kỹ các bình luận này và tìm thêm phản ánh về người bán trước khi chuyển tiền.",
            tags=["scam", "community-report", "reviews"],
        )]

    # ================================================================== #
    # Signal helpers
    # ================================================================== #
    @staticmethod
    def _signal_names(signals: dict[str, bool]) -> list[str]:
        return [k for k, v in signals.items() if v]

    def _scale(self, signals: dict[str, bool], *, floor: Severity) -> Severity:
        """Escalate severity with the number of independent signals that fired.

        ``floor`` is the family's minimum once its core script matched. Two corroborating
        signals -> HIGH; one -> MEDIUM (never below the floor).
        """
        n = sum(1 for v in signals.values() if v)
        if n >= 3:
            return Severity.HIGH
        if n >= 2:
            return Severity.HIGH if floor.rank >= Severity.MEDIUM.rank else Severity.MEDIUM
        if n >= 1:
            return floor if floor.rank >= Severity.MEDIUM.rank else Severity.MEDIUM
        return floor

    def _brands_present(self, text: str, brands: set[str]) -> list[str]:
        low = fold_vi(text)[0].lower()
        # whole words only: a bare substring finds "acb" in "macbook", "vcb" in any longer token
        return [b for b in sorted(brands) if re.search(rf"(?<![a-z0-9]){re.escape(b)}(?![a-z0-9])", low)]

    def _link_evidence(self, artifact: EmailArtifact) -> dict:
        """Defanged links present in the artifact (never a live href in a report)."""
        hrefs = [defang(u.href) for u in artifact.urls if u.href]
        return {"links_defanged": hrefs} if hrefs else {}

    def _link_offbrand(self, artifact: EmailArtifact, brands: set[str]) -> bool:
        """True if a link's registrable domain does NOT contain any named brand token.

        A courier/bank whose link points off its own domain is a strong tell. We compare on
        the registrable domain so ``viettelpost.vn-giaolai.com`` (registrable domain
        ``vn-giaolai.com``) is correctly seen as NOT Viettel Post, even though the string
        ``viettelpost`` appears as a subdomain label.
        """
        brand_tokens = {b.replace(" ", "") for b in brands}  # 'viettel post' -> viettelpost
        for u in artifact.urls:
            host = (u.host or "").lower()
            if not host or is_private_ip(host):
                continue
            reg = registered_domain(host) or host
            if not any(tok in reg for tok in brand_tokens):
                return True
        return False

    def _sender_anomaly(self, artifact: EmailArtifact) -> list[str]:
        """Anomalous-sender signals: freemail from_addr, or a foreign / short-code phone."""
        notes: list[str] = []
        dom = registered_domain(domain_of_email(artifact.from_addr))
        if dom and dom in _FREEMAIL:
            notes.append(f"freemail-sender:{dom}")
        for raw in artifact.phones:
            digits = re.sub(r"\D", "", raw)
            if not digits:
                continue
            # Short-codes (SMS sender shortcodes) are 4-6 digits with no country prefix.
            if raw.strip().startswith("+") and not digits.startswith("84"):
                notes.append(f"foreign-number:{raw.strip()}")
            elif 4 <= len(digits) <= 6:
                notes.append(f"short-code:{raw.strip()}")
        return notes

    def _make(self, artifact: EmailArtifact, **kw) -> Finding:
        mobile = artifact.source_type in (SourceType.CHAT, SourceType.SOCIAL)
        return self.finding(**kw, attack_technique="T1660" if mobile else "T1566.002", defense_ref="D3-MA")

    def _qr_findings(self, artifact: EmailArtifact) -> list[Finding]:
        """Flag URLs recovered from a QR code in a screenshot (quishing)."""
        qr_urls = [u for u in artifact.urls if u.source == "qr"]
        if not qr_urls:
            return []
        return [self._make(
            artifact,
            id="SCAM_QR_URL",
            severity=Severity.MEDIUM,
            title="Mã QR trong ảnh dẫn ra một link (có thể là lừa qua QR)",
            description=(
                "The screenshot contains a QR code that resolves to a link. QR codes hide the "
                "destination from the human eye and increasingly route victims to credential or "
                "payment pages ('quishing'). Score the destination host below."
            ),
            evidence={"qr_urls": [defang(u.href) for u in qr_urls]},
            confidence=0.6,
            recommendation="Do not scan the QR. Read the destination host before trusting it.",
            tags=["scam", "qr", "quishing"],
        )]
