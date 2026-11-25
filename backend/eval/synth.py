"""Synthetic labeled corpus generator — for a *reproducible demo* of the eval harness.

These are template-generated lab emails, NOT a substitute for real evaluation. The set is
deliberately built with **overlap** so the numbers are believable rather than a suspicious
perfect score: it mixes *easy* and *hard* benign mail (legitimate messages that nonetheless
use urgency / financial language) with phishing at three strength tiers (many tells → a
single subtle tell). That overlap is what produces a realistic ROC, a non-trivial confusion
matrix, and an informative per-signal ablation. Real measurement is meant to run against
public corpora (Nazario, SpamAssassin, Enron). Generation is seeded, so results reproduce.
"""

from __future__ import annotations

import random
from email.message import EmailMessage
from pathlib import Path

_BENIGN = [
    ("Example Store", "order.example-store.com"),
    ("Contoso Billing", "billing.contoso.com"),
    ("Northwind News", "news.northwind.example"),
    ("Fabrikam Support", "support.fabrikam.com"),
    ("Aperture Bank", "mail.aperture-bank.com"),
]
_NAMES = ["Alice", "Bob", "Carol", "David", "Eve", "Frank", "Grace", "Heidi", "Ivan", "Judy"]

_BENIGN_EASY = [
    ("Your order {n} has shipped",
     "Hi {name},\n\nThanks for your order. You can track it any time from your account.\n\nTrack: https://{dom}/track/{n}\n\nThe {brand} team\n"),
    ("Your weekly digest",
     "Hello {name},\n\nHere are this week's updates from the team. Read more on our site.\n\nhttps://{dom}/digest\n\n{brand}\n"),
    ("Ticket {n} was updated",
     "Hi {name},\n\nYour support ticket {n} has been updated by an agent. See the thread here.\n\nhttps://{dom}/tickets/{n}\n\n{brand} Support\n"),
]
# Hard benign: legitimate mail that *looks* a bit phishy (urgency / money / sign-in alert),
# but with aligned auth, real domains, matching links and a personalised greeting.
_BENIGN_HARD = [
    ("Your invoice {n} is due tomorrow",
     "Hi {name},\n\nA quick reminder that invoice {n} is due tomorrow. You can review and pay it "
     "securely from your account. No need to share any details by email.\n\nView invoice: https://{dom}/invoices/{n}\n\n{brand} Billing\n"),
    ("We noticed a new sign-in to your account",
     "Hi {name},\n\nWe noticed a new sign-in to your account from a new device. If this was you, "
     "no action is needed. If it wasn't, you can review activity in your account settings.\n\n"
     "Review activity: https://{dom}/security\n\n{brand} Security\n"),
    ("Payment received - receipt {n}",
     "Hi {name},\n\nWe've received your payment. Your receipt {n} is attached to your account. "
     "Thank you for being a customer.\n\nView receipt: https://{dom}/receipt/{n}\n\n{brand}\n"),
]
# Tricky benign: legitimate but genuinely awkward — urgency-ish wording AND a link routed
# through a URL shortener. These occasionally cross the threshold (a realistic false positive)
# and are what stop the demo from posting a suspiciously perfect precision/AUC.
_BENIGN_TRICKY = [
    ("Action needed: confirm your delivery slot for order {n}",
     "Hi {name},\n\nPlease confirm your delivery slot for order {n} within 24 hours so we can ship "
     "on time. It only takes a moment.\n\nConfirm: https://bit.ly/{tok}\n\n{brand} Logistics\n"),
    ("Reminder: your subscription renews soon",
     "Hi {name},\n\nYour subscription renews soon. If you'd like to review or update your plan, you "
     "can do so any time.\n\nManage plan: https://tinyurl.com/{tok}\n\n{brand}\n"),
]

_LURES = [
    ("PayPal Security", "paypa1-security.com", "paypal", "secure-verify-desk.com"),
    ("Microsoft Account Team", "micros0ft-verify.com", "microsoft", "account-review-portal.co"),
    ("Netflix Billing", "netfl1x-billing.com", "netflix", "billing-update-center.net"),
    ("DHL Express", "dhl-parcel-fee.com", "dhl", "parcel-redelivery-fee.info"),
    ("HR Payroll", "hr-payroll-desk.com", "payroll", "employee-portal-update.co"),
]
_PHISH_SUBJECTS_STRONG = [
    "[Urgent] Your account has been limited - verify within 24 hours",
    "Action required: confirm your identity to avoid suspension",
    "Final notice: your package is on hold pending a small fee",
]
_PHISH_BODY_STRONG = (
    "Dear Customer,\n\nWe detected unusual activity on your account. Your access has been temporarily "
    "limited. You must verify your identity immediately or your account will be permanently suspended "
    "within 24 hours. Confirm your password now to restore access.\n\n{name} Team\n"
)
_PHISH_BODY_MEDIUM = (
    "Dear User,\n\nYour recent payment could not be processed. To keep your services active please "
    "update your billing details today.\n\n{name}\n"
)
# Subtle: polished, no urgency/credential keywords, one lure link, and (compromised-account style)
# auth that PASSES — so only soft signals fire. Many of these land near/below threshold.
_PHISH_BODY_SUBTLE = (
    "Dear Valued Customer,\n\nWe are reaching out to let you know that your recent statement is now "
    "available for review. In order to ensure uninterrupted access to your services, we kindly ask "
    "that you take a moment to review the details at your earliest convenience. Should you have any "
    "questions, our support team remains available to assist you throughout the process.\n\n"
    "Warm regards,\nThe Accounts Team\n"
)


def _rid(rnd: random.Random) -> str:
    return "".join(rnd.choice("0123456789ABCDEF") for _ in range(10))


def _wrap_html(body: str, extra: str = "") -> str:
    return "<html><body>" + "".join(f"<p>{p}</p>" for p in body.split("\n\n")) + extra + "</body></html>"


def _finish(m: EmailMessage, body: str, html_extra: str = "") -> bytes:
    m.set_content(body)
    m.add_alternative(_wrap_html(body, html_extra), subtype="html")
    return bytes(m)


def _benign(rnd: random.Random, i: int, mode: str) -> bytes:
    brand, dom = rnd.choice(_BENIGN)
    name = rnd.choice(_NAMES)
    n = f"{rnd.randint(10000, 99999)}"
    tok = _rid(rnd)[:6].lower()
    pool = {"easy": _BENIGN_EASY, "hard": _BENIGN_HARD, "tricky": _BENIGN_TRICKY}[mode]
    subj, body = rnd.choice(pool)
    subj, body = subj.format(n=n), body.format(name=name, dom=dom, n=n, brand=brand, tok=tok)
    ip = f"203.0.113.{rnd.randint(2, 250)}"
    m = EmailMessage()
    m["Return-Path"] = f"<mailer@{dom}>"
    m["Received"] = (f"from smtp.{dom} (smtp.{dom} [{ip}]) by mx1.recipient.example (Postfix) "
                     f"with ESMTPS id {_rid(rnd)} for <user@recipient.example>; Mon, 5 Jan 2026 09:1{i%10}:00 +0000")
    m["Authentication-Results"] = (f"mx1.recipient.example; spf=pass smtp.mailfrom={dom}; "
                                   f"dkim=pass header.d={dom}; dmarc=pass header.from={dom}")
    m["From"] = f"{brand} <mailer@{dom}>"
    m["To"] = "user@recipient.example"
    m["Subject"] = subj
    m["Message-ID"] = f"<{_rid(rnd)}@{dom}>"
    m["Date"] = f"Mon, 5 Jan 2026 09:1{i%10}:00 +0000"
    return _finish(m, body)


def _phish(rnd: random.Random, i: int, tier: str) -> bytes:
    name, spoof_dom, brand, evil = rnd.choice(_LURES)
    person = rnd.choice(_NAMES)
    m = EmailMessage()
    m["To"] = f"{person.lower()}@recipient.example"
    m["Message-ID"] = f"<{_rid(rnd)}@mailer.ru>"
    m["Date"] = f"Mon, 5 Jan 2026 03:2{i%10}:00 +0000"
    ip = f"45.146.{rnd.randint(1, 254)}.{rnd.randint(1, 254)}"

    if tier == "strong":
        m["Return-Path"] = f"<bounce@mailer-{rnd.randint(100,999)}.ru>"
        m["Received"] = (f"from unknown ({spoof_dom} [{ip}]) by mx1.recipient.example (Postfix) with ESMTP "
                         f"id {_rid(rnd)} for <{person.lower()}@recipient.example>; Mon, 5 Jan 2026 03:2{i%10}:00 +0000")
        m["Authentication-Results"] = (f"mx1.recipient.example; spf=fail smtp.mailfrom=mailer.ru; dkim=none; "
                                       f"dmarc=fail header.from={spoof_dom}")
        m["From"] = f'"{name}" <alerts@{spoof_dom}>'          # display-name brand spoof + lookalike
        m["Reply-To"] = f"recover@{evil}"
        m["Subject"] = rnd.choice(_PHISH_SUBJECTS_STRONG)
        body = _PHISH_BODY_STRONG.format(name=name)
        href = f"https://{brand}.com.{evil}/login"            # brand-in-subdomain + href/text mismatch
        return _finish(m, body, f'<p><a href="{href}">https://www.{brand}.com/verify</a></p>')

    if tier == "medium":
        m["Return-Path"] = f"<noreply@{spoof_dom}>"
        m["Received"] = (f"from smtp.{spoof_dom} ({spoof_dom} [{ip}]) by mx1.recipient.example (Postfix) with ESMTP "
                         f"id {_rid(rnd)} for <{person.lower()}@recipient.example>; Mon, 5 Jan 2026 03:2{i%10}:00 +0000")
        m["Authentication-Results"] = (f"mx1.recipient.example; spf=fail smtp.mailfrom={spoof_dom}; dkim=none; "
                                       f"dmarc=fail header.from={spoof_dom}")
        m["From"] = f"Billing <noreply@{spoof_dom}>"          # lookalike domain, but no brand display name
        m["Subject"] = "Please update your billing information"
        body = _PHISH_BODY_MEDIUM.format(name=name)
        return _finish(m, body, f'<p><a href="https://{evil}/billing">Update billing</a></p>')

    # subtle: compromised-account style — auth PASSES, no urgency/credential cues, one lure link.
    m["Return-Path"] = f"<billing@{evil}>"
    m["Received"] = (f"from smtp.{evil} (smtp.{evil} [{ip}]) by mx1.recipient.example (Postfix) with ESMTPS "
                     f"id {_rid(rnd)} for <{person.lower()}@recipient.example>; Mon, 5 Jan 2026 03:2{i%10}:00 +0000")
    m["Authentication-Results"] = (f"mx1.recipient.example; spf=pass smtp.mailfrom={evil}; dkim=pass header.d={evil}; "
                                   f"dmarc=pass header.from={evil}")
    m["From"] = f"Accounts Team <billing@{evil}>"
    m["Subject"] = "Your statement is available for review"
    body = _PHISH_BODY_SUBTLE
    return _finish(m, body, f'<p><a href="https://{evil}/statement">Review statement</a></p>')


def synthesize(out_dir: str | Path, n_each: int = 30, seed: int = 1337) -> Path:
    """Write ~``n_each`` benign + ``n_each`` phishing .eml plus labels.csv. Returns labels path.

    Benign ≈ 55% easy / 30% hard / 15% tricky; phishing ≈ 45% strong / 30% medium / 25% subtle.
    """
    rnd = random.Random(seed)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    rows = ["path,label"]
    for i in range(n_each):
        r = rnd.random()
        mode = "easy" if r < 0.55 else ("hard" if r < 0.85 else "tricky")
        p = out / f"benign_{i:03d}.eml"
        p.write_bytes(_benign(rnd, i, mode))
        rows.append(f"{p.name},0")
    for i in range(n_each):
        r = rnd.random()
        tier = "strong" if r < 0.45 else ("medium" if r < 0.75 else "subtle")
        p = out / f"phish_{i:03d}.eml"
        p.write_bytes(_phish(rnd, i, tier))
        rows.append(f"{p.name},1")
    labels = out / "labels.csv"
    labels.write_text("\n".join(rows) + "\n", encoding="utf-8")
    return labels
