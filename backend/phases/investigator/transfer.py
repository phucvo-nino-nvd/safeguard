from __future__ import annotations

from typing import Optional

from common.schema import CaseVerdict, EmailArtifact, TransactionFacts, TransferGate
from common.store.main import SessionStore
from common.vietqr import format_vietqr_line


def _case_vietqrs(store: SessionStore, session_id: str, atts: list[dict]) -> list[dict]:
    out: list[dict] = []
    for a in atts:
        raw = store.get_artifact_json(session_id, a["artifact_id"])
        if not raw:
            continue
        try:
            art = EmailArtifact.model_validate_json(raw)
        except Exception:  # noqa: BLE001
            continue
        for q in art.vietqr:
            item = dict(q)
            item["_source"] = a["artifact_id"]
            item["_quote"] = format_vietqr_line(q)
            out.append(item)
    return out


def _transfer_gate(
    verdict: CaseVerdict,
    finding_ids: list[str],
    facts: Optional[TransactionFacts],
    vietqrs: list[dict],
) -> Optional[TransferGate]:
    txn_triggers = {
        "TXN_DEPOSIT_BEFORE_INSPECTION",
        "TXN_HIGH_DEPOSIT_RATIO",
        "TXN_VIETQR_AMOUNT_MISMATCH",
        "TXN_VIETQR_ACCOUNT_MISMATCH",
        "TXN_OTP_REQUEST",
        "INTEL_MALICIOUS_BANK_ACCOUNT",
        "TXN_LODGING_PERSONAL_ACCOUNT",
        "TXN_LODGING_URGENT_DEPOSIT",
        "TXN_EVADES_VERIFICATION",
    }
    has_signal = (
        bool(vietqrs)
        or bool(facts and (facts.bank_account_number or facts.deposit or facts.deposit_vnd))
        or bool(txn_triggers & set(finding_ids))
    )
    if not has_signal:
        return None

    if verdict == CaseVerdict.HIGH_RISK or {"TXN_VIETQR_AMOUNT_MISMATCH", "INTEL_MALICIOUS_BANK_ACCOUNT"} & set(finding_ids):
        action = "stop"
        title = "DỪNG CHUYỂN TIỀN"
        detail = (
            "Phát hiện dấu hiệu rủi ro cao, tài khoản nhận nằm trong danh sách lừa đảo, hoặc sai lệch số tiền trên mã VietQR. "
            "Tuyệt đối không chuyển khoản, không đặt cọc và không gửi mã OTP."
        )
    elif verdict in (CaseVerdict.SUSPICIOUS, CaseVerdict.VERIFICATION_REQUIRED):
        action = "caution"
        title = "KHÔNG CHUYỂN TRƯỚC — CHỈ COD ĐỒNG KIỂM HOẶC GẶP TRỰC TIẾP"
        detail = (
            "Chưa đủ cơ sở an toàn để chuyển tiền trước. Hãy hẹn gặp trực tiếp kiểm tra hàng "
            "hoặc yêu cầu giao hàng COD cho phép đồng kiểm trước khi thanh toán."
        )
    else:
        action = "verify_and_cap"
        title = "CHỈ CHUYỂN KHI ĐÃ XÁC MINH ĐỦ THÔNG TIN"
        detail = (
            "Đối chiếu kỹ tên chủ tài khoản, số tiền và kiểm tra tình trạng máy thực tế "
            "trước khi xác nhận thanh toán."
        )

    bank_name = (
        (facts.bank_name.value if facts and facts.bank_name else None)
        or next((q.get("bank_name") for q in vietqrs if q.get("bank_name")), None)
    )
    account_number = (
        (facts.bank_account_number.value if facts and facts.bank_account_number else None)
        or next((q.get("account_number") for q in vietqrs if q.get("account_number")), None)
    )
    account_holder = (
        (facts.account_holder.value if facts and facts.account_holder else None)
        or next((q.get("receiver_name") for q in vietqrs if q.get("receiver_name")), None)
    )
    amount_vnd = (facts.deposit_vnd or facts.asking_price_vnd) if facts else None
    qr_amount_vnd = next((q.get("amount_vnd") for q in vietqrs if q.get("amount_vnd") is not None), None)
    purpose = next((q.get("purpose") for q in vietqrs if q.get("purpose")), None)

    return TransferGate(
        action=action,
        title=title,
        detail=detail,
        bank_name=bank_name,
        account_number=account_number,
        account_holder=account_holder,
        amount_vnd=amount_vnd,
        qr_amount_vnd=qr_amount_vnd,
        purpose=purpose,
    )


def transfer_gate(store: SessionStore, session_id: str, verdict: CaseVerdict,
                  finding_ids: list[str]) -> Optional[TransferGate]:
    versions = store.get_facts(session_id)
    facts = TransactionFacts.model_validate(versions[-1]["facts"]) if versions else None
    vietqrs = _case_vietqrs(store, session_id, store.get_attachments(session_id))
    return _transfer_gate(verdict, finding_ids, facts, vietqrs)
