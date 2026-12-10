# SafeGuard v2 — Lá chắn AI Phòng chống Lừa đảo Chuyển khoản Trước Bước Thanh toán

[![License](https://img.shields.io/badge/License-Apache--2.0-22d3ee?style=flat-square)](LICENSE)

> **SafeGuard v2** là trợ lý điều tra và cổng phòng vệ trước khi chuyển tiền (**Pre-Transfer Risk Gate**) giúp người dùng cá nhân tự bảo vệ mình trong **60 giây quyết định** trước các bẫy cọc, lừa đảo đặt phòng, giả danh cuộc gọi hối chuyển khoản và thao túng tâm lý qua VietQR, ảnh chụp chat, tin rao bán và file ghi âm.

---

## 1. Bài toán & Triết lý Kiến trúc: *"Code chấm điểm — AI kiểm chứng"*

Các hình thức lừa đảo chuyển khoản hiện đại (bẫy cọc hàng giá rẻ, giả mạo resort/khách sạn, giả danh shipper/cơ quan chức năng) hoạt động theo cơ chế **"cướp trong sự đồng thuận"**: kẻ gian dùng áp lực thời gian và cô lập kênh giao dịch để đẩy nạn nhân tự tay bấm chuyển tiền trước khi kịp kiểm chứng.

SafeGuard v2 giải quyết triệt để vấn đề **AI ảo giác (hallucination)** và **báo oan (false positive)** bằng 3 nguyên tắc thiết kế cứng:

1. **Code chấm điểm định lượng (Noisy-OR `0–100`) — AI trích xuất có kiểm chứng trích dẫn:**
   - Mô hình ngôn ngữ (LLM/VLM) **không** tự ý phán điểm rủi ro cảm tính.
   - Mọi `ManipulationCue` thuộc **6 chiến thuật thao túng tâm lý** (`artificial_scarcity`, `time_pressure`, `channel_isolation`, `authority_spoof`, `unverified_upfront`, `cross_evidence_contradiction`) do AI trích xuất đều phải vượt qua bộ kiểm chứng nguyên văn (**grounding verification**) trên văn bản gốc và tự động loại bỏ lời nói của chính người mua (`[right]`).
   - Bộ máy tính điểm toán học **Noisy-OR (`0–100`)** tổng hợp tín hiệu từ các detector deterministic và các cue đã được xác thực để ra 1 trong 4 mức kết luận:
     - `HIGH_RISK` (Rủi ro cao — Banner `STOP — DỪNG CHUYỂN TIỀN`)
     - `SUSPICIOUS` (Đáng ngờ — Banner `CAUTION`)
     - `VERIFICATION_REQUIRED` (Cần kiểm chứng thêm — Banner `VERIFY_AND_CAP`)
     - `LOW_RISK` (Rủi ro thấp — vẫn khuyến nghị kiểm chứng đối chiếu)
2. **Tuyệt đối không có nhãn "An toàn tuyệt đối":** Ngay cả khi điểm rủi ro thấp (ví dụ cửa hàng uy tín), hệ thống không bao giờ khẳng định "An toàn 100%" mà luôn cung cấp checklist kiểm tra thực tế để người dùng không chủ quan.
3. **Bảo vệ quyền riêng tư theo thiết kế (Privacy-by-Design):** Tích hợp bộ che giấu dữ liệu nhạy cảm **PII Masker** (`backend/common/masking.py`), và nút **Tìm kiếm web** (🌐 trong ô chat, giống ChatGPT/Claude) quyết định trợ lý có được tra cứu bên ngoài hay không.

---

## 2. Kiến trúc Hệ thống End-to-End

```mermaid
flowchart TD
    A["1. Đa phương thức đầu vào (Text, URL, Ảnh chat/Group FB, Ảnh sản phẩm, Ảnh VietQR, Audio/Mic)"] --> B["2. Intake & Tiền xử lý (OpenCV, VietQR EMVCo TLV, Audio STT <=15MB, PII Masker)"]
    B --> C1["OCR: Datalab Cloud / RapidOCR / Tesseract"]
    B --> C2["Detectors: VietQR ~45 BIN, Market Price DuckDuckGo, Vision Inspect VLM"]
    B --> C3["Lookups: Threat Intel 2 tầng SQLite + Web Search, Channel Profile FB"]
    C1 --> D["3. Grounded AI Extractor (6 chiến thuật Social Engineering + Lọc [right] + Grounding)"]
    C2 --> D
    C3 --> D
    D --> E["4. Noisy-OR Assessor (0-100) -> HIGH_RISK / SUSPICIOUS / VERIFICATION_REQUIRED / LOW_RISK"]
    E --> F1["Pre-Transfer Gate: STOP / CAUTION / VERIFY_AND_CAP"]
    E --> F3["Call-Shield 0ms Offline & Hồ sơ 15 phút vàng (/assess/{id}/report)"]
```

---

## 3. 7 Năng lực Cốt lõi & Tuyến Giao diện Thực tế

### 7 Năng lực Cốt lõi (`backend/`)
1. **Nạp & Giải mã Đa phương thức:** Nhận đồng thời văn bản hội thoại, URL, ảnh chụp chat/tin đăng, ảnh sản phẩm (tag `"Sản phẩm"`), ảnh VietQR và file ghi âm/thu âm trực tiếp (`.mp3`, `.wav`, `.m4a`, `.ogg`, `.webm` `<= 15MB` tại `backend/roles/extractor/audio.py`).
2. **VietQR EMVCo TLV Offline Decoder (`backend/common/vietqr.py`):** Giải mã chuẩn QR thanh toán Việt Nam mà **không cần mạng**, hỗ trợ **~45 BIN ngân hàng & ví điện tử** (Vietcombank, Techcombank, MB Bank, BIDV, ACB, TPBank, VPBank, MoMo, ZaloPay...), tự động phát hiện **lệch số tiền nhúng trong QR so với lời rao/thỏa thuận**.
3. **OpenCV + OCR đa tầng & AI Vision Inspect (`vision_inspect.py`):** Tiền xử lý ảnh OpenCV, đọc chữ qua Datalab Cloud OCR hoặc fallback Local (`rapidocr-onnxruntime`, `pytesseract`); soi ngoại trang sản phẩm và phát hiện thiếu góc chụp quan trọng (ví dụ tem đáy máy/serial).
4. **Định giá Thị trường Tự động (`market_price.py`):** Tra cứu giá tham chiếu qua DuckDuckGo có bộ lọc loại bỏ phụ kiện/linh kiện rác để phát hiện bẫy giá rẻ bất thường.
5. **Threat Intel 2 tầng & Thẩm định Kênh (`threat_intel`, `channel_profile`):** Đối chiếu STK/SĐT/URL/domain trên SQLite local + Web Search; thẩm định độ tin cậy của Group/Profile Facebook qua ảnh chụp (ngày lập nhóm, lịch sử tương tác).
6. **Phân tích 6 Chiến thuật Thao túng Tâm lý có Grounding:** Tự động bóc tách lời dụ dỗ có bằng chứng trích dẫn nguyên văn và tô sáng trực tiếp trên vùng OCR.
7. **Phòng vệ Chủ động (Pre-Transfer Gate + Active Copilot + Call-Shield + 15 Phút Vàng):** Chặn chuyển tiền bằng cảnh báo hành động, cung cấp câu hỏi gài bẫy ngược 1-click copy, lá chắn cuộc gọi hối cọc 0ms offline, và quy trình ứng cứu khẩn cấp khi đã lỡ chuyển tiền.

### Các Tuyến Giao diện Thực tế (`frontend/app/(common)/`)

| Route / Thành phần | Chức năng trên Giao diện |
| :--- | :--- |
| **`/`** | Trang chủ: tạo vụ mới & nạp đa phương tiện (Text, URL, Ảnh chụp chat, Ảnh sản phẩm, Ảnh VietQR, Ghi âm/Mic). |
| **`/case/[id]`** | Giao diện điều tra vụ việc: **Pipeline Flow Graph** trực quan (`frontend/features/pipeline/graph.ts`), `VerdictCard` kèm Banner **Cổng quyết định trước khi chuyển tiền (`STOP` / `CAUTION` / `VERIFY_AND_CAP`)**, Bằng chứng OCR khoanh vùng tô sáng lời đáng ngờ + Transcript audio, Khung chat trợ lý đa lượt có trích dẫn bằng chứng. |
| **Floating Top-right Button** | Nút nổi **"Đang bị gọi hối cọc!"** trên mọi trang (`CallShieldDrawer` chạy **0ms offline**): 3 câu hỏi kiểm chứng đọc ngay khi nghe máy + 3 câu thoái thác cúp máy trong 10 giây + CTA ghi âm. |
| **`/assess/{id}/report`** | Truy cập qua nút **"Mở bản tĩnh để in hoặc lưu"**: Báo cáo tĩnh HTML an toàn (CSP `default-src 'none'`), Hồ sơ định danh giao dịch, **Quy trình 15 phút vàng nếu đã lỡ chuyển tiền** (hỗ trợ lưu PDF `Ctrl+P`), Tìm kiếm vụ (`Ctrl+K`) & Xuất báo cáo Markdown/JSON. |
| **`/privacy`** | Công tắc: Tìm kiếm web (tìm/đọc trang, tra link, STK, giá, địa điểm, ảnh trùng), Cloud OCR (Datalab), Ghi nhớ hội thoại (SQLite). |
| **`/settings`** | Chọn nhà cung cấp LLM (OpenRouter/OpenAI), mô hình chính và mô hình vision. |

---

## 4. Hướng dẫn Cài đặt & Chạy

### Lưu ý quan trọng về Dependencies
- **File `requirements.txt` ở thư mục gốc** được giữ gọn nhẹ để build Cloud trên **Railway**.
- **File `backend/requirements-local.txt`** bổ sung các thư viện Local OCR (`rapidocr-onnxruntime`, `pytesseract`, `pillow`) để đọc chữ trên máy khi không dùng Datalab.

### A. Chạy trên Windows (PowerShell)

```powershell
# 1. Cài đặt Backend (từ thư mục gốc của repo)
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# (Tùy chọn — OCR trên máy khi không dùng Datalab)
pip install -r backend\requirements-local.txt

# 2. Cấu hình biến môi trường: tạo backend\.env từ backend\.env.example (cần OPENROUTER_API_KEY hoặc OPENAI_API_KEY)
cd backend
uvicorn api.router:app --reload --port 8765

# 3. Cài đặt & chạy Frontend (ở terminal PowerShell mới, tại thư mục gốc)
cd frontend
npm install
npm run dev
```

### B. Chạy trên macOS / Linux (Bash)

```bash
# 1. Cài đặt Backend (từ thư mục gốc của repo)
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# (Tùy chọn — OCR trên máy khi không dùng Datalab)
pip install -r backend/requirements-local.txt

cd backend
uvicorn api.router:app --reload --port 8765

# 2. Cài đặt & chạy Frontend (terminal mới, tại thư mục gốc)
cd frontend
npm install
npm run dev
```

---

## 5. Kiến trúc Triển khai Production & Kiểm thử

### Triển khai Vercel + Railway
- **Frontend (`Next.js 14.2`, `React 18.3`, `TypeScript 5.6`):** Triển khai trên **Vercel** (`https://safeguard-foru.vercel.app/`), sử dụng CSS Modules và font chữ self-hosted tại `public/fonts/` để đảm bảo tải nhanh và ổn định.
- **Backend (`FastAPI` + `uvicorn` + `sqlite3`):** Triển khai trên **Railway** sử dụng `requirements.txt` ở thư mục gốc.

### Baseline Chất lượng & Kiểm thử
- **Backend (`pytest`):** **325+ automated tests** kiểm chứng các detector, VietQR decoder, grounding checker, Noisy-OR scoring và API endpoints.
- **Frontend (`node --test`, TypeScript & Build):** **20 frontend unit tests** (`node --test`) + kiểm tra kiểu tĩnh `tsc --noEmit` + `next build`.
- **Evaluation Harness (`backend/eval/`):** `cases.jsonl` (các ca scam/legit), `benchmark.py` (chạy SafeGuard và Codex, ghi `results.jsonl`), `metrics.py` (AUC, recall, FPR, precision, F1):
  ```bash
  cd backend
  python eval/benchmark.py --systems safeguard,codex --split test
  python eval/metrics.py test
  ```

---

## 6. Nguồn mở & Công nghệ

### 1. Giấy phép & Kế thừa Nguồn mở
- **Giấy phép dự án:** Phát hành theo **Apache License 2.0** ([`LICENSE`](LICENSE)).
- **Kế thừa & Tham khảo:** Kế thừa kiến trúc nền tảng phân tích từ dự án mã nguồn mở **Scop3** và tham khảo bộ tri thức/nhận diện lừa đảo tiếng Việt từ **ScamSach** (**MIT License**).

### 2. Công nghệ & Thư viện Sử dụng
- **Backend:** `FastAPI`, `uvicorn`, `pydantic`, `requests`, `pyyaml`, `python-multipart`, `python-dotenv`, `opencv-python-headless`, `dnspython`, `tldextract`, `datalab-python-sdk`, `sqlite3`; Optional Local OCR (`rapidocr-onnxruntime`, `pytesseract`, `pillow`).
- **Frontend:** `Next.js 14.2`, `React 18.3`, `TypeScript 5.6`, CSS Modules, self-hosted fonts (`public/fonts/`).

### 3. Public Threat Feeds (`backend/common/threat_feeds.py`)
- **Threat Feeds công khai:** `OpenPhish`, `Phishing.Database`, `Phishunt`, `PhishStats`, `ChongLuaDao-Phishing-Blocklist`, `Tranco Top-1M`, và đặc tả chuẩn **VietQR EMVCo / NAPAS247**.
