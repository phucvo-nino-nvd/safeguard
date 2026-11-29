# Kịch bản Video Demo Sản phẩm (2 phút 50 giây / 170s ≤ 3:00)

- **Sản phẩm:** **SafeGuard v2** — Lá chắn AI & Cổng quyết định trước khi chuyển tiền (`Pre-Transfer Risk Gate`)
- **Đội thi:** **`TD26-XECURM`** — **MoMo Techday 2026 (MoMo Tech Contest)** · Chung kết `11/12/2026`
- **Live Demo URL:** `https://safeguard-foru.vercel.app/`
- **Tài khoản Giám khảo:** Username `random` / Password `370206`
- **Tổng thời lượng:** **02:50 (170 giây)** — Quay trực tiếp trên giao diện sản phẩm chạy thật (không mockup/animation giả lập).

---

## Bảng Storyboard & Lời thoại Chi tiết

| Timecode | Màn hình / Thao tác thực tế trên UI | Lời thoại tiếng Việt (tự nhiên, nhấn mạnh WOW 10s đầu) |
| :--- | :--- | :--- |
| **00:00 – 00:15** *(15s)* | Mở trình duyệt tại `https://safeguard-foru.vercel.app/`, đăng nhập tài khoản `random` / `370206`. Tại trang chủ `/`, rê chuột vào khu vực **"Thử nhanh kịch bản thực tế"** & các ô nạp đa phương tiện (Text, URL, Ảnh chat, Ảnh sản phẩm, Ảnh VietQR, Ghi âm/Mic). | *"Mỗi năm hàng nghìn nạn nhân mất tiền chỉ vì 60 giây mất bình tĩnh trước nút Chuyển tiền. Đây là **SafeGuard v2** của đội **TD26-XECURM** — lá chắn AI kiểm chứng đa phương thức trước khi chuyển khoản. Không hứa hẹn 'an toàn ảo', hệ thống dùng code toán học chấm điểm và bắt AI phải trích dẫn nguyên văn từng bằng chứng."* |
| **00:15 – 00:55** *(40s)* | Trên `/`, click 1-chạm nạp **Demo 1 (`thinkpad_trap`: Bẫy cọc ThinkPad T14 + VietQR lệch tiền)**. Chuyển sang `/case/[id]`. Cuộn qua **Pipeline Flow Graph** trực quan, dừng lại ở `VerdictCard` hiện điểm **`90.0` (`HIGH_RISK`)** và Banner đỏ **`STOP — DỪNG CHUYỂN TIỀN`**. Mở phần giải mã **VietQR EMVCo** & ảnh OCR khoanh vùng tô sáng lời thúc cọc. | *"Hãy xem kịch bản thực tế đầu tiên: một tin rao bán ThinkPad T14 chỉ 5 triệu 2 trên nhóm Facebook mới lập 12 ngày, đòi cọc 1 triệu qua Techcombank. Ngay lập tức, **Flow Graph** chạy qua từng tầng kiểm chứng: bộ giải mã **VietQR EMVCo offline** phát hiện mã QR người bán gửi thực chất nhúng sẵn **5 triệu đồng** — lệch hoàn toàn với lời rao 1 triệu! Kết hợp định giá thị trường và phân tích 6 chiến thuật tâm lý được tô sáng ngay trên ảnh chụp OCR, cổng **Pre-Transfer Gate** lập tức giương cờ **`STOP — DỪNG CHUYỂN TIỀN`** ở mức rủi ro **90/100**."* |
| **00:55 – 01:35** *(40s)* | Quay lại `/`, bấm nạp **Demo 3 (`legit_shop`: Cửa hàng uy tín Minh Quân Laptop)**. Vào `/case/[id]`, chỉ rõ kết quả **`14.1` (`VERIFICATION_REQUIRED`)** — không báo oan `HIGH_RISK`. Click nút **1-click Copy** trên thẻ **Điệp viên hỏi ngược (Active Copilot)** và cuộn xem **Checklist test ThinkPad** chi tiết & khung chat đa lượt. | *"Nhưng công cụ chống lừa đảo giỏi không được phép báo oan cho người bán đàng hoàng. Với kịch bản **Cửa hàng uy tín Minh Quân Laptop** cho test tại chỗ và quay video serial đáy máy, SafeGuard v2 không giương cờ đỏ, mà trả về **`14.1` — Cần kiểm chứng thêm**, tuyệt đối không dùng nhãn 'an toàn tuyệt đối'. Chỉ với **1-click Copy** trên thẻ **Điệp viên hỏi ngược**, người mua có ngay câu hỏi xác nhận điều khoản hoàn cọc cùng **Checklist test ThinkPad** từng bước."* |
| **01:35 – 02:10** *(35s)* | Bấm nút nổi góc trên phải **"Đang bị gọi hối cọc!"** (`CallShieldDrawer` 0ms offline) để hiện 3 câu hỏi kiểm chứng & 3 câu thoái thác cúp máy trong 10 giây; nhắc nhanh **Demo 2 (`hotel_call`)** kèm file audio `.wav`. Sau đó bấm **"Mở bản tĩnh để in hoặc lưu"** để mở `/assess/{id}/report` (Hồ sơ định danh + **Quy trình 15 phút vàng nếu đã lỡ chuyển tiền**). | *"Nếu kẻ gian đang gọi điện trực tiếp hối bạn chuyển tiền như ở **Demo 2 giả mạo resort** kèm file ghi âm hối cọc trong 10 phút, nút nổi **'Đang bị gọi hối cọc!'** mở ra tức thì **0ms không cần mạng**: bạn có sẵn 3 câu hỏi lật tẩy và 3 câu thoái thác cúp máy trong 10 giây. Và nếu chẳng may người dùng đã lỡ chuyển tiền, trang báo cáo tĩnh an toàn tại `/assess/{id}/report` kích hoạt ngay **Quy trình 15 phút vàng** kèm hồ sơ xuất PDF để liên hệ ngân hàng phong tỏa kịp thời."* |
| **02:10 – 02:35** *(25s)* | Chuyển sang trang `/privacy` (chỉ nhanh các công tắc tắt/bật Mạng, Web Search, Cloud OCR, Local Vision, SQLite) và trang `/settings` bấm chuyển sang **"Chế độ Local 100%"** hiển thị model Ollama local **`qwen3.5:4b`** đã tự động nhận diện. | *"Về quyền riêng tư, người dùng kiểm soát từng công tắc kết nối tại `/privacy`. Chỉ với một cú bấm sang **Chế độ Local 100%** tại `/settings`, toàn bộ hệ thống chạy hoàn toàn ngoại tuyến trên máy cá nhân với **Ollama `qwen3.5:4b`** và **Local OCR**, bảo mật tuyệt đối tin nhắn và dữ liệu tài khoản."* |
| **02:35 – 02:50** *(15s)* | Quay lại màn hình `VerdictCard` (`STOP / CAUTION / VERIFY_AND_CAP`) hoặc slide kiến trúc tích hợp MoMo, kết thúc rõ ràng với URL & thông tin đội thi. | *"Với kiến trúc gọn nhẹ và chuẩn VietQR EMVCo sẵn sàng, SafeGuard v2 có thể tích hợp trực tiếp làm lớp **Pre-Transfer Risk Gate** trên luồng chuyển tiền P2P, quét QR và Mini-App của MoMo. Trải nghiệm ngay tại `https://safeguard-foru.vercel.app/`. Cảm ơn Ban Giám khảo MoMo Techday 2026!"* |

---

## Checklist Kỹ thuật Quay & Nộp Video (1080p MP4 + Google Drive)

- [ ] **Độ phân giải & Khung hình:** Quay màn hình chuẩn **1920x1080 (Full HD), 30fps hoặc 60fps**, định dạng xuất **`.mp4` (H.264 / AAC)**.
- [ ] **Công cụ khuyến nghị:** **OBS Studio** (quay màn hình + thu mic sạch, bật Noise Suppression) và cắt ghép nhanh bằng **Clipchamp** hoặc **CapCut** (nếu cần ghép zoom nhẹ vào vùng Banner `STOP` / VietQR lệch tiền).
- [ ] **Chuẩn bị trước khi bấm Record:**
  - Đăng nhập sẵn hoặc kiểm tra kết nối mượt tới `https://safeguard-foru.vercel.app/` (hoặc bật sẵn Ollama `qwen3.5:4b` nếu quay trực tiếp cảnh `/settings` Local 100%).
  - Đóng các tab/thông báo Windows gây xao nhãng (bật Do Not Disturb).
  - Kiểm tra tổng thời lượng file xuất cuối cùng **≤ 03:00 (khuyến nghị 02:45 – 02:55)**.
- [ ] **Nộp file lên Google Drive:**
  - Đặt tên file rõ ràng theo quy chuẩn: `TD26-XECURM_SafeGuard_v2_DemoVideo.mp4`.
  - Tải lên Google Drive và bật quyền chia sẻ **"Anyone with the link — Viewer"** (Công khai cho bất kỳ ai có liên kết đều xem/tải được để Ban Giám khảo mở ngay không bị chặn quyền).
