# Lược đồ quan hệ (SQLite)

File DB: `backend/store/data/sessions.sqlite` (`assistant.db_path`). Ảnh/âm thanh gốc nằm ngoài DB, trong `backend/store/data/sessions_media/`, và được trỏ tới qua `attachments.bytes_ref`.

DDL nằm ở `backend/common/store/schema.py`, migration ở `_ensure_schema` (`backend/common/store/main.py`). Bảng `api_cache` được tạo trong `backend/common/runtime.py`.

## Sơ đồ

```mermaid
erDiagram
    sessions ||--o{ messages     : "session_id"
    sessions ||--o{ attachments  : "session_id"
    sessions ||--o{ facts        : "session_id"
    sessions ||--o| explorations : "session_id (PK)"
    sessions ||--o| assessments  : "session_id (PK)"

    sessions {
        TEXT    id PK
        TEXT    title
        TEXT    created
        TEXT    updated
        INTEGER titled
        TEXT    user_id
    }
    messages {
        INTEGER id PK
        TEXT    session_id FK
        TEXT    role
        TEXT    content
        TEXT    tool_calls
        TEXT    tool_name
        TEXT    created
    }
    attachments {
        TEXT    id PK
        TEXT    session_id FK
        TEXT    artifact_id
        TEXT    filename
        TEXT    kind
        TEXT    bytes_ref
        TEXT    created
        TEXT    text
        TEXT    artifact
        TEXT    result
        INTEGER result_v
    }
    facts {
        INTEGER id PK
        TEXT    session_id FK
        TEXT    facts
        TEXT    created
    }
    explorations {
        TEXT session_id PK
        TEXT based_on
        TEXT data
        TEXT created
    }
    assessments {
        TEXT session_id PK
        TEXT stamp
        TEXT data
    }
    api_cache {
        TEXT namespace PK
        TEXT cache_key PK
        TEXT value
        REAL created
        REAL expires_at
    }
```

`api_cache` không nối với bảng nào. Đây là cache của các lần gọi API ngoài (tra link, DNS/RDAP, giá thị trường…), dùng chung cho mọi phiên.

## Từng bảng

### sessions — một cuộc trò chuyện / một vụ việc
| Cột | Kiểu | Ý nghĩa |
|---|---|---|
| `id` | TEXT PK | 16 ký tự hex đầu của uuid4 |
| `title` | TEXT | Tiêu đề, mặc định "New session" |
| `created`, `updated` | TEXT NOT NULL | Thời điểm ISO; `updated` được cập nhật mỗi khi có tin nhắn hoặc file thay đổi |
| `titled` | INTEGER 0/1 | Đã có tiêu đề thật chưa; nếu chưa, tin nhắn đầu của user sẽ được dùng làm tiêu đề |
| `user_id` | TEXT NULL | Chủ phiên; mọi truy vấn đều lọc theo `CURRENT_USER` |

### messages — lịch sử chat (1-n)
| Cột | Ý nghĩa |
|---|---|
| `id` | INTEGER AUTOINCREMENT, cũng là thứ tự tin nhắn |
| `role` | `user` / `assistant` / `tool` |
| `content` | Nội dung văn bản |
| `tool_calls` | JSON danh sách lời gọi tool của assistant |
| `tool_name` | Tên tool khi `role = tool` |

### attachments — mỗi file / ảnh / đoạn dán là một artifact (1-n)
| Cột | Ý nghĩa |
|---|---|
| `id` | PK của dòng |
| `artifact_id` | Id của `EmailArtifact` (các bảng khác và risk_detection dùng id này) |
| `filename`, `kind` | Tên file và loại (ảnh, audio, text…) |
| `bytes_ref` | Đường dẫn tới byte gốc trong `sessions_media/`; file chỉ bị xóa khi không còn dòng nào trỏ tới |
| `text` | Văn bản bằng chứng do extractor đọc ra (có gắn nhãn `[left]`/`[right]`) |
| `artifact` | JSON đầy đủ của `EmailArtifact` (urls, phones, OCR, vietqr…) |
| `result` | JSON `AnalysisResult` của risk_detection (findings, iocs, analyzer_status) |
| `result_v` | `RESULT_VERSION` (hiện là 9) lúc ghi `result`; khác version thì `result` bị bỏ qua và được tính lại |

### facts — dữ kiện trích xuất, chỉ ghi thêm (1-n)
Mỗi lần extract tạo một dòng mới, coi như một phiên bản. Bản mới nhất là dòng có `MAX(id)`. Cột `facts` chứa JSON các dữ kiện có cấu trúc.

### explorations — kết quả explore (1-1)
| Cột | Ý nghĩa |
|---|---|
| `based_on` | `v{PROBE_VERSION}:` cộng danh sách `artifact_id` đã sắp xếp; danh sách file đổi thì phải explore lại |
| `data` | JSON danh sách node tìm được |

### assessments — kết luận của agent, dùng làm cache (1-1)
| Cột | Ý nghĩa |
|---|---|
| `stamp` | `inputs_stamp`: sha256 của `RESULT_VERSION\|salt`, các dòng attachments (`id, text, artifact, result, result_v`), `COUNT/MAX(id)` của facts và `based_on, data` của explorations |
| `data` | JSON `CaseAssessment` (verdict, reasons, …) |

Khi đọc, nếu `stamp` không khớp với input hiện tại thì kết luận được coi là cũ và agent chạy lại. Lần điều tra thất bại không được ghi vào bảng này.

## Ràng buộc và chỉ mục

- Không khai báo `FOREIGN KEY`. Quan hệ được giữ trong code: `delete_session` lần lượt xóa `messages`, `attachments`, `facts`, `explorations`, `assessments` rồi `sessions`, sau đó dọn các file media không còn ai trỏ tới.
- `prune_old_sessions` chỉ giữ 150 phiên mới nhất của mỗi user.
- Chỉ mục:
  - `idx_msg_session` (messages.session_id)
  - `idx_att_session` (attachments.session_id)
  - `idx_att_session_art` (attachments.session_id, artifact_id)
  - `idx_att_bytes_ref` (attachments.bytes_ref)
  - `idx_facts_session` (facts.session_id)
  - `idx_sess_updated` (sessions.updated)
  - `idx_sess_user` (sessions.user_id, updated)

## Migration khi mở DB cũ

- Thêm các cột còn thiếu: `attachments.text/artifact/result/result_v`, `sessions.titled/user_id`.
- Xóa các cột cũ nếu còn: `attachments.sha256`, `facts.based_on`, `facts.model`.
