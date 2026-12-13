# Lược đồ SQLite của SafeGuard

Mặc định, backend lưu ba tệp SQLite trong `backend/common/store/data/`. Các đường dẫn được cấu hình trong [config.py](../backend/common/config.py) và [config.yaml](../backend/common/config.yaml).

| Tệp | Cấu hình | Dữ liệu |
|---|---|---|
| `sessions.sqlite` | `assistant.db_path` | Hội thoại, bằng chứng, kết quả phân tích và cache dùng chung |
| `threat_intel.sqlite` | `threat_intel.db_path` | Danh sách chỉ dấu từ các nguồn bên ngoài và báo cáo cộng đồng |
| `agent_memory.sqlite` | `assistant.agent_memory_path` | Trạng thái điều tra của LangGraph theo phiên |

**Phạm vi xóa phiên.** `delete_session` xóa dữ liệu của phiên trong `sessions.sqlite` và dọn ảnh không còn được tham chiếu. Cache dùng chung, chỉ dấu và trạng thái LangGraph vẫn có thể còn sau khi xóa phiên.

## sessions.sqlite

[SessionStore](../backend/common/store/main.py) tạo và nâng cấp sáu bảng theo phiên. [\_ApiCache](../backend/common/runtime.py) tạo bảng `api_cache` khi mở cache trên đĩa. Các đường nối trong sơ đồ thể hiện quan hệ do ứng dụng quản lý. SQLite không khai báo khóa ngoại cho các bảng này.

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
        TEXT    session_id
        TEXT    role
        TEXT    content
        TEXT    tool_calls
        TEXT    tool_name
        TEXT    created
    }
    attachments {
        TEXT    id PK
        TEXT    session_id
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
        TEXT    session_id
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

### sessions — một cuộc trò chuyện / một vụ việc
| Cột | Kiểu | Ý nghĩa |
|---|---|---|
| `id` | TEXT PK | Mã phiên được truyền vào hoặc 16 ký tự hex đầu của UUID4 |
| `title` | TEXT | Tiêu đề, mặc định "New session" |
| `created`, `updated` | TEXT NOT NULL | Thời điểm tạo và cập nhật theo UTC, định dạng ISO 8601 |
| `titled` | INTEGER 0/1 | Khi bằng 1, `auto_title` không ghi đè tiêu đề. Khi tiêu đề trống hoặc là `New session`, tin nhắn đầu của người dùng có thể làm tiêu đề tạm |
| `user_id` | TEXT NULL | Giá trị `CURRENT_USER` khi tạo phiên |

[Middleware xác thực](../backend/api/router.py) đặt `CURRENT_USER` theo từng yêu cầu. Khi có người dùng đăng nhập, middleware kiểm tra chủ phiên cho các đường dẫn khớp `_OWNED_PATH`. Các API nhận mã phiên trong nội dung yêu cầu kiểm tra bằng `get_session`.

`list_sessions`, `get_session` và `get_result` lọc theo chủ phiên khi `CURRENT_USER` có giá trị. Khi giá trị này là `None`, ba hàm bỏ qua bộ lọc chủ phiên. Nhiều hàm như `get_messages` và `delete_session` chỉ nhận mã phiên, nên nơi gọi phải kiểm tra quyền trước.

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
| `bytes_ref` | [Luồng thêm bằng chứng](../backend/phases/extractor/api.py) lưu ảnh gốc tại `backend/common/store/data/sessions_media/<artifact_id>.img`. Với audio, hệ thống lưu bản chép lời và để `bytes_ref` là `NULL` |
| `text` | Văn bản bằng chứng do extractor đọc ra (có gắn nhãn `[left]`/`[right]`) |
| `artifact` | JSON đầy đủ của `EmailArtifact` (urls, phones, OCR, vietqr…) |
| `result` | JSON `AnalysisResult` của các công cụ kiểm tra (findings, iocs, analyzer_status, local_only) |
| `result_v` | Phiên bản [`RESULT_VERSION`](../backend/common/store/main.py) lúc ghi `result`. Khi phiên bản đổi, hệ thống bỏ qua kết quả cũ khi đọc |

### facts — dữ kiện trích xuất, chỉ ghi thêm (1-n)
Mỗi lần `add_facts` ghi một phiên bản JSON mới của `TransactionFacts`. Extractor ghi các dữ kiện và tín hiệu lừa đảo vào cùng phiên bản. Bản mới nhất có `MAX(id)` trong phiên.

`customer_phones` lưu số của khách hàng kèm trích dẫn và mã bằng chứng. Bản cũ thiếu trường này được đọc như danh sách rỗng. Khi đánh giá hội thoại, hệ thống đối chiếu danh sách số cần tra với các số trong `result.iocs` trước khi dùng lại kết quả. `artifact` vẫn giữ nguyên các số đã trích xuất.

### explorations — kết quả explore (1-1)
| Cột | Ý nghĩa |
|---|---|
| `based_on` | Tiền tố `v{PROBE_VERSION}:` và danh sách `artifact_id` đã sắp xếp, phân cách bằng dấu phẩy. Giá trị đổi khi phiên bản hoặc danh sách bằng chứng đổi |
| `data` | JSON danh sách node tìm được |

### assessments — kết luận của agent, dùng làm cache (1-1)
| Cột | Ý nghĩa |
|---|---|
| `stamp` | `inputs_stamp` tính SHA-256 từ `RESULT_VERSION`, tiền tố `investigator-v2:` và cấu hình JSON, các dòng `attachments` (`id, text, artifact, result, result_v`), `COUNT(*)` và `MAX(id)` của `facts` cùng `based_on, data` của `explorations` trong phiên |
| `data` | JSON `CaseAssessment` (verdict, reasons, …) |

Khi đọc, nếu `stamp` không khớp với input hiện tại thì kết luận được coi là cũ và agent chạy lại. Lần điều tra thất bại không được ghi vào bảng này.

### api_cache — kết quả dùng chung giữa các phiên và người dùng

Khóa chính gồm `(namespace, cache_key)`. Cột `value` chứa JSON. Hai cột `created` và `expires_at` tính bằng giây Unix. Giá trị `expires_at = NULL` nghĩa là mục đó không tự hết hạn theo thời gian.

| `namespace` | `cache_key` | Kết quả lưu | Thời hạn |
|---|---|---|---|
| `ocr` | SHA-256 của ảnh | Văn bản, vị trí chữ, độ tin cậy và tên bộ OCR | Không đặt |
| `audio_stt` | SHA-256 của audio | Bản chép lời | Không đặt |
| `probe` | Phiên bản, loại và giá trị nút | Kết quả kiểm tra URL hoặc ảnh và các nút con | 6 giờ |
| `phish_agent` | SHA-256 của URL và cấu hình kiểm tra thương hiệu | Kết quả `ok` hoặc `hit` dùng chung giữa Extractor và Investigator | 6 giờ |
| `phish_agent_tavily` | Số kết quả yêu cầu và truy vấn | Tiêu đề, trích đoạn và URL từ Tavily | 30 phút |
| `jina_raw` | URL | Nội dung trang do Jina trả về | 30 phút |
| `web_search` | Nhà cung cấp, URL SearXNG, giới hạn và truy vấn chuẩn hóa | Kết quả tìm kiếm | 30 phút nếu có kết quả, 3 phút nếu rỗng |

Khi đọc, `cache_get` xóa mục đã hết hạn. Khi ghi vượt 2.000 dòng, `cache_set` xóa các mục hết hạn trước rồi giữ tối đa 2.000 dòng mới nhất trên toàn bảng. Các mục không đặt thời hạn cũng có thể bị loại ở bước này.

### Vòng đời phiên và chỉ mục

- `delete_session` lần lượt xóa `messages`, `attachments`, `facts`, `explorations`, `assessments` rồi `sessions`. Sau khi ghi giao dịch, hàm dọn các ảnh không còn dòng `attachments` nào trỏ tới.
- Khi tạo phiên vượt giới hạn, `prune_old_sessions` giữ 150 phiên có `updated` mới nhất của cùng `user_id`, kể cả nhóm `NULL`.
- Các chỉ mục do ứng dụng tạo gồm
  - `idx_msg_session` (messages.session_id)
  - `idx_att_session` (attachments.session_id)
  - `idx_att_session_art` (attachments.session_id, artifact_id)
  - `idx_att_bytes_ref` (attachments.bytes_ref)
  - `idx_facts_session` (facts.session_id)
  - `idx_sess_updated` (sessions.updated)
  - `idx_sess_user` (sessions.user_id, updated)

### Nâng cấp khi mở cơ sở dữ liệu cũ

- `_ensure_schema` bổ sung các cột còn thiếu trong `attachments` (`text`, `artifact`, `result`, `result_v`) và `sessions` (`titled`, `user_id`).
- Hàm xóa `attachments.sha256`, `facts.based_on` và `facts.model` nếu còn tồn tại.

## threat_intel.sqlite

[ThreatIntelStore](../backend/common/threat_feeds.py) lưu các chỉ dấu dùng chung. Khi bảng trống hoặc phiên bản dữ liệu khởi tạo thay đổi, hệ thống nạp thêm chỉ dấu từ `threat_intel.snapshot_path` nếu tệp tồn tại.

```mermaid
erDiagram
    indicators {
        TEXT value PK
        TEXT kind
        TEXT verdict
        TEXT source PK
        TEXT added
    }
    meta {
        TEXT key PK
        TEXT value
    }
```

- `indicators` lưu giá trị đã chuẩn hóa, loại (`url`, `domain`, `ip`, `phone`, `bank_account`), nhãn (`malicious` hoặc `allow`), nguồn và thời điểm ghi theo UTC. Khóa chính `(value, source)` cho phép nhiều nguồn cùng ghi nhận một giá trị. Hai chỉ mục `idx_ind_value` và `idx_ind_kind` lần lượt trỏ tới `value` và `kind`.
- `meta` lưu phiên bản dữ liệu khởi tạo trong `snapshot_seed_version` và thời điểm kết thúc lần đồng bộ gần nhất trong `last_sync`. Một số nguồn có thể gặp lỗi dù `last_sync` đã cập nhật.

## agent_memory.sqlite

[Investigator](../backend/phases/investigator/main.py) dùng `investigator-v2:{sessions.id}` làm `thread_id` trong LangGraph. Mỗi phiên có thể có nhiều bản ghi trạng thái (checkpoint). Bảng `assessments` ở `sessions.sqlite` chỉ lưu kết luận gần nhất đã được ghi cho phiên đó.

```mermaid
erDiagram
    checkpoints ||--o{ writes : "thread_id, checkpoint_ns, checkpoint_id"
    checkpoints {
        TEXT thread_id PK
        TEXT checkpoint_ns PK
        TEXT checkpoint_id PK
        TEXT parent_checkpoint_id
        TEXT type
        BLOB checkpoint
        BLOB metadata
    }
    writes {
        TEXT thread_id PK
        TEXT checkpoint_ns PK
        TEXT checkpoint_id PK
        TEXT task_id PK
        TEXT task_path
        INTEGER idx PK
        TEXT channel
        TEXT type
        BLOB value
    }
```

- `checkpoints` lưu trạng thái đồ thị, siêu dữ liệu và mã checkpoint cha. Khóa chính gồm `(thread_id, checkpoint_ns, checkpoint_id)`.
- `writes` lưu dữ liệu từng tác vụ ghi vào một kênh của đồ thị. Khóa chính bổ sung `task_id` và `idx` vào ba cột định danh checkpoint.

`SqliteSaver` quản lý hai bảng này. Sơ đồ dựa trên `langgraph-checkpoint-sqlite` 3.1.3. Phiên bản này thêm `writes.task_path` với giá trị mặc định là chuỗi rỗng khi mở cơ sở dữ liệu cũ thiếu cột đó.
