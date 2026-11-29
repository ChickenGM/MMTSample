# Tài liệu Quyền riêng tư & Tối thiểu Dữ liệu — OpenGuard Kids

> Nguyên tắc NT2 & NT5: Mọi trường dữ liệu lưu trữ đều phải giải thích được mục đích, thời hạn lưu và người xem được. Trường nào không giải thích được thì loại khỏi lược đồ.

## Phần A — Bảng minh bạch dữ liệu kỹ thuật (Server & Agent)

### 1. Dữ liệu phía OGK-Server (`server/app/models.py`)

| Bảng | Trường dữ liệu | Mục đích sử dụng | Thời hạn lưu | Ai xem được |
|---|---|---|---|---|
| `guardian` | `guardian_id`, `email`, `display_name`, `role` | Định danh phụ huynh hoặc quản trị vận hành | Theo vòng đời tài khoản | Phụ huynh sở hữu (admin xem metadata không chứa dữ liệu trẻ) |
| `guardian` | `password_hash`, `totp_secret_enc` 🔒 | Xác thực Argon2id và 2FA TOTP | Theo vòng đời tài khoản | Chỉ hệ thống xác thực (không trả qua API) |
| `login_attempt_lock` | `email`, `ip_hash`, `failed_count`, `locked_until` | Chống dò mật khẩu theo cặp (email, IP) tránh DoS toàn cục | Tự xóa khi đăng nhập đúng / định kỳ | Chỉ hệ thống |
| `household` / `household_member` | `household_id`, `name`, `timezone`, `guardian_id`, `member_role` | Nhóm hộ gia đình, múi giờ chuẩn để tính lịch và ngày mới | Theo vòng đời tài khoản | Phụ huynh thuộc hộ gia đình |
| `session` | `session_id`, `guardian_id`, `csrf_hash`, `ip_enc` 🔒, `expires_at`, `revoked_at` | Duy trì phiên 12 giờ, chống CSRF, đăng xuất hủy phía máy chủ | Hạn phiên 12 giờ, dọn sau 1 ngày | Chỉ hệ thống |
| `child` | `child_id`, `household_id`, `display_name_enc` 🔒, `birth_year`, `age_profile` | Hồ sơ trẻ (tên mã hóa AES-GCM) để gắn chính sách phù hợp lứa tuổi | Theo tài khoản / xóa khi yêu cầu | Phụ huynh & chính trẻ đó (`child-view`) |
| `consent` | `consent_id`, `child_id`, `guardian_id`, `kind` (`GUARDIAN` \| `CHILD`), `text_version`, `device_id`, `granted_at`, `revoked_at` | Bằng chứng đồng ý của cha/mẹ và trẻ từ đủ 7 tuổi theo NĐ 13/2023 | Vòng đời tài khoản + 1 năm | Phụ huynh, trẻ liên quan |
| `device` / `device_account` | `device_id`, `household_id`, `fingerprint_hash`, `name`, `agent_version`, `status`, `last_seen_at`, `win_sid_hash` | Quản lý thiết bị đã ghép đôi và ánh xạ tài khoản Windows chuẩn của trẻ | Theo tài khoản / thu hồi khi gỡ | Phụ huynh |
| `enrollment_code` | `code_hash`, `household_id`, `child_id`, `expires_at`, `used_at` | Mã ghép 8 ký tự hạn 10 phút dùng 1 lần | Dọn sau 24 giờ | Chỉ hệ thống |
| `device_token` | `token_id`, `device_id`, `family_id`, `refresh_hash`, `expires_at`, `revoked_at` | Xoay vòng token thiết bị và thu hồi toàn bộ họ token khi phát hiện dùng lại | 30 ngày / thu hồi ngay khi gỡ | Chỉ hệ thống |
| `policy` / `policy_version` | `policy_id`, `child_id`, `current_version`, `epoch`, `body_json`, `body_sha256`, `signature`, `expires_at`, `change_summary`, `created_by` | Lưu lịch sử chính sách bất biến, ký Ed25519 chống giả mạo | Vĩnh viễn trong vòng đời tài khoản | Phụ huynh & chính trẻ đó |
| `command` | `command_id`, `device_id`, `type`, `payload_json`, `expires_at`, `acked_at`, `status` | Hàng đợi lệnh khẩn (`LOCK`, `UNLOCK`, `ADD_TIME`, `PAUSE`, `DELETE_DATA`) | 30 ngày | Phụ huynh & thiết bị nhận |
| `child_request` | `request_id`, `child_id`, `device_id`, `kind`, `subject`, `message_enc` 🔒, `status`, `response`, `granted_sec` | Hiện thực quyền có tiếng nói (NT3): xin thêm giờ / báo chặn nhầm | 90 ngày (xóa ngay khi bấm nút Xóa) | Phụ huynh & chính trẻ đó |
| `reward_task` | `task_id`, `child_id`, `title`, `reward_sec`, `status`, `approved_by` | Nhiệm vụ thưởng giờ do phụ huynh giao | 90 ngày | Phụ huynh & chính trẻ đó |
| `time_ledger` | `entry_id`, `child_id`, `local_date`, `bucket`, `entry_type`, `delta_sec`, `source_type`, `source_id`, `idempotency_key`, `reverses_entry_id`, `actor_type`, `actor_id`, `note` | Sổ cái chỉ thêm để tính và truy vết mọi thay đổi thời gian ("điểm") | 90 ngày (xóa ngay khi bấm nút Xóa) | Phụ huynh & chính trẻ đó |
| `daily_usage` / `quota_lease` | `child_id`, `local_date`, `bucket`, `granted_sec`, `bonus_sec`, `override_sec`, `used_sec`, `balance_sec`, `leased_sec` | Số dư tổng hợp theo ngày và hạn mức tạm cấp cho từng máy khi ngoại tuyến | 90 ngày (lease 7 ngày) | Phụ huynh & chính trẻ đó |
| `usage_event` | `event_id`, `device_id`, `child_id`, `ts`, `type`, `subject_enc` 🔒, `duration_sec`, `policy_id` | Siêu dữ liệu tối thiểu (KHÔNG URL đầy đủ, KHÔNG tiêu đề cửa sổ, KHÔNG keystroke/ảnh) | 90 ngày (xóa ngay khi bấm nút Xóa) | Phụ huynh & chính trẻ đó |
| `system_event` | `sys_event_id`, `device_id`, `type`, `detail_json`, `ts` | Ghi nhận sự cố bảo mật/độ tin cậy (`clock_tamper`, `tray_killed`, `uninstall`, `dns_changed`) | 90 ngày (xóa ngay khi bấm nút Xóa) | Phụ huynh |
| `daily_subject_stat` | `child_id`, `local_date`, `subject_type`, `subject`, `duration_sec`, `query_count`, `blocked_count` | Phục vụ bảng Top 10 ứng dụng/tên miền (đã lọc bỏ CDN hạ tầng) | 90 ngày (xóa ngay khi bấm nút Xóa) | Phụ huynh & chính trẻ đó |
| `audit_log` | `audit_id`, `ts`, `actor_type`, `actor_id`, `action`, `entity`, `entity_id`, `child_id`, `old_json`, `new_json`, `ip_enc` 🔒, `prev_hash`, `hash` | Nhật ký kiểm toán chống sửa nối chuỗi băm | 1 năm (nút xóa gỡ `ip_enc` giữ chuỗi băm) | Phụ huynh xem đầy đủ; trẻ xem qua `v_audit_child` (ẩn IP) |
| `deletion_tombstone` | `child_id`, `deleted_before`, `requested_by`, `requested_at` | Ngăn agent ngoại tuyến gửi lại dữ liệu đã bị phụ huynh xóa | 1 năm | Chỉ hệ thống |
| `category` / `domain_rule` / `app_signature` | `code`, `pattern`, `match_type`, `sha256`, `publisher`, `product_name` | Bảng phân loại ≥ 220 mục an toàn theo 6 nhóm | Danh mục hệ thống | Phụ huynh, agent |

### 2. Dữ liệu cục bộ trên máy trẻ (`C:\ProgramData\OGK\agent_cache.db`, ACL SYSTEM/Administrators)

| Bảng cục bộ | Trường dữ liệu | Mục đích sử dụng | Thời hạn lưu | Ai xem được |
|---|---|---|---|---|
| `policy_cache` | `policy_id`, `child_id`, `device_id`, `epoch`, `version`, `body_json`, `signature`, `received_trusted_ts`, `expires_at` | Tiếp tục cưỡng chế khi mất mạng tối đa N = 7 ngày | Ghi đè khi có bản mới | Agent Service (SYSTEM) |
| `outbox` | `event_id`, `kind`, `payload_json`, `created_trusted_ts`, `attempts`, `next_try_at`, `sent_at` | Đệm sự kiện khi ngoại tuyến; xóa ngay khi nhận `DELETE_DATA` | Tới khi đồng bộ xong / xóa | Agent Service |
| `time_state` | `last_trusted_utc`, `mono_at_trusted`, `boot_id`, `last_server_skew`, `tz_at_policy` | Duy trì đồng hồ tin cậy chống chỉnh giờ hệ thống | Ghi đè liên tục | Agent Service |
| `local_usage` | `local_date`, `bucket`, `used_sec`, `lease_id`, `leased_sec` | Đếm thời gian sử dụng thực trong ngày | Xóa khi nhận `DELETE_DATA` | Agent Service & Tray UI (chỉ số dư) |
| `command_seen` | `command_id`, `applied_at` | Không áp dụng lặp lại một lệnh khẩn | Cục bộ | Agent Service |
| `tombstone` | `deleted_before` | Không tải lên sự kiện cũ hơn lần xóa gần nhất | Ghi đè khi xóa | Agent Service |
| `local_secret` | `key`, `value_enc` (DPAPI / AES) | Lưu token thiết bị, khóa công khai Ed25519 và mã băm scrypt gỡ cài đặt | Tới khi gỡ cài đặt | Agent Service (DPAPI) |

> **Lưu ý hạ tầng (MT-11 / MH-23):** Máy chủ OGK-Server có thể đặt trên mạng LAN gia đình hoặc VPS lab. Nhà cung cấp VPS chỉ đóng vai trò hạ tầng lưu trữ/truyền tải (dữ liệu nhạy cảm đã được mã hóa AES-GCM tại tầng ứng dụng), hoàn toàn không có việc bán hay chia sẻ dữ liệu tới dịch vụ quảng cáo hay bên thứ ba nào.

---

## Phần B — Phiên bản dành cho trẻ đọc (Ngôn ngữ học sinh cấp 1)

### Ứng dụng OpenGuard Kids ghi nhận gì về em?

Chào em! **OpenGuard Kids** là người bạn đồng hành giúp em cân bằng giờ học và giờ chơi trên máy tính. Ứng dụng này **không bao giờ hoạt động lén lút**: biểu tượng hình tròn xanh luôn hiện ở góc màn hình để em nhìn thấy.

**1. Ứng dụng chỉ ghi nhận 4 thông tin đơn giản này:**
- **Tên ứng dụng** em đang mở (ví dụ: *Scratch*, *Chrome*, *Word*) và em dùng trong **bao nhiêu phút**.
- **Tên trang web chính** em truy cập (ví dụ: *olm.vn*, *wikipedia.org*). Ứng dụng **không** lưu đường dẫn dài hay trang con em bấm vào bên trong.
- **Số lần trang web hoặc trò chơi bị chặn** kèm **lý do rõ ràng** (ví dụ: *“Nhóm Mạng xã hội đang tạm khóa để bảo vệ em”* và ghi rõ ba hay mẹ đã đặt luật đó).
- **Những yêu cầu em gửi cho ba mẹ** như nút **“Xin thêm giờ”** hoặc **“Em nghĩ trang này bị chặn nhầm”**.

**2. Những điều ứng dụng TUYỆT ĐỐI KHÔNG BAO GIỜ LÀM:**
- Không đọc tin nhắn, email, bài tập hay tập tin cá nhân của em.
- Không chụp ảnh màn hình của em.
- Không ghi lại những phím em gõ.
- Không gửi thông tin của em cho người lạ hay công ty quảng cáo.

**3. Quyền của em với dữ liệu này:**
- Em luôn bấm vào **“Hôm nay em đã dùng gì?”** để xem **cùng một bảng báo cáo giống hệt ba mẹ**.
- Em xem được nhật ký ba mẹ đã thay đổi giờ chơi hoặc luật vào lúc nào.
- Dữ liệu tự động xóa sau **90 ngày**, hoặc ba mẹ có thể bấm nút xóa ngay toàn bộ dữ liệu bất cứ lúc nào.
- Trang web trường học và **Tổng đài Bảo vệ Trẻ em 111** cùng các số khẩn cấp **113, 114, 115** luôn luôn mở, kể cả khi hết giờ!
