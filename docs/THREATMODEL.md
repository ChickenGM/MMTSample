# Mô hình Mối đe dọa (THREATMODEL) & Checklist OWASP ASVS — OpenGuard Kids

## 1. Phạm vi sử dụng hợp pháp & Chống lạm dụng
- **Mục đích hợp pháp:** OpenGuard Kids được thiết kế **duy nhất** cho phụ huynh/người giám hộ hợp pháp đồng hành quản lý thời gian sử dụng máy tính và lọc nội dung theo lứa tuổi cho trẻ em trên máy tính gia đình/phòng lab có sự đồng ý minh bạch (Nghị định 13/2023/NĐ-CP & Luật Trẻ em 2016).
- **Chống biến tướng thành stalkerware:**
  1. Không có chế độ ẩn (`stealth mode`); biểu tượng Tray UI luôn hiển thị và tự khởi chạy lại; thông báo rõ mỗi khi khởi động (NT1).
  2. Bước ghép đôi yêu cầu xác nhận đồng ý của cha mẹ và màn hình đồng ý lần đầu ngay trên Tray cho trẻ từ đủ 7 tuổi (ADR-10).
  3. Minh bạch hai chiều: trẻ xem được toàn bộ báo cáo và lịch sử thay đổi luật (`v_audit_child`).
  4. Không thu thập URL đầy đủ, tiêu đề cửa sổ, keystroke, ảnh chụp màn hình, nội dung tin nhắn/email/tài liệu.
  5. Mọi thao tác bị chặn đều hiện thông báo lý do và tên người đặt luật (NT4).

## 2. Phân tích mối đe dọa STRIDE (10 mối đe dọa)

| ID | Nhóm STRIDE | Kịch bản mối đe dọa | Tác nhân | Biện pháp giảm thiểu trong mã nguồn | Kiểm chứng |
|---|---|---|---|---|---|
| **T-01** | **T**ampering / **E**oP | **Kịch bản bắt buộc: Chính trẻ là người tấn công** — Trẻ tắt tiến trình Tray UI, đổi tên `game.exe`, lùi/tua đồng hồ hệ thống, sửa DNS sang `8.8.8.8`, hoặc xóa dữ liệu trong `ProgramData`. | Trẻ em (Standard User) | (1) Tài khoản trẻ không thuộc `Administrators`; `ProgramData\OGK` khóa ACL chỉ `SYSTEM/Administrators` được ghi (`win_service.py`). (2) Watchdog tự khởi chạy lại Tray; kill > 3 lần/10 phút → khóa phiên (`watchdog.py`). (3) Nhận diện ứng dụng bằng SHA-256 + PE `OriginalFilename` (`app_controller.py`). (4) Monotonic clock + đối chiếu server (`time_engine.py`). (5) Giám sát card mạng đặt lại DNS + chặn DoH/DoT (`guards.py`). | `test_tv2_agent.py`, `test_it6`, `test_tv3_net_crypto.py` |
| **T-02** | **I**nfo Disclosure / **E**oP | **Kịch bản bắt buộc: Sản phẩm bị lạm dụng để theo dõi người lớn (stalkerware)** — Kẻ xấu lén cài lên máy của người trưởng thành để giám sát. | Người dùng độc hại | (1) Không có chế độ ẩn; Tray + thông báo khởi động luôn bật (`tray_app.py`). (2) Màn hình đồng ý lần đầu trên Tray (`show_child_consent_dialog`). (3) Tuyệt đối không thu URL chi tiết, nội dung, ảnh chụp màn hình, keystroke (`UsageEventIn`). (4) Người dùng máy xem được cùng báo cáo và nhật ký đổi luật (`child.html`). (5) Tài liệu công khai phạm vi hợp pháp. | `test_tv4_ui_contracts.py`, code review NT1–NT5 |
| **T-03** | **S**poofing | Giả mạo máy chủ phát hành chính sách giả (tăng/giảm quota hoặc tắt bộ lọc) qua tấn công MITM/LAN. | Kẻ tấn công mạng LAN | TLS 1.2+ kèm ghim SPKI chứng chỉ (`common/crypto/tls.py`) và chữ ký bất đối xứng **Ed25519** cho mọi `policy_version` (`ed25519.py`, `state_machine.py`). Agent không giữ khóa riêng. | `test_ed25519_policy_tamper_rejected`, `test_tls_spki_pinning_matches_and_rejects_rogue` |
| **T-04** | **T**ampering | Tấn công phát lại (replay) gói chính sách cũ hoặc khôi phục bản chính sách đã thu hồi. | Kẻ tấn công / Trẻ | Payload ký gồm `device_id`, `epoch`, `version` tăng đơn điệu và `expires_at` (`ed25519.py`). Agent từ chối bản tin có `epoch`/`version` thấp hơn hoặc đã hết hạn (`PolicyEnforcer.apply_signed_policy`). | `test_state_machine_schedule_block_and_offline_expiry` |
| **T-05** | **S**poofing / **E**oP | Chiếm đoạt `refresh_token` của thiết bị hoặc lạm dụng lại mã ghép đôi 8 ký tự (race condition). | Kẻ tấn công cục bộ / mạng | Mã ghép 8 ký tự hạn 10 phút, lưu `code_hash`, tiêu thụ nguyên tử 1 lần (`UPDATE ... WHERE used_at IS NULL`). `refresh_token` lưu băm SHA-256, xoay vòng mỗi lần dùng; phát hiện reuse → thu hồi toàn bộ họ token (`agent.py`). | `test_enrollment_code_single_use_and_race_safe`, `test_refresh_token_rotation_and_reuse_revokes_family` |
| **T-06** | **I**nfo Disclosure | IDOR ngang/dọc: Phụ huynh B xem báo cáo trẻ của gia đình A; `child-view` xem anh/chị/em; `admin` đọc lịch sử duyệt web trẻ em; trẻ xem IP công cộng của phụ huynh trong audit. | Người dùng đã xác thực khác | `scoped_child` & `scoped_device` kiểm tra `household_id` ở mọi truy vấn SQL (`security.py`); `require_parent_or_child` chặn `admin` (403); `child-view` đọc qua view SQLite `v_audit_child` đã bỏ cột `ip_enc`. | `test_idor_cross_household_blocked`, `test_admin_cannot_read_child_data_or_reports`, `test_nt5_child_view_report_matches_parent_and_masks_audit_ip` |
| **T-07** | **T**ampering | Tấn công CSRF ép trình duyệt phụ huynh đang đăng nhập đổi chính sách hoặc xóa dữ liệu trẻ. | Trang web độc hại | Cookie phiên đặt `HttpOnly`, `Secure` (khi TLS), `SameSite=Lax` kết hợp bắt buộc header `X-CSRF-Token` đối chiếu `csrf_hash` trên mọi request `POST/PUT/PATCH/DELETE`. | `test_csrf_required_on_all_write_endpoints` |
| **T-08** | **D**oS | Trẻ cố tình nhập sai mật khẩu 5 lần từ máy nhà để khóa tài khoản phụ huynh không cho duyệt/khóa từ xa; hoặc spam nút `Xin thêm giờ`. | Trẻ em | Khóa 15 phút theo cặp `(email, ip_hash)` thay vì khóa toàn cục (`LoginAttemptLock`). Yêu cầu của trẻ giới hạn 3 lần / 15 phút (`agent_create_request`). | `test_lockout_scoped_per_ip_prevents_child_dos_on_parent_phone` |
| **T-09** | **R**epudiation | Phụ huynh hoặc quản trị sửa nhật ký kiểm toán hoặc sổ cái thời gian để che giấu thay đổi. | Nội bộ / Server DB | `time_ledger` và `policy_version` có SQLite `TRIGGER` cấm `UPDATE`; `audit_log` nối chuỗi băm `prev_hash -> hash` kèm hàm kiểm tra `verify_audit_chain`. | `test_audit_chain_integrity_and_aes_gcm`, `test_it5` |
| **T-10** | **I**nfo Disclosure / **T**ampering | Lộ dữ liệu nhạy cảm nếu DB bị sao chép; hoặc đánh cắp dữ liệu cũ sau khi đã xóa khi agent ngoại tuyến. | Kẻ truy cập ổ đĩa | Mã hóa cột nhạy cảm bằng AES-256-GCM (`aes.py`); bí mật cục bộ bọc Windows DPAPI (`dpapi.py`); `deletion_tombstone` từ chối mọi sự kiện cũ khi đồng bộ lại (`test_it5`). | `test_audit_chain_integrity_and_aes_gcm`, `test_it5_delete_all_data_with_offline_agent_tombstone` |

## 3. Checklist OWASP ASVS (Mục tiêu Level 1 & các yêu cầu F5)

| Hạng mục ASVS | Yêu cầu áp dụng | Hiện thực trong OpenGuard Kids | Trạng thái |
|---|---|---|---|
| V2.1 Quản lý mật khẩu | Độ dài tối thiểu ≥ 10 ký tự; hàm băm kháng GPU | `RegisterIn` (`min_length=10`), `passlib` **Argon2id**; `scrypt` cho gỡ cài đặt ngoại tuyến | Đạt & đã test |
| V2.2 Chống vét cạn | Khóa tạm sau nhiều lần sai; rate limit | Khóa 15 phút sau 5 lần sai theo `(email, ip_hash)`; `SlidingRateLimiter` cho auth/enroll/events/requests | Đạt & đã test |
| V2.8 MFA (tùy chọn) | TOTP 2FA | `/api/v1/auth/totp/setup`, `/totp/enable`, `login` kiểm tra `totp_code` | Đạt |
| V3.2–V3.4 Quản lý phiên | Token ngẫu nhiên; hủy phía server; cookie an toàn | `secrets.token_urlsafe(32)`, hạn 12 giờ, `revoked_at` khi logout, `HttpOnly`/`SameSite=Lax`/`Secure` | Đạt & đã test |
| V4.1–V4.2 Kiểm soát truy cập | Kiểm tra quyền sở hữu tầng dữ liệu chống IDOR; bảo vệ CSRF | `scoped_child`, `scoped_device`, tách biệt `admin`; `X-CSRF-Token` mọi thao tác ghi | Đạt & đã test |
| V6.2–V6.4 Mật mã & Lưu trữ | AES-GCM; Ed25519; không hardcode khóa prod | `OGK_ENC_KEY`, DPAPI `CryptProtectData`, Ed25519 cho chính sách | Đạt & đã test |
| V9.1 Bảo vệ kênh truyền | TLS 1.2+, certificate pinning | `tls.py` ép `TLSv1_2`, `verify_pinned_spki` kiểm tra SHA-256 SPKI | Đạt & đã test |
| V10.x / F5 Chống lạm dụng | Không chế độ ẩn; đặc quyền cục bộ tối thiểu | Tray luôn bật + watchdog; `icacls` `ProgramData\OGK` chỉ SYSTEM/Administrators ghi | Đạt |
