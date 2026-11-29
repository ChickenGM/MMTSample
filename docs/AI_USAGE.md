# Khai báo sử dụng công cụ AI (`AI_USAGE.md`)

> Thực hiện theo yêu cầu minh bạch học thuật ở Mục 8 của đề cương đồ án môn học OpenGuard Kids.

## 1. Công cụ đã sử dụng
- **Mô hình / Trợ lý AI:** Google Antigravity (Claude Opus 5.5 trong pha rà soát đặc tả & lập kế hoạch kiến trúc; Gemini 4 Neon trong pha viết mã, kiểm thử và biên tập tài liệu).

## 2. Phân tách các phần có sử dụng AI hỗ trợ & Cách nhóm kiểm chứng

| Thành phần | Mức độ hỗ trợ của AI | Cách kiểm chứng thực tế |
|---|---|---|
| **Rà soát đặc tả & Thiết kế kiến trúc** (`PhanTich_KienTruc_OpenGuardKids.pdf`, `KeHoach_TrienKhai_OpenGuardKids.pdf`, `docs/ADR.md`, `server/openapi.yaml`) | Đề xuất danh sách mâu thuẫn, trường hợp biên, 12 ADR, lược đồ 21 bảng và sổ cái thời gian `time_ledger`. | Đối chiếu trực tiếp từng mục với đề cương gốc (NT1–NT6, F1–F5, M1–M6, NĐ 13/2023); chạy `alembic upgrade/downgrade`. |
| **Mã nguồn Server & Sổ cái (TV1)** (`server/app/*`) | Sinh khung mã FastAPI, SQLAlchemy models, Ledger Engine, WebSocket Hub, JWT/Argon2id/CSRF/IDOR. | Chạy 8 unit test TV1 + 4 security test + 6 kịch bản tích hợp `IT-1..IT-6`, kiểm tra truy vấn đối soát `reconcile_ledger()` và `verify_audit_chain()`. |
| **Mã nguồn Agent lõi (TV2)** (`agent/service/*`) | Sinh state machine, `TimeEngine`, `ActiveTimeCounter`, `AppController`, `SyncClient`, script PowerShell cài/gỡ dịch vụ. | Chạy 8 unit test TV2 (fake clock lùi 3h/tua 1 ngày, đổi tên `notepad.exe -> game.exe`, watchdog, offline outbox + tombstone, scrypt backoff). |
| **Mã nguồn NetFilter & Crypto (TV3)** (`agent/netfilter/*`, `common/crypto/*`) | Sinh bộ phân tích DNS `dnslib`, SafeSearch, `tldextract` offline, Ed25519/AES-GCM/DPAPI/SPKI pinning. | Chạy 9 unit test TV3 + `dns_eval.py` trên bộ 60 tên miền Phụ lục (0 dương tính giả, ≥ 95% tỉ lệ chặn) + benchmark `run_benchmarks.py`. |
| **Dashboard & Tray UI (TV4)** (`dashboard/*`, `agent/tray/*`) | Sinh HTML/CSS/Vanilla JS SPA (0 CDN ngoài), SVG chart, lưới 7×48, giao diện Tkinter/pystray, câu chữ tiếng Việt. | Chạy 4 unit test TV4 (kiểm tra 0 CDN ngoài, CSRF header, đối chiếu `child-view` và `parent` giống nhau hoàn toàn, ẩn IP trong `v_audit_child`). |
| **Tài liệu kỹ thuật & Báo cáo** (`docs/PRIVACY.md`, `docs/THREATMODEL.md`, `docs/BaoCaoKyThuatMang.pdf`, `docs/BaoCao.docx`) | Tổng hợp cấu trúc báo cáo, chèn số liệu từ `results.json` và `pytest_report.txt`. | Toàn bộ số liệu M4/M5/M6 và kết quả kiểm thử trong báo cáo được sinh trực tiếp từ công cụ đo và `pytest` thật; phần ảnh Wireshark (M1), thực nghiệm quyền Admin (M3) và Video Demo được nhóm tự thực hiện và bổ sung riêng. |

## 3. Cam kết trách nhiệm
- Mọi thành viên trong nhóm đã đọc, hiểu toàn bộ mã nguồn thuộc phần việc của mình (TV1–TV4), tự kiểm thử độc lập và sẵn sàng vấn đáp cá nhân bảo vệ các lựa chọn kỹ thuật trước giảng viên.
