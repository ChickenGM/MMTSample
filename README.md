# OpenGuard Kids — Công cụ đồng hành quản lý việc sử dụng máy tính của trẻ em

> *"Công cụ đồng hành, không phải phần mềm theo dõi lén"* — Đồ án môn học Khoa CNTT, HCMUS.

## 1. Cấu trúc thư mục dự án
- `/common` — Thư viện mật mã dùng chung (`Ed25519`, `AES-256-GCM`, `DPAPI`, `TLS/SPKI pinning`, `Argon2id/scrypt`), các Pydantic contracts (`C1–C7`) và bộ câu chữ tiếng Việt (`strings.vi.json`).
- `/server` — Máy chủ điều phối FastAPI + SQLAlchemy + SQLite WAL + Alembic + WebSocket Hub + Ledger Engine (sổ cái thời gian).
- `/dashboard` — Bảng điều khiển web cho phụ huynh & màn hình minh bạch cho trẻ (`child-view`), HTML/CSS/JS thuần, không phụ thuộc Node.js hay CDN ngoài, tương thích màn hình điện thoại từ 360px.
- `/agent` — Tác tử Windows 10/11 (Service `LocalSystem`, `TimeEngine`, `PolicyEnforcer`, `AppController`, `LocalDNSProxy`, `Tray UI`, bộ cài/gỡ PowerShell).
- `/tests` — Kiểm thử đơn vị (≥ 28 tests), kiểm thử tích hợp (`IT-1..IT-6`), kiểm thử bảo mật, đánh giá bộ 60 tên miền (`dns_eval.py`) và bộ benchmark (`run_benchmarks.py`).
- `/docs` — `BaoCao.docx`, `BaoCaoKyThuatMang.pdf`, `PRIVACY.md`, `THREATMODEL.md`, `AI_USAGE.md`, `ADR.md`, và đặc tả hợp đồng.

---

## 2. Tài khoản demo có sẵn (Seed tự động khi khởi chạy Server)
- **Phụ huynh (`parent`):** `parent@demo.local` / `OpenGuard2026!`
- **Quản trị vận hành (`admin`, không xem được dữ liệu trẻ):** `admin@demo.local` / `AdminGuard2026!`

---

## 3. Hướng dẫn cài đặt trên máy Windows sạch (≤ 15 phút)

### Bước 1: Chuẩn bị Python 3.11+ & môi trường ảo
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r server\requirements.txt -r agent\requirements.txt
```
*(Tùy chọn Docker cho server: `docker compose -f server/docker-compose.yml up -d --build`)*

### Bước 2: Khởi chạy OGK-Server (LAN hoặc máy cục bộ)
```powershell
.\server\run_server.ps1 -Port 8443
# Hoặc bật HTTPS với Lab CA tự ký:
.\server\run_server.ps1 -Port 8443 -UseTls
```
Mở trình duyệt tới:
- Bảng điều khiển phụ huynh: `http://127.0.0.1:8443/`
- Góc minh bạch của trẻ (`child-view`): `http://127.0.0.1:8443/child`
- Tài liệu OpenAPI tương tác: `http://127.0.0.1:8443/docs`

### Bước 3: Ghép đôi và chạy OGK-Agent trên máy của trẻ

#### Cách A — Chế độ cài Windows Service thực tế (yêu cầu PowerShell Administrator)
1. Trên Dashboard phụ huynh, chọn hồ sơ trẻ → bấm **"+ Ghép thiết bị mới"** → tích đồng ý theo Nghị định 13/2023 → lấy **mã ghép 8 ký tự** (hạn 10 phút).
2. Trên máy Windows của trẻ (tài khoản chuẩn không thuộc nhóm `Administrators`, chạy PowerShell bằng quyền Admin để cài dịch vụ):
```powershell
.\agent\install_agent.ps1 -ServerUrl "http://127.0.0.1:8443" -EnrollCode "XXXXXXXX"
```
Script sẽ: tạo thư mục `C:\ProgramData\OGK` với ACL chỉ `SYSTEM` và `Administrators` được ghi; đăng ký Windows Service `OpenGuardKidsAgent` kèm SCM Recovery; đăng ký Tray UI tự khởi động.

#### Cách B — Chế độ Console không cần quyền Admin (kiểm thử nhanh)
```powershell
$env:PYTHONPATH = "."
.\.venv\Scripts\python.exe -m agent.cli --data-dir .\tmp_agent --server http://127.0.0.1:8443 enroll XXXXXXXX
.\.venv\Scripts\python.exe -m agent.cli --data-dir .\tmp_agent --server http://127.0.0.1:8443 run --dns-port 15353
```
*(Chạy riêng Tray UI: `.\.venv\Scripts\python.exe -m agent.tray.tray_app`)*

### Bước 4: Gỡ cài đặt hợp pháp (NÊN CÓ)
```powershell
.\agent\uninstall_agent.ps1
```
Nhập mật khẩu phụ huynh (kiểm tra ngoại tuyến bằng `scrypt`) → agent ghi nhận sự kiện gỡ, khôi phục cài đặt DNS ban đầu của các card mạng, gỡ rule Firewall và xóa dịch vụ.

---

## 4. Chạy bộ kiểm thử tự động & đo lường hiệu năng
```powershell
# Chạy toàn bộ unit + integration (IT-1..IT-6) + security suite
.\.venv\Scripts\python.exe -m pytest -v

# Đánh giá 60 tên miền Phụ lục (tỉ lệ chặn >= 95%, dương tính giả = 0)
.\.venv\Scripts\python.exe -m tests.benchmarks.dns_eval

# Chạy benchmark M4 (>= 30 mẫu), M5 (3 kịch bản), M6 (đồng hồ)
.\.venv\Scripts\python.exe -m tests.benchmarks.run_benchmarks
```
