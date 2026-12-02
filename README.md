# Mini EDR for Linux (Endpoint Detection and Response)

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![Flask](https://img.shields.io/badge/flask-3.x-green.svg)](https://flask.palletsprojects.com/)
[![SQLite](https://img.shields.io/badge/sqlite-WAL%20mode-lightgrey.svg)](https://www.sqlite.org/)
[![Tests](https://img.shields.io/badge/tests-303%20passed-brightgreen.svg)](tests/)
[![Dashboard](https://img.shields.io/badge/ui-Minimal%20Cyberpunk%20SOC-22d3ee.svg)](templates/)
[![License](https://img.shields.io/badge/license-MIT-purple.svg)](LICENSE)

An educational and modular **Mini Endpoint Detection and Response (EDR)** system built specifically for Linux environments (Ubuntu, Debian, Kali Linux). 

Mini EDR combines an independent host-level monitoring Agent, a secure centralized ingestion API, a real-time explainable Detection & Correlation Engine, and a modern **Minimal Cyberpunk SOC Command Center Web Dashboard** (Deep Navy / Cyan / Be Vietnam Pro) for incident triage and investigation.

---

## 📑 Mục lục (Table of Contents)

1. [Tính năng Nổi bật (Key Features)](#tính-năng-nổi-bật-key-features)
2. [Kiến trúc Tổng quan (Architecture)](#kiến-trúc-tổng-quan-architecture)
3. [Công nghệ Sử dụng (Tech Stack)](#công-nghệ-sử-dụng-tech-stack)
4. [Cấu trúc Thư mục Dự án (Project Structure)](#cấu-trúc-thư-mục-dự-án-project-structure)
5. [Cài đặt & Khởi chạy Nhanh (Quickstart Guide)](#cài-đặt--khởi-chạy-nhanh-quickstart-guide)
   - [5.1. Yêu cầu môi trường](#51-yêu-cầu-môi-trường)
   - [5.2. Thiết lập môi trường ảo & cấu hình `.env`](#52-thiết-lập-môi-trường-ảo--cấu-hình-env)
   - [5.3. Khởi chạy Server & Web Dashboard](#53-khởi-chạy-server--web-dashboard)
   - [5.4. Nạp dữ liệu mẫu Demo (Demo Seeder)](#54-nạp-dữ-liệu-mẫu-demo-demo-seeder)
   - [5.5. Khởi chạy Linux Agent](#55-khởi-chạy-linux-agent)
6. [Giao diện Cyberpunk Web Dashboard](#giao-diện-cyberpunk-web-dashboard)
7. [Động cơ Phát hiện & Quy tắc An ninh (Detection Engine)](#động-cơ-phát-hiện--quy-tắc-an-ninh-detection-engine)
8. [Vòng đời Xử lý Sự cố (Incident Lifecycle)](#vòng-đời-xử-lý-sự-cố-incident-lifecycle)
9. [Bảo mật & Gia cố Hệ thống (Security Hardening)](#bảo-mật--gia-cố-hệ-thống-security-hardening)
10. [Kiểm thử Hệ thống (Testing & Verification)](#kiểm-thử-hệ-thống-testing--verification)
11. [Tài liệu Kỹ thuật Chi tiết (Documentation)](#tài-liệu-kỹ-thuật-chi-tiết-documentation)

---

## 1. Tính năng Nổi bật (Key Features)

- 🖥️ **Quản lý Hạm đội Máy trạm (Fleet Inventory):** Tự động phát hiện và quản lý trạng thái máy trạm `online`/`offline` theo chu kỳ Heartbeat thời gian thực với ngữ nghĩa Partial-Update bảo toàn metadata hệ điều hành.
- 📊 **Giám sát Tài nguyên & Tiến trình (Process & Resource Monitoring):** Thu thập CPU%, RAM%, Disk%, Uptime và chụp ảnh snapshot 9 thuộc tính tiến trình chuẩn xác từ `/proc` (PID, PPID, Process Name, Parent Name, Username, Executable Path, CPU%, Memory%, RSS bytes, Start Time) bảo vệ bí mật thông tin người dùng.
- 🛡️ **Giám sát Toàn vẹn Tệp tin (FIM - File Integrity Monitoring):** Theo dõi đệ quy các thư mục cấu hình (`EDR_MONITORED_PATHS`, mặc định `/etc,/bin,/tmp`) sử dụng mã băm mật mã học **SHA-256**, phòng thủ TOCTOU Symlink Traversal bằng `os.lstat()`, `os.open(O_NOFOLLOW)` và `os.fstat()`.
- 💾 **Hàng đợi Lưu trữ Cục bộ Bền vững (Durable Local Event Spool):** Tích hợp SQLite Spool Queue (`data/spool_<agent_id>.db`) tại Agent, đảm bảo không thất thoát sự kiện FIM khi đứt kết nối mạng hoặc Agent bị tắt đột ngột (SIGKILL).
- ⚡ **Động cơ Phát hiện Tương quan (Real-time Detection & Correlation Engine):** Khớp 7 quy tắc đơn lẻ và 1 quy tắc tương quan (`config/rules.json`), tính điểm rủi ro $0 - 100$ có thể giải thích (Explainable Heuristics), tương quan đa sự kiện theo cửa sổ thời gian (300s) và chống tái sử dụng PID (PID reuse resilience).
- 🚨 **Quản lý Sự cố Toàn diện (Incident Triage & Response):** Cung cấp luồng xử lý sự cố an ninh chuẩn SOC (`NEW` ➔ `ACKNOWLEDGED` ➔ `RESOLVED`, hỗ trợ `DISMISS`), liên kết trực tiếp ID sự kiện đóng góp, lưu vết thời gian và ghi chú giải quyết (`resolution_note`).
- 🌐 **Minimal Cyberpunk SOC Web Dashboard:** Bảng điều khiển SOC Command Center giao diện tối giản chuyên nghiệp (Deep Navy `#0B1120`, nhấn Cyan `#22D3EE`, Sidebar + Topbar + Main Content), tối ưu tiếng Việt với phông chữ **Be Vietnam Pro** đóng gói cục bộ (100% offline/air-gapped), xác thực phiên (`/login`), chống CSRF và chống DOM XSS qua `escapeHtml()`.
- 🔒 **Gia cố Toàn vẹn & Kiểm soát Tài nguyên (Data Integrity & Resource Bounds):** Khử trùng lặp snapshot bằng Canonical JSON SHA-256 (HTTP 409 Conflict vs 200 Duplicate), giới hạn kích thước gói tin (`MAX_PROCESSES_PER_SNAPSHOT=1000`, `MAX_FILES_PER_BASELINE=5000`), cắt chuỗi an toàn phía Agent, cơ chế dọn dẹp dữ liệu quá hạn định kỳ (`prune_telemetry`), phòng thủ chuỗi UTF-8 hỏng và giới hạn payload HTTP 413.

---

## 2. Kiến trúc Tổng quan (Architecture)

Mini EDR hoạt động theo mô hình Client-Server phân tán:

```text
┌─────────────────────────────────┐                 ┌─────────────────────────────────┐
│       LINUX AGENT (Client)      │                 │    FLASK API SERVER (Backend)   │
│                                 │                 │                                 │
│  - System Metrics Collector     │  HTTP / JSON    │  - Bearer Token Auth Guard      │
│  - Process Table Collector      ├────────────────►│  - Payload Validation & Limits  │
│  - File Integrity Monitor (FIM) │  (Envelope 1.0) │  - Ingestion APIs               │
│  - Orchestrator Scheduling      │                 │  - Detection & Correlation      │
│  - Fail-soft HTTP Client        │                 │  - Repositories DAL (Param SQL) │
└─────────────────────────────────┘                 └────────────────┬────────────────┘
                                                                     │
                                                    ┌────────────────┴────────────────┐
                                                    │     SQLite3 Database (WAL)      │
                                                    │  (Endpoints, Metrics, Baseline, │
                                                    │   Processes, Events, Alerts)    │
                                                    └────────────────┬────────────────┘
                                                                     │
                                                    ┌────────────────┴────────────────┐
                                                    │     CYBERPUNK WEB DASHBOARD     │
                                                    │   (Overview, Fleet, Incidents,  │
                                                    │    Audit Logs, AJAX Actions)    │
                                                    └─────────────────────────────────┘
```

Xem sơ đồ chi tiết và các sequence diagrams tại [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## 3. Công nghệ Sử dụng (Tech Stack)

| Thành phần | Công nghệ | Mục đích |
|---|---|---|
| **Ngôn ngữ** | Python 3.10+ | Toàn bộ Agent, Server, Detection Engine, DAL |
| **Backend Framework** | Flask 3.x | API Gateway, Web Routing, Jinja2 Templating |
| **Cơ sở dữ liệu** | SQLite 3 (WAL mode) | Cơ sở dữ liệu nhúng, khóa ngoại ON, hiệu năng cao |
| **Agent Collector** | `psutil` & Python Standard Lib | Thu thập tài nguyên phần cứng, tiến trình, mạng |
| **Cryptography** | `hashlib` (SHA-256), `secrets` | Băm tệp FIM, sinh token bảo mật |
| **Frontend UI** | HTML5, Modern CSS3, Vanilla ES6+ | Giao diện Minimal Cyberpunk SOC, Be Vietnam Pro WOFF2 (Offline), Modals, Toast |
| **Testing Framework** | `pytest` | **303 bài test** tự động đạt 100% tỷ lệ vượt qua từ Unit đến E2E & Security |

---

## 4. Cấu trúc Thư mục Dự án (Project Structure)

```text
mini-edr-linux/
├── agent/                       # Phân hệ Linux Agent thu thập dữ liệu
│   ├── __main__.py              # Entrypoint thực thi `python3 -m agent`
│   ├── client.py                # HTTP client gửi bản tin chuẩn Envelope 1.0
│   ├── file_integrity.py        # Giám sát toàn vẹn tệp (FIM) bằng SHA-256 (O_NOFOLLOW)
│   ├── main.py                  # Agent Orchestrator loop, CLI args & vòng lặp quét
│   ├── process_collector.py     # Quét thuộc tính tiến trình qua /proc (psutil)
│   ├── spool.py                 # Hàng đợi SQLite cục bộ bền vững cho FIM events
│   └── system_collector.py      # Thu thập thông số phần cứng CPU/RAM/Disk/IP/OS
├── config/                      # Cấu hình quy tắc phát hiện
│   └── rules.json               # Định nghĩa 7 quy tắc đơn lẻ & 1 quy tắc tương quan
├── detection/                   # Phân hệ Động cơ Phát hiện & Quy tắc An ninh
│   ├── correlation.py           # Động cơ phân tích tương quan & ngưỡng min_correlation_score (75)
│   ├── engine.py                # Pipeline phát hiện & tính điểm rủi ro Risk Score
│   ├── rules.py                 # Bộ đánh giá quy tắc an ninh ánh xạ MITRE ATT&CK
│   └── RULE_REGISTRY.md         # Đặc tả đầy đủ Input, Output, False-Positive cho từng Rule
├── server/                      # Phân hệ Flask API Server & Web Backend
│   ├── app.py                   # Flask Application Factory & Server entry point
│   ├── db.py                    # Khởi tạo kết nối SQLite, WAL mode & busy timeout
│   ├── maintenance.py           # Dọn dẹp telemetry quá hạn (TTL Retention Pruning)
│   ├── routes.py                # Ingestion API Routes (/heartbeat, /telemetry/*, /alerts)
│   ├── web.py                   # Web Dashboard Blueprint, Session Auth & CSRF Guard
│   ├── migrations/              # Bộ quản lý Schema Migration tự động
│   │   ├── runner.py            # Migration runner kiểm tra Checksum SHA-256
│   │   └── sql/                 # Các script tạo cấu trúc bảng SQLite
│   └── repositories/            # Tầng Data Access Layer (DAL) cách ly SQL
│       ├── alert_repository.py  # Quản lý sự cố, Non-downgrade severity & Reopening
│       ├── base.py
│       ├── baseline_repository.py
│       ├── endpoint_repository.py
│       ├── event_repository.py
│       ├── metrics_repository.py
│       └── process_repository.py
├── static/                      # Tài nguyên giao diện tĩnh (Minimal Cyberpunk & Offline Fonts)
│   ├── fonts/                   # 12 tệp WOFF2 Be Vietnam Pro (400, 500, 600, 700)
│   ├── fonts.css                # Khai báo @font-face cục bộ (Air-gapped ready)
│   ├── style.css                # Bộ stylesheet Minimal Cyberpunk SOC hoàn chỉnh
│   └── dashboard.js             # Logic đồng hồ UTC, CSRF, DOM XSS Sanitizer & Modals
├── templates/                   # Giao diện Jinja2 HTML Templates (Tiếng Việt chuẩn SOC)
│   ├── base.html                # App Shell Sidebar + Topbar + Modals deck
│   ├── login.html               # Trang xác thực chuyên viên SOC (/login)
│   ├── dashboard.html           # Trang 1: Tổng quan SOC Command Center
│   ├── endpoints.html           # Trang 2: Quản lý máy tính đầu cuối & Modal kiểm tra
│   ├── alerts.html              # Trang 3: Xử lý sự cố & Cảnh báo (Incident Response)
│   └── events.html              # Trang 4: Nhật ký kiểm toán sự kiện & FIM Stream
├── scripts/                     # Scripts hỗ trợ và tiện ích
│   ├── seed_demo_data.py        # Sinh dữ liệu mẫu chân thực phục vụ demo
│   └── simulate_attack_scenario.py # Mô phỏng tấn công E2E tương tác / --auto
├── tests/                       # Bộ 303 ca kiểm thử tự động (100% Pass)
│   ├── test_agent_client.py
│   ├── test_agent_orchestrator.py
│   ├── test_alert_management.py
│   ├── test_api.py
│   ├── test_dashboard.py
│   ├── test_detection.py
│   ├── test_file_integrity.py
│   ├── test_final_verification.py
│   ├── test_full_system_e2e.py  # Kiểm thử vòng đời hệ thống E2E
│   ├── test_security_reliability.py # Kiểm thử bảo mật (SQLi, DOM XSS, CSRF, Token)
│   └── ...
├── docs/                        # Tài liệu hướng dẫn & đặc tả kỹ thuật chi tiết
│   ├── QUICK_DEMO_GUIDE.md      # Hướng dẫn vận hành & trình diễn nhanh 5-7 phút
│   ├── USER_GUIDE_DEMO.md       # Hướng dẫn cài đặt, sử dụng Dashboard & Demo chi tiết
│   ├── USER_GUIDE_ACCEPTANCE_REPORT.md # Báo cáo nghiệm thu hướng dẫn sử dụng & E2E
│   ├── THESIS_DEFENSE_QA.md     # Cẩm nang 8 câu hỏi phản biện học thuật
│   ├── ARCHITECTURE.md          # Đặc tả kiến trúc, sơ đồ ERD & sequence
│   ├── DATA_CONTRACT.md         # Hợp đồng dữ liệu Envelope & thuộc tính tiến trình
│   ├── API_SPECIFICATION.md     # Đặc tả API endpoints & Web routes
│   ├── TEST_PLAN.md             # Kế hoạch và ma trận kiểm thử
│   ├── DEMO_SCENARIO.md         # Kịch bản diễn tập thuyết trình demo 5-7 phút
│   └── PRESENTATION_SLIDES_OUTLINE.md # Đề cương 13 slide bảo vệ đồ án trước Hội đồng
├── requirements.txt             # Danh sách thư viện Python
└── README.md                    # Hướng dẫn tổng quan dự án
```

---

## 5. Cài đặt & Khởi chạy Nhanh (Quickstart Guide)

### 5.1. Yêu cầu môi trường
- Hệ điều hành: Linux (Ubuntu 22.04+, Debian 12+, Kali Linux, v.v.).
- Python: Phiên bản 3.10 trở lên.

### 5.2. Thiết lập môi trường ảo & cấu hình `.env`

Từ thư mục gốc dự án:

```bash
# 1. Tạo và kích hoạt môi trường ảo Python
python3 -m venv .venv
source .venv/bin/activate

# 2. Cài đặt các thư viện phụ thuộc
pip install --upgrade pip
pip install -r requirements.txt

# 3. Tạo file cấu hình từ mẫu
cp .env.example .env
```

Tạo một API Token bảo mật ngẫu nhiên:

```bash
python3 -c "import secrets; print(secrets.token_urlsafe(32))"
```

Mở `.env` và gán giá trị vừa sinh vào biến `EDR_API_TOKEN`:

```env
EDR_API_TOKEN=your_secure_generated_token_here
EDR_HOST=127.0.0.1
EDR_PORT=5000
EDR_DATABASE_PATH=data/mini_edr.db
EDR_OFFLINE_AFTER_SECONDS=15
```

### 5.3. Khởi chạy Server & Web Dashboard

```bash
python3 -m server.app
```

Khi server khởi động:
- Bộ migration tự động kiểm tra và tạo database SQLite tại `data/mini_edr.db`.
- Server lắng nghe tại `http://127.0.0.1:5000`.
- Kiểm tra trạng thái server:
  ```bash
  curl -i http://127.0.0.1:5000/health
  # Trả về: {"service":"mini-edr-server","status":"ok","version":"0.2.0"}
  ```

### 5.4. Nạp dữ liệu mẫu Demo (Demo Seeder)

Để phục vụ trình diễn và đánh giá đồ án trực quan mà không cần chờ chạy nhiều máy trạm trong thực tế, dự án tích hợp sẵn script nạp dữ liệu mẫu hoàn chỉnh:

```bash
python3 scripts/seed_demo_data.py
```

Script sẽ nạp:
- 3 máy trạm mẫu (`endpoint-kali-soc`, `endpoint-ubuntu-prod`, `endpoint-debian-db`) với trạng thái Online/Offline và thông số CPU/RAM/Disk.
- Danh mục Baseline giám sát FIM cho `/etc/passwd`, `/etc/shadow`, `/etc/sudoers`.
- Snapshot tiến trình chứa tiến trình đáng ngờ `/tmp/nc` (`endpoint-ubuntu-prod`).
- 3 Sự kiện an ninh (`security_events`) và 3 Cảnh báo an ninh tương ứng (1 `CRITICAL` trạng thái `new`, 1 `HIGH` trạng thái `acknowledged`, 1 `MEDIUM` trạng thái `new`).

### 5.5. Khởi chạy Linux Agent

Mở một terminal mới (trong môi trường ảo):

```bash
# Khởi chạy qua entrypoint module:
python3 -m agent
# hoặc:
python3 -m agent.main
```

Agent sẽ lập tức:
1. Thu thập thông tin máy và gửi Heartbeat lên Server.
2. Quét bảng tiến trình `/proc` (9 thuộc tính cốt lõi) và gửi Process Snapshot.
3. Thiết lập baseline FIM ban đầu và theo dõi thay đổi tệp tin với cơ chế Two-phase commit.

### 5.6. Chạy kịch bản tấn công mô phỏng trực tiếp (Attack Simulator)

Hệ thống tích hợp tiện ích mô phỏng tấn công thời gian thực 5 bước phục vụ trình diễn và bảo vệ đồ án:

```bash
# Chế độ trình diễn tương tác từng bước (ấn ENTER để kích hoạt từng bước tấn công):
python3 scripts/simulate_attack_scenario.py

# Hoặc chế độ tự động hóa:
python3 scripts/simulate_attack_scenario.py --auto
```

Kịch bản thực hiện: Đăng ký Endpoint Heartbeat ➔ Tạo FIM Baseline ➔ Tấn công sửa đổi tệp `/tmp/mini_edr_demo/secure_config.conf` ➔ Thực thi tiện ích `/tmp/nc -lvnp 4444` ➔ Hiển thị báo cáo thống kê Alert trên Web Console.

---

## 6. Giao diện Minimal Cyberpunk SOC Web Dashboard

Mở trình duyệt truy cập: **`http://127.0.0.1:5000/dashboard`**

Khi chưa đăng nhập, hệ thống tự động chuyển hướng đến màn hình xác thực chuyên viên SOC (`/login`). Nhập `EDR_API_TOKEN` đã cấu hình để tạo phiên làm việc an toàn.

Giao diện được thiết kế theo phong cách **Minimal Cyberpunk — SOC Command Center** (Deep Navy `#0B1120`, nhấn Cyan `#22D3EE`, phông chữ **Be Vietnam Pro** đóng gói cục bộ 100% offline), bố cục **Sidebar + Topbar + Main Content**, hỗ trợ 4 phân hệ màn hình tiếng Việt chuyên biệt:

1. **Tổng quan SOC (`/dashboard`):**
   - 4 Thẻ KPI: `MONITORED ENDPOINTS`, `SỰ CỐ ĐANG MỞ`, `MỐI ĐE DỌA NGUY HIỂM`, `NHẬT KÝ SỰ KIỆN AN NINH`.
   - 3 Thanh đo tài nguyên trung bình (`AVG CPU UTILIZATION`, `AVG MEMORY UTILIZATION`, `AVG DISK STORAGE`) tự động đổi màu theo ngưỡng (>50% hổ phách, >80% đỏ).
   - Phân bố mức độ nguy hiểm sự cố (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW / INFO`).
   - Bảng Sự cố an ninh gần đây và Nhật ký đo lường sự kiện an ninh.
2. **Máy tính đầu cuối (`/endpoints`):**
   - Bảng quản lý máy trạm kèm bộ lọc trạng thái nhanh (`TẤT CẢ`, `ĐANG HOẠT ĐỘNG`, `NGOẠI TUYẾN`) và ô tìm kiếm theo tên máy/IP/agent ID/OS.
   - Nút **`Kiểm tra`**: Mở Modal nạp top 15 tiến trình tiêu thụ CPU cao nhất và tổng số tệp FIM baseline qua AJAX (`/endpoints/<agent_id>/telemetry`).
3. **Sự cố & Cảnh báo (`/alerts`):**
   - Bảng điều khiển phân loại và xử lý sự cố an ninh (lọc theo Trạng thái, Mức độ, Máy trạm), bảo vệ bằng `X-CSRF-Token`.
   - Nút **`Minh chứng`**: Mở Modal xem chi tiết JSON evidence và các Security Events liên kết (chống DOM XSS).
   - Thao tác trực tiếp không cần reload trang:
     - **`Xác nhận` (ACK):** Tiếp nhận xử lý sự cố.
     - **`Giải quyết` (Resolve):** Mở modal nhập ghi chú khắc phục và đóng cảnh báo.
     - **`Bỏ qua` (Dismiss):** Bỏ qua cảnh báo dương tính giả.
4. **Nhật ký sự kiện (`/events`):**
   - Nhật ký kiểm toán 100 sự kiện an ninh mới nhất (lọc theo Mức độ, Loại sự kiện) kèm nút **`XEM JSON`** để đọc chi tiết evidence.

### Ảnh chụp minh chứng thực tế (Live Demo Screenshots)

Bộ ảnh chụp trực tiếp từ trình duyệt kết nối Flask Server & Linux Agent thật được lưu tại [`docs/assets/demo/`](docs/assets/demo/) và báo cáo chi tiết tại [`docs/DEMO_EXECUTION_REPORT.md`](docs/DEMO_EXECUTION_REPORT.md):

| Tổng quan SOC (`/dashboard`) | Giám sát tiến trình (`Kiểm tra`) | Minh chứng sự cố (`Minh chứng`) |
|---|---|---|
| ![Dashboard Overview](docs/assets/demo/01-dashboard-overview.png) | ![Process Monitoring](docs/assets/demo/03-process-monitoring.png) | ![Alert Evidence](docs/assets/demo/07-alert-evidence.png) |

---

## 7. Động cơ Phát hiện & Quy tắc An ninh (Detection Engine)

Detection Engine cấu hình qua [`config/rules.json`](config/rules.json) và đặc tả chi tiết tại [`detection/RULE_REGISTRY.md`](detection/RULE_REGISTRY.md), gồm **7 quy tắc đơn lẻ** và **1 quy tắc tương quan đa giai đoạn**, ánh xạ theo khung **MITRE ATT&CK**:

| Mã Quy tắc | Tên Quy tắc | Hành vi Giám sát | Mức độ (Score) | MITRE ATT&CK |
|---|---|---|---|---|
| `rule-process-high-cpu` | High CPU Consumption | Tiến trình chiếm dụng CPU $\ge 85.0\%$ (chỉ tạo Security Event khi đơn lẻ) | `MEDIUM` (30) | T1496 |
| `rule-process-high-memory` | High Memory Usage | Tiến trình chiếm dụng RAM $\ge 85.0\%$ (chỉ tạo Security Event khi đơn lẻ) | `MEDIUM` (30) | T1499 |
| `rule-process-suspicious-path` | Process Running from Suspicious Path | Tiến trình thực thi từ thư mục tạm (`/tmp`, `/var/tmp`, `/dev/shm`) | `HIGH` (50) | T1036 |
| `rule-process-hidden-binary` | Hidden Executable Execution | Tiến trình hoặc tệp thực thi có tên/thư mục ẩn bắt đầu bằng `.` | `HIGH` (50) | T1564.001 |
| `rule-proc-shell-spawn` | Suspicious Shell Spawned by Server or Daemon | Shell (`sh`, `bash`, `dash`, `zsh`) sinh ra dưới user dịch vụ hoặc parent (`nginx`, `apache2`, `python3`, `php`, `node`...) | `HIGH` (60) | T1059.004 |
| `rule-fim-sensitive-tampered` | Critical System File Tampering | Sửa/xóa tệp cấu hình nhạy cảm (`/etc/passwd`, `/etc/shadow`, `/etc/sudoers`, `/etc/ssh/sshd_config`, `/etc/pam.d/*`, `/etc/crontab`) | `HIGH` (60) / `CRITICAL` (80) | T1565.001 / T1098 |
| `rule-fim-dropped-binary` | Dropped Binary in Temporary Directory | Tạo tệp mới trong thư mục tạm (`/tmp`, `/var/tmp`, `/dev/shm`) | `MEDIUM` (40) | T1105 |
| `rule-correlated-multistage` | Multi-Stage Suspicious Activity | Tương quan $\ge 2$ yếu tố trên cùng tiến trình (hoặc FIM drop + exec trong 300s) đạt $\ge 75$ điểm | `HIGH` (75–84) / `CRITICAL` ($\ge 85$) | Tổng hợp |

**Cơ chế Tính điểm Rủi ro (Correlation & Risk Scoring):**
- Động cơ phân tích tương quan (`detection/correlation.py`) phân tích đa sự kiện trong khung thời gian trượt (`time_window_seconds = 300s`), sử dụng định danh `pid:process_name:start_time` để chống nhầm lẫn khi Linux tái sử dụng PID.
- Khi có ít nhất 2 yếu tố vi phạm và tổng điểm rủi ro đạt ngưỡng `min_correlation_score >= 75` (trên thang 100), hệ thống sinh một cảnh báo tổng hợp (`rule-correlated-multistage`) ở mức `HIGH` (75–84) hoặc `CRITICAL` ($\ge 85$) kèm bảng Evidence gom tụ đầy đủ.

---

## 8. Vòng đời Xử lý Sự cố (Incident Lifecycle)

Vòng đời cảnh báo tuân thủ nghiêm ngặt máy trạng thái hữu hạn với cơ chế bảo toàn mức độ nghiêm trọng (Non-downgrade severity):

```text
       ┌───────────┐
       │    NEW    │◄─── Sinh ra từ Detection Engine (hoặc mở lại khi có vi phạm mới)
       └─────┬─────┘
             │
      ┌──────┴──────┐
      │             │
      ▼             ▼
┌────────────┐┌────────────┐
│ACKNOWLEDGED││  RESOLVED  │◄─── Dismiss (False Positive)
└─────┬──────┘└────────────┘
      │             ▲
      └─────────────┘
      Resolve (Fix Applied)
```

- **Non-downgrade Severity:** Khi sự kiện tái diễn trên cùng alert key, mức độ nghiêm trọng chỉ được leo thang hoặc giữ nguyên theo thứ bậc: `info < low < medium < high < critical`.
- **Alert Reopening:** Nếu sự kiện vi phạm tiếp tục xuất hiện sau khi cảnh báo đã được đánh dấu `resolved`, trạng thái sẽ tự động được mở lại về `new` và xóa ghi chú giải quyết cũ.
- **Idempotency:** Các thao tác thừa nhận (`acknowledge`), giải quyết (`resolve`), bỏ qua (`dismiss`) đảm bảo tính lũy thừa, không ghi đè timestamp ban đầu.

---

## 9. Bảo mật & Gia cố Hệ thống (Security Hardening)

- **Authentication:** Mọi API `/api/v1/*` bắt buộc có Bearer Token ($\ge 32$ ký tự). Khi chạy môi trường production, Application Factory chặn khởi động nếu token yếu hoặc trùng chuỗi placeholder.
- **Web Console Session & CSRF:** Giao diện điều hành yêu cầu xác thực phiên (`/login`). Mọi thao tác thay đổi trạng thái Alert (`ACK`, `RESOLVE`, `DISMISS`) đều yêu cầu `X-CSRF-Token` bảo vệ chống tấn công CSRF.
- **Token Redaction:** Token được so khớp an toàn qua `hmac.compare_digest()` và ẩn giấu tự động trong toàn bộ hệ thống log nhằm tránh rò rỉ credential.
- **SQL Injection Defense:** 100% câu truy vấn sử dụng parameterized SQL trong tầng DAL Repositories. Đã vượt qua bộ probe SQL Injection nâng cao.
- **DOM XSS Defense:** Toàn bộ dữ liệu hiển thị trên Web Console đều được lọc qua hàm `escapeHtml()` ở Frontend và cơ chế autoescape của Jinja2. Các inline event attributes (`onclick`) được thay thế hoàn toàn bằng event delegation an toàn.
- **FIM Data Integrity & TOCTOU Protection:** Thuật toán FIM sử dụng `os.lstat()` và kiểm tra `stat.S_ISLNK()` ngăn chặn triệt để tấn công vượt quyền qua liên kết tượng trưng (Symlink Traversal), đồng thời áp dụng Two-phase commit (chỉ cập nhật baseline sau khi sự kiện gửi thành công) để chống mất mát dữ liệu khi đứt mạng.
- **Payload Bound:** Cấu hình `EDR_MAX_CONTENT_LENGTH = 16 MiB` mặc định cho phép tiếp nhận an toàn các snapshot tiến trình lớn mà không bị ngắt quãng.
- **Database Resilience:** SQLite chạy chế độ WAL mode, `PRAGMA foreign_keys = ON`, `busy_timeout = 10000ms`.

---

## 10. Kiểm thử Hệ thống (Testing & Verification)

Dự án sở hữu bộ kiểm thử tự động toàn diện gồm **303 ca kiểm thử** bao phủ toàn bộ các tầng kiến trúc từ Unit, Integration, Security, Threat Simulation đến E2E:

```bash
# Kích hoạt môi trường và chạy toàn bộ kiểm thử
.venv/bin/pytest -v
```

Kết quả thực nghiệm:
```text
============================= 303 passed in 19.04s =============================
```

Chạy riêng từng bộ kiểm thử chuyên biệt:
```bash
# Kiểm thử Nghiệm thu Độc lập Toàn diện (Spool FIFO, Crash Recovery, Timestomping, DOM XSS, Pruning)
.venv/bin/pytest tests/test_final_verification.py

# Kiểm thử Bảo mật Web (Open Redirect, CSRF Login/Logout, DOM XSS, Cookie Flags)
.venv/bin/pytest tests/test_web_security_p1.py

# Kiểm thử FIM Reliability (TOCTOU Symlink Defense, Persistent SQLite Spool)
.venv/bin/pytest tests/test_fim_reliability_p2.py

# Kiểm thử Động cơ Phát hiện (PID Reuse, Detection-to-Event Mapping, Parent Resolution)
.venv/bin/pytest tests/test_detection_correctness_p3.py

# Kiểm thử Toàn vẹn Dữ liệu (Canonical Hash Deduplication, 409 Conflict, Bulk Chunking)
.venv/bin/pytest tests/test_data_integrity_p4.py

# Kiểm thử Kiểm soát Tài nguyên & Độ tin cậy (Payload Limits, Field Bounds, DB Pruning)
.venv/bin/pytest tests/test_resource_reliability_p5.py

# Kiểm thử Hồi quy Toàn diện & Tự động hóa Kịch bản Tấn công (E2E & Attack Simulator)
.venv/bin/pytest tests/test_full_regression_p6.py tests/test_full_system_e2e.py tests/test_phase4_e2e.py
```

---

## 11. Tài liệu Kỹ thuật Chi tiết (Documentation)

Dự án cung cấp bộ tài liệu kiến trúc và đặc tả chi tiết trong thư mục `docs/` và `audit/`:

- ⚡ **[docs/QUICK_DEMO_GUIDE.md](docs/QUICK_DEMO_GUIDE.md):** Tài liệu hướng dẫn vận hành và trình diễn nhanh Mini EDR trong 5–7 phút (Quick Demo & Operation Guide).
- 📸 **[docs/DEMO_EXECUTION_REPORT.md](docs/DEMO_EXECUTION_REPORT.md):** Báo cáo thực thi demo trực tiếp và bộ 11 ảnh chụp màn hình minh chứng thực tế ([`docs/assets/demo/`](docs/assets/demo/)).
- 📘 **[docs/USER_GUIDE_DEMO.md](docs/USER_GUIDE_DEMO.md):** Tài liệu hướng dẫn cài đặt, vận hành Web Dashboard, thực hành demo các chức năng và kịch bản báo cáo nhanh 5–7 phút (bằng tiếng Việt).
- ✅ **[docs/USER_GUIDE_ACCEPTANCE_REPORT.md](docs/USER_GUIDE_ACCEPTANCE_REPORT.md):** Báo cáo nghiệm thu cuối cùng tài liệu hướng dẫn và kết quả kiểm thử End-to-End 10/10 bước.
- 🎓 **[docs/THESIS_DEFENSE_QA.md](docs/THESIS_DEFENSE_QA.md):** Cẩm nang 8 câu hỏi phản biện học thuật chuyên sâu (Giải trình tại sao chọn pure Python thay vì eBPF, tại sao chọn SQLite WAL thay vì PostgreSQL, cách khắc phục TOCTOU symlink race, xử lý PID reuse, và phân tích biên FP/FN).
- 📐 **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md):** Kiến trúc hệ thống toàn diện, sơ đồ ERD chi tiết, các sequence diagrams luồng dữ liệu, và phân tích thiết kế.
- 📜 **[docs/DATA_CONTRACT.md](docs/DATA_CONTRACT.md):** Đặc tả Common Telemetry Envelope 1.0, cấu trúc 9 thuộc tính tiến trình, cấu trúc FIM payload, timestamp ownership, và validator bounds.
- 📡 **[docs/API_SPECIFICATION.md](docs/API_SPECIFICATION.md):** Chi tiết toàn bộ REST APIs, Web Console Session Auth, CSRF Protection, HTTP status codes, và mã lỗi.
- 🧪 **[docs/TEST_PLAN.md](docs/TEST_PLAN.md):** Kế hoạch kiểm thử, phạm vi, kịch bản chi tiết và ma trận nghiệm thu test cases.
- 🎬 **[docs/DEMO_SCENARIO.md](docs/DEMO_SCENARIO.md):** Kịch bản kịch tính 5 bước và lời thoại chi tiết diễn tập bảo vệ trước Hội đồng chấm thi (5–7 phút).
- 📊 **[docs/PRESENTATION_SLIDES_OUTLINE.md](docs/PRESENTATION_SLIDES_OUTLINE.md):** Đề cương 13 slide chuẩn học thuật tóm tắt toàn bộ nghiên cứu và công trình đồ án.
- 📋 **[audit/FINAL_ACADEMIC_ACCEPTANCE_REPORT.md](audit/FINAL_ACADEMIC_ACCEPTANCE_REPORT.md):** Báo cáo nghiệm thu học thuật cuối cùng với kết luận **ACCEPTED WITH DOCUMENTED LIMITATIONS**.
- 🗺️ **[Lo_trinh_trien_khai_Mini_EDR_Linux.md](Lo_trinh_trien_khai_Mini_EDR_Linux.md):** Lộ trình 10 giai đoạn phát triển và nghiệm thu đề tài.

---

## 12. Khóa Phạm vi Đề tài & Giới hạn Học thuật (Scope Lock & Academic Boundaries)

Nhằm đảm bảo tính tập trung, đúng đắn và khả thi cao nhất của một đồ án môn học Python / An toàn thông tin, dự án áp dụng nguyên tắc **Scope Lock**:

1. **Phát hiện Dựa trên Quy tắc (Rule-Based Detection):** Hệ thống ưu tiên tính minh bạch, giải thích được (Explainable AI / Detection logic), không đưa vào các mô hình Machine Learning hộp đen không thể kiểm chứng trong lab.
2. **Giới hạn Môi trường Linux:** Tập trung chuyên sâu vào giám sát kernel Linux qua `/proc`, POSIX file system (`os.lstat`), không phân tán nguồn lực sang Windows/macOS.
3. **Quy mô Môi trường Lab:** Được thiết kế tối ưu cho mô hình phòng thí nghiệm và hệ thống mạng nội bộ quy mô vừa và nhỏ; sử dụng xác thực Bearer Token dùng chung và SQLite ở chế độ WAL.
4. **Không Tự động Diệt Tiến trình (No Automatic Process Killing):** Để đảm bảo an toàn tuyệt đối cho hệ điều hành của người chấm thi trong buổi bảo vệ, hệ thống chỉ cảnh báo và đề xuất hành động cho quản trị viên (SOC Operator), không tự ý kill process hay cô lập tệp ngoài tầm kiểm soát.
5. **Không Mở rộng Enterprise Bloat:** Không tự ý bổ sung các thành phần phức tạp không cần thiết cho đồ án Python như Kubernetes, Celery, Redis, PostgreSQL, eBPF kernel drivers, hoặc Enterprise SIEM.
6. **Chính sách Thả rơi FIFO Hàng đợi Spool khi Quá tải:** Trong trường hợp mất mạng kéo dài làm vượt quá `max_spool_size` (1.000 sự kiện), spool sẽ giải phóng sự kiện unacknowledged cũ nhất theo FIFO để bảo vệ tài nguyên ổ đĩa máy trạm.
7. **Bắt buộc Băm lại Tệp Nhạy cảm:** Các tệp cấu hình hệ thống trọng yếu (`/etc/passwd`, `/etc/shadow`, `/etc/sudoers`, `/etc/crontab`, v.v.) luôn được tính lại SHA-256 trên mỗi chu kỳ để triệt tiêu thủ đoạn qua mặt bằng timestomping.
