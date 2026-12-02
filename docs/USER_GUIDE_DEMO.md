# HƯỚNG DẪN SỬ DỤNG VÀ DEMO HỆ THỐNG MINI EDR FOR LINUX

**Tài liệu:** Hướng dẫn Vận hành, Sử dụng Web Dashboard và Kịch bản Trình diễn (User Guide & Demo)  
**Đối tượng sử dụng:** Sinh viên bảo vệ đồ án, Giảng viên hướng dẫn/đánh giá, Người mới tiếp cận hệ thống  
**Phạm vi:** Đồ án học thuật Mini Endpoint Detection and Response (EDR) trên Linux  

---

## Mục lục

- [PHẦN I – GIỚI THIỆU HỆ THỐNG](#phần-i--giới-thiệu-hệ-thống)
  - [1. Tổng quan](#1-tổng-quan)
  - [2. Các chức năng chính](#2-các-chức-năng-chính)
- [PHẦN II – KIẾN TRÚC VÀ LUỒNG HOẠT ĐỘNG](#phần-ii--kiến-trúc-và-luồng-hoạt-động)
  - [3. Kiến trúc tổng thể](#3-kiến-trúc-tổng-thể)
  - [4. Luồng xử lý một sự kiện đáng ngờ](#4-luồng-xử-lý-một-sự-kiện-đáng-ngờ)
- [PHẦN III – CÀI ĐẶT VÀ KHỞI CHẠY](#phần-iii--cài-đặt-và-khởi-chạy)
  - [5. Điều kiện môi trường](#5-điều-kiện-môi-trường)
  - [6. Cài đặt hệ thống](#6-cài-đặt-hệ-thống)
  - [7. Khởi chạy Flask Server](#7-khởi-chạy-flask-server)
  - [8. Khởi chạy Linux Agent](#8-khởi-chạy-linux-agent)
  - [9. Khởi chạy Dashboard](#9-khởi-chạy-dashboard)
- [PHẦN IV – HƯỚNG DẪN SỬ DỤNG DASHBOARD](#phần-iv--hướng-dẫn-sử-dụng-dashboard)
  - [10. Overview – Tổng quan](#10-overview--tổng-quan)
  - [11. Endpoints – Quản lý máy tính đầu cuối](#11-endpoints--quản-lý-máy-tính-đầu-cuối)
  - [12. Alerts – Quản lý cảnh báo](#12-alerts--quản-lý-cảnh-báo)
  - [13. Events – Nhật ký sự kiện](#13-events--nhật-ký-sự-kiện)
- [PHẦN V – THỰC HIỆN DEMO CÁC CHỨC NĂNG](#phần-v--thực-hiện-demo-các-chức-năng)
  - [14. Kịch bản 1 – Endpoint Monitoring](#14-kịch-bản-1--endpoint-monitoring)
  - [15. Kịch bản 2 – Process Monitoring](#15-kịch-bản-2--process-monitoring)
  - [16. Kịch bản 3 – File Integrity Monitoring](#16-kịch-bản-3--file-integrity-monitoring)
  - [17. Kịch bản 4 – Rule-Based Detection](#17-kịch-bản-4--rule-based-detection)
  - [18. Kịch bản 5 – Alert Lifecycle](#18-kịch-bản-5--alert-lifecycle)
  - [19. Kịch bản 6 – Endpoint Offline / Online](#19-kịch-bản-6--endpoint-offline--online)
- [PHẦN VI – KỊCH BẢN BÁO CÁO NHANH 5–7 PHÚT](#phần-vi--kịch-bản-báo-cáo-nhanh-57-phút)
  - [20. Demo Flow](#20-demo-flow)
  - [21. Chuẩn bị trước buổi demo](#21-chuẩn-bị-trước-buổi-demo)
  - [22. Demo bằng dữ liệu mẫu](#22-demo-bằng-dữ-liệu-mẫu)
- [PHẦN VII – XỬ LÝ SỰ CỐ VÀ GIỚI HẠN](#phần-vii--xử-lý-sự-cố-và-giới-hạn)
  - [23. Troubleshooting](#23-troubleshooting)
  - [24. Giới hạn hệ thống](#24-giới-hạn-hệ-thống)

---

## PHẦN I – GIỚI THIỆU HỆ THỐNG

### 1. Tổng quan

**Mini EDR for Linux** là hệ thống giám sát và phát hiện mối đe dọa đầu cuối (**Endpoint Detection and Response – EDR**) quy mô học thuật, được phát triển bằng ngôn ngữ Python dành riêng cho môi trường hệ điều hành Linux (Ubuntu, Debian, Kali Linux).

- **Bài toán hệ thống giải quyết:** Trên máy chủ hoặc máy trạm Linux trong phòng thí nghiệm (lab), quản trị viên cần quan sát tập trung trạng thái hoạt động, danh sách tiến trình đang chạy, sự thay đổi trái phép trên các tệp hệ thống quan trọng, đồng thời nhận cảnh báo khi xuất hiện dấu hiệu bất thường thay vì phải kiểm tra thủ công từng máy bằng dòng lệnh.
- **Thành phần được giám sát:**
  - Thông tin máy trạm và tài nguyên hệ thống: Tên máy (`hostname`), địa chỉ IP, hệ điều hành, CPU, RAM, ổ đĩa, thời gian hoạt động (`uptime`).
  - Tiến trình Linux (Process): Lấy từ hệ thống tiến trình thông qua thư viện `psutil` (đọc từ `/proc`).
  - Tính toàn vẹn tệp tin (**FIM – File Integrity Monitoring**): Theo dõi tạo mới, chỉnh sửa, xóa tệp bằng mã băm **SHA-256** (thuật toán băm mật mã học 256-bit).
- **Hành vi được phát hiện và cảnh báo:**
  - Tiến trình tiêu thụ CPU hoặc RAM vượt ngưỡng cấu hình ($\ge 85.0\%$).
  - Tiến trình chạy từ thư mục tạm hoặc thư mục dễ bị lợi dụng (`/tmp`, `/var/tmp`, `/dev/shm`).
  - Tiến trình hoặc tệp thực thi ẩn (tên bắt đầu bằng dấu `.`).
  - Shell tương tác (`sh`, `bash`, `dash`, `zsh`) được sinh ra dưới ngữ cảnh dịch vụ web hoặc daemon (`www-data`, `nginx`, `apache2`, `python3`, v.v.).
  - Tệp mới được tạo trong thư mục tạm hoặc tệp cấu hình nhạy cảm bị sửa/xóa.
  - Chuỗi hành vi nhiều bước (Multi-stage Correlation) kết hợp giữa FIM và Process trong cửa sổ thời gian 300 giây.
- **Đối tượng sử dụng:** Sinh viên vận hành và trình diễn đồ án; Giảng viên đánh giá chức năng; Người mới tìm hiểu kiến trúc EDR ở mức user-space (không can thiệp kernel eBPF). Hệ thống được thiết kế cho môi trường lab, **không phải** sản phẩm EDR thương mại cấp doanh nghiệp.

---

### 2. Các chức năng chính

1. **Giám sát Máy trạm (Endpoint Monitoring):**
   - Thu thập và hiển thị `hostname`, `ip_address`, `os`, chỉ số CPU%, RAM%, Disk% và `uptime_seconds`.
   - Gửi **Heartbeat** (tín hiệu duy trì kết nối) định kỳ mặc định mỗi **5 giây** (`EDR_HEARTBEAT_INTERVAL=5.0`).
   - Tự động xác định trạng thái `online` / `offline` dựa trên ngưỡng `EDR_OFFLINE_AFTER_SECONDS` (mặc định **15 giây** không nhận được heartbeat).
   - *Người dùng làm được gì:* Theo dõi toàn bộ máy trạm đang kết nối tại một nơi, phát hiện máy bị ngắt kết nối hoặc quá tải tài nguyên.

2. **Giám sát Tiến trình (Process Monitoring):**
   - Thu thập **Process Snapshot** (ảnh chụp danh sách tiến trình tại một thời điểm) mặc định mỗi **10 giây** (`EDR_PROCESS_SCAN_INTERVAL=10.0`).
   - Trích xuất các thuộc tính: `pid`, `ppid` (Parent PID), `process_name`, `parent_name`, `username`, `exe_path` (đường dẫn tệp thực thi), `cpu_percent`, `memory_percent`, `rss_bytes`, `process_started_at`.
   - *Người dùng làm được gì:* Mở cửa sổ **Kiểm tra** máy trạm trên Dashboard để xem top 15 tiến trình đang tiêu tốn CPU nhiều nhất và đường dẫn thực thi của chúng.

3. **Giám sát Toàn vẹn Tệp tin (FIM – File Integrity Monitoring):**
   - Quét định kỳ mặc định mỗi **30 giây** (`EDR_FIM_SCAN_INTERVAL=30.0`) các thư mục cấu hình trong `EDR_MONITORED_PATHS` (mặc định: `/etc,/bin,/tmp`).
   - Thiết lập **File Baseline** (hồ sơ gốc chứa SHA-256, kích thước, thời gian sửa đổi `mtime_ns`, quyền `file_mode`), phát hiện **File Create** (`fim_file_created`), **File Modify** (`fim_file_modified`), và **File Delete** (`fim_file_deleted`).
   - Bỏ qua liên kết tượng trưng (symlink) bằng `os.lstat()` và `os.O_NOFOLLOW` để phòng chống tấn công **TOCTOU** (*Time-of-Check to Time-of-Use* – thay đổi tệp giữa lúc kiểm tra và lúc đọc).
   - Lưu trữ sự kiện vào hàng đợi SQLite cục bộ (**Local Event Spool**, mặc định tối đa 1.000 sự kiện) khi mất mạng và tự đồng bộ lại khi kết nối phục hồi.
   - *Người dùng làm được gì:* Theo dõi lịch sử tạo/sửa/xóa tệp trong Nhật ký sự kiện (`/events`) và phát hiện hành vi thả mã độc vào `/tmp` hoặc sửa tệp cấu hình.

4. **Phát hiện Dựa trên Quy tắc (Rule-Based Detection & Correlation):**
   - Đánh giá telemetry dựa trên tệp cấu hình [`config/rules.json`](../config/rules.json) với 7 quy tắc đơn lẻ và 1 quy tắc tương quan (`rule-correlated-multistage`).
   - Hỗ trợ: High CPU, High Memory, Suspicious Process Path, Hidden Binary, Interactive Shell Spawn, Sensitive File Tampering, Dropped Binary in Temp Dir, và **Correlation Engine** (tổng hợp điểm rủi ro `0–100` trong cửa sổ thời gian 300 giây, chống nhầm lẫn khi Linux tái sử dụng PID nhờ định danh `pid:process_name:start_time`).
   - *Người dùng làm được gì:* Nhận cảnh báo tự động kèm mức độ nghiêm trọng (`info`, `low`, `medium`, `high`, `critical`), mã MITRE ATT&CK và bằng chứng giải thích được.

5. **Quản lý Cảnh báo (Alert Management / Incident Triage):**
   - Hỗ trợ vòng đời trạng thái: `new` (Mới) $\rightarrow$ `acknowledged` (Đang xử lý) $\rightarrow$ `resolved` (Đã giải quyết).
   - Hỗ trợ **Dismiss** (bỏ qua cảnh báo giả – False Positive, đưa trạng thái về `resolved` kèm ghi chú mặc định hoặc tùy chỉnh).
   - Cho phép xem **Evidence** (bằng chứng JSON và các Security Event liên kết) và lưu **Resolution Note** (ghi chú khắc phục).
   - *Người dùng làm được gì:* Phân loại, tiếp nhận, điều tra nguyên nhân và đóng sự cố trực tiếp trên giao diện web.

6. **Web Dashboard & Thống kê:**
   - Giao diện **Minimal Cyberpunk – SOC Command Center** sử dụng phông chữ **Be Vietnam Pro** đóng gói cục bộ (hoạt động hoàn toàn offline, không cần Internet).
   - Cung cấp 4 phân hệ: Tổng quan (`/dashboard`), Máy tính đầu cuối (`/endpoints`), Sự cố & Cảnh báo (`/alerts`), Nhật ký sự kiện (`/events`).

---

## PHẦN II – KIẾN TRÚC VÀ LUỒNG HOẠT ĐỘNG

### 3. Kiến trúc tổng thể

Hệ thống hoạt động theo mô hình Client–Server phân tán:

`Linux Endpoint → Linux Agent → Flask API Server → SQLite (WAL) → Detection Engine → Web Dashboard`

```mermaid
flowchart LR
    subgraph EP["Linux Endpoint (Máy trạm được giám sát)"]
        SC["System Collector\n(CPU, RAM, Disk, IP, OS)"]
        PC["Process Collector\n(psutil /proc)"]
        FIM["FIM Monitor\n(SHA-256, O_NOFOLLOW)"]
        SP["Local Event Spool\n(SQLite queue)"]
        AC["Agent HTTP Client\n(Bearer Token, Retry)"]
        SC --> AC
        PC --> AC
        FIM --> SP --> AC
    end

    subgraph SRV["Flask API Server (Trung tâm xử lý)"]
        API["REST API (/api/v1/*)\nAuth, UTF-8, Bounds, Canonical Dedup"]
        DAL["Repositories (DAL)\nParameterized SQL"]
        DB[("SQLite3 WAL Mode\nmini_edr.db")]
        DE["Detection & Correlation Engine\n(config/rules.json)"]
        WEB["Web Blueprint\n(Session Auth + CSRF)"]

        API --> DAL
        DAL --> DB
        API --> DE
        DE --> DAL
        DB --> WEB
    end

    AC -- "HTTP POST JSON\n(Envelope 1.0)" --> API
    WEB -- "HTML / JSON AJAX" --> UI["Web Dashboard\n(/dashboard, /endpoints, /alerts, /events)"]
```

**Trách nhiệm từng thành phần:**
- **Linux Endpoint & Linux Agent (`agent/`):** Thu thập số liệu phần cứng, danh sách tiến trình, băm tệp tin FIM; đóng gói bản tin theo chuẩn *Common Telemetry Envelope 1.0* (gồm `schema_version`, `message_id` UUID v4, `agent_id`, `collected_at`, `payload`) và gửi về Server qua HTTP.
- **Flask API Server (`server/routes.py`, `server/app.py`):** Tiếp nhận dữ liệu tại `/api/v1/*`, xác thực Bearer Token bằng `hmac.compare_digest()`, kiểm tra kích thước payload (tối đa `16 MiB` mặc định), kiểm tra mã hóa UTF-8, chống trùng lặp bản tin bằng Canonical JSON SHA-256 (`message_id` + `payload_hash`).
- **SQLite (`server/db.py`, `server/repositories/`):** Lưu trữ bền vững với chế độ **WAL** (*Write-Ahead Logging* – cho phép đọc và ghi đồng thời), bật ràng buộc khóa ngoại (`PRAGMA foreign_keys = ON`) và `busy_timeout = 10000` ms.
- **Detection Engine (`detection/`):** Phân tích từng Process Snapshot và FIM Security Event theo `config/rules.json`, tính điểm rủi ro và sinh bản ghi trong bảng `security_events` và `alerts`.
- **Web Dashboard (`server/web.py`, `templates/`, `static/`):** Cung cấp giao diện điều hành SOC được bảo vệ bởi đăng nhập Session (`/login`) và mã chống giả mạo yêu cầu **CSRF** (*Cross-Site Request Forgery*).

---

### 4. Luồng xử lý một sự kiện đáng ngờ

```mermaid
sequenceDiagram
    participant E as Linux Endpoint
    participant A as Linux Agent
    participant S as Flask API Server
    participant D as SQLite DB
    participant DE as Detection Engine
    participant W as Web Dashboard & SOC

    A->>E: 1. Thu thập Process (/proc) & Quét FIM (SHA-256)
    A->>A: 2. Phát hiện thay đổi tệp -> Lưu vào Local Spool
    A->>S: 3. POST /api/v1/events hoặc /api/v1/telemetry/processes
    S->>S: 4. Xác thực Bearer Token, Payload Bounds, Deduplication
    S->>D: 5. Lưu Snapshot / Security Event (source="agent")
    S->>DE: 6. Kích hoạt Detection Engine đánh giá Rule
    DE->>D: 7. Ghi Detection Security Event (source="detection") & tạo/cập nhật Alert
    W->>D: 8. Người dùng mở /alerts hoặc /dashboard -> Truy vấn Alert & Evidence
    W->>S: 9. Người dùng bấm ACK / RESOLVE (kèm X-CSRF-Token) -> Cập nhật trạng thái
```

**Phân biệt `Security Event` và `Alert`:**

| Tiêu chí | `Security Event` (Sự kiện an ninh) | `Alert` (Cảnh báo sự cố) |
|---|---|---|
| **Bản chất** | Nhật ký kỹ thuật thô hoặc kết quả khớp một quy tắc đơn lẻ ở mức sự kiện | Sự cố an ninh đã được tổng hợp/nâng cấp để chuyên viên SOC trực tiếp xử lý |
| **Nguồn tạo (`source`)** | Có thể từ `agent` (ví dụ `fim_file_created`, `fim_file_modified`) hoặc từ `detection` (khi rule khớp trên tiến trình) | Chỉ do **Detection Engine** tạo và quản lý phía Server (Agent không được tạo trực tiếp Alert) |
| **Vòng đời xử lý** | Không có trạng thái triage (chỉ ghi nhận lịch sử bất biến) | Có vòng đời: `new` $\rightarrow$ `acknowledged` $\rightarrow$ `resolved` (hỗ trợ `dismiss` và tự mở lại nếu tái diễn) |
| **Quan hệ liên kết** | Một hoặc nhiều Security Event được liên kết vào một Alert qua bảng `alert_events` | Mỗi Alert gom nhóm các Event đóng góp thông qua `alert_key` để tránh tạo cảnh báo trùng lặp |

---

## PHẦN III – CÀI ĐẶT VÀ KHỞI CHẠY

### 5. Điều kiện môi trường

Theo mã nguồn hiện tại trong `README.md`, `requirements.txt` và `agent/`:

- **Hệ điều hành hỗ trợ:** Linux (Ubuntu 22.04+, Debian 12+, Kali Linux hoặc bản phân phối Linux hỗ trợ `/proc` và `/etc/os-release`).
- **Phiên bản Python:** Python **3.10 trở lên** (trong mã nguồn `agent/system_collector.py` sử dụng `platform.freedesktop_os_release()`, có từ Python 3.10).
- **Package hệ thống (nếu thiếu khi tạo venv):** `python3`, `python3-venv`, `python3-pip`, `curl`, `sqlite3` (tuỳ chọn để kiểm tra DB trực tiếp).
- **Thư viện Python (`requirements.txt`):**
  - `Flask==3.1.3`, `Werkzeug==3.1.9`, `Jinja2==3.1.6`, `itsdangerous==2.2.0`, `click==8.5.0`, `blinker==1.9.0`, `MarkupSafe==3.0.4`
  - `psutil==7.2.2`
  - `python-dotenv==1.2.4`
  - `pytest==9.1.1` (phục vụ chạy test)
- **Quyền truy cập tệp cần giám sát:**
  - Chạy với user thường: Agent vẫn thu thập được thông số máy, phần lớn tiến trình user và các tệp có quyền đọc trong `/tmp`, `/bin`, `/etc`.
  - Lưu ý: Một số tệp nhạy cảm như `/etc/shadow` hoặc thông tin `exe_path` của tiến trình thuộc user `root` có thể bị `PermissionError` / `AccessDenied` nếu chạy Agent bằng user thường (Agent tự bỏ qua an toàn mà không crash; muốn giám sát đầy đủ các tệp chỉ root đọc được thì chạy Agent bằng quyền `root`/`sudo`).
- **Kết nối mạng giữa Agent và Server:** Giao thức HTTP (TCP cổng `5000` mặc định). Nếu chạy trên 2 máy khác nhau, máy chạy Agent phải kết nối được tới IP và cổng của máy chạy Server (kiểm tra tường lửa `ufw` hoặc VM network).
- **SQLite:** Tệp cơ sở dữ liệu đặt tại `data/mini_edr.db` (tạo thêm 2 tệp tạm `-wal` và `-shm` khi chạy WAL mode). Dung lượng cần thiết phụ thuộc lưu lượng telemetry, ở mức phòng lab chỉ tốn vài MB đến vài chục MB.

---

### 6. Cài đặt hệ thống

Thực hiện tuần tự các bước sau trên terminal Linux:

#### Bước 6.1. Clone repository và đi vào thư mục dự án
- **Mục đích:** Tải mã nguồn dự án về máy.
- **Lệnh thực hiện:**
  ```bash
  git clone https://github.com/r00tK1ngX/mini-edr-linux.git
  cd mini-edr-linux
  ```
- **Kết quả mong đợi:** Terminal đang nằm trong thư mục gốc `mini-edr-linux` chứa các thư mục `agent/`, `server/`, `detection/`, `templates/`, `static/`.
- **Lỗi phổ biến:** `git: command not found` $\rightarrow$ Cài git (`sudo apt update && sudo apt install -y git`).

#### Bước 6.2. Tạo và kích hoạt Python Virtual Environment
- **Mục đích:** Cô lập thư viện Python của dự án, tránh xung đột với gói hệ thống trên Ubuntu/Kali/Debian.
- **Lệnh thực hiện:**
  ```bash
  python3 -m venv .venv
  source .venv/bin/activate
  ```
- **Kết quả mong đợi:** Dấu nhắc dòng lệnh xuất hiện tiền tố `(.venv)`. Kiểm tra `which python3` sẽ trỏ tới `.../mini-edr-linux/.venv/bin/python3`.
- **Lỗi phổ biến:** `No module named venv` $\rightarrow$ Cài gói venv (`sudo apt install -y python3-venv`).

#### Bước 6.3. Cài đặt Python Dependencies
- **Mục đích:** Cài đặt Flask, psutil, python-dotenv, pytest theo đúng phiên bản trong `requirements.txt`.
- **Lệnh thực hiện:**
  ```bash
  pip install --upgrade pip
  pip install -r requirements.txt
  ```
- **Kết quả mong đợi:** Cài đặt thành công không báo lỗi đỏ; chạy `python3 -c "import flask, psutil, dotenv; print('OK')"` in ra `OK`.
- **Lỗi phổ biến:** Lỗi `externally-managed-environment` $\rightarrow$ Do chưa kích hoạt `.venv` ở bước 6.2.

#### Bước 6.4. Thiết lập tệp cấu hình `.env` và sinh API Token
- **Mục đích:** Cấu hình tham số chạy Server và Agent. Theo `server/app.py`, khi không ở chế độ test, `EDR_API_TOKEN` **bắt buộc dài tối thiểu 32 ký tự** và không được giữ nguyên chuỗi mẫu `replace-with-a-long-random-token`.
- **Lệnh thực hiện:**
  ```bash
  cp .env.example .env
  python3 -c "import secrets; print(secrets.token_urlsafe(32))"
  ```
  Sao chép chuỗi token vừa sinh được, mở tệp `.env` (bằng `nano .env` hoặc `vim .env`) và cập nhật dòng `EDR_API_TOKEN`:
  ```env
  EDR_API_TOKEN=<dan-chuoi-token-vua-sinh-vao-day>
  EDR_DATABASE_PATH=data/mini_edr.db
  EDR_OFFLINE_AFTER_SECONDS=15
  EDR_HOST=127.0.0.1
  EDR_PORT=5000
  ```
- **Kết quả mong đợi:** Tệp `.env` tồn tại ở thư mục gốc và có `EDR_API_TOKEN` đủ 32+ ký tự.
- **Lỗi phổ biến:** `ValueError: EDR_API_TOKEN is missing or too weak` khi khởi chạy Server $\rightarrow$ Kiểm tra lại độ dài token trong `.env`.

#### Bước 6.5. Khởi tạo cơ sở dữ liệu (Database & Migrations)
- **Mục đích:** Tạo tệp `data/mini_edr.db` và áp dụng các file SQL migration trong `server/migrations/sql/`.
- **Cơ chế thực tế:** Khi khởi chạy Flask Server (`python3 -m server.app`), hàm `create_app()` tự động gọi `init_db(app.config["DATABASE_PATH"])` để tạo bảng và chạy toàn bộ migration. Bạn không cần chạy lệnh migration rời rạc.

---

### 7. Khởi chạy Flask Server

- **Host và Port thực tế:** Đọc từ biến môi trường `EDR_HOST` (mặc định `127.0.0.1`) và `EDR_PORT` (mặc định `5000`).
- **Lệnh khởi chạy (tại Terminal 1, đã kích hoạt `.venv`):**
  ```bash
  cd /path/to/mini-edr-linux
  source .venv/bin/activate
  python3 -m server.app
  ```
- **Kết quả mong đợi trên Terminal 1:**
  ```text
   * Serving Flask app 'server.app'
   * Debug mode: off
   * Running on http://127.0.0.1:5000
  ```
- **Kiểm tra Server và Health API (mở Terminal 2):**
  ```bash
  curl -i http://127.0.0.1:5000/health
  ```
  *Kết quả mong đợi:*
  ```http
  HTTP/1.1 200 OK
  Content-Type: application/json
  ...
  {"service":"mini-edr-server","status":"ok","version":"0.2.0"}
  ```
- **Kiểm tra Database đã khởi tạo:**
  ```bash
  ls -la data/
  ```
  *Kết quả mong đợi:* Xuất hiện tệp `mini_edr.db` (và `mini_edr.db-wal`, `mini_edr.db-shm` khi hoạt động), cùng tệp `data/.secret_key` được Server tự sinh để ký session Web Dashboard.

---

### 8. Khởi chạy Linux Agent

#### Trường hợp A: Chạy Server và Agent trên CÙNG một máy
Nếu `.env` đã có `EDR_HOST=127.0.0.1`, `EDR_PORT=5000` và `EDR_API_TOKEN`, Agent sẽ tự động đọc file `.env` ở thư mục gốc thông qua `AgentConfig.from_env()`.

- **Các tham số CLI hỗ trợ (`agent/main.py`):**
  - `--once`: Chạy đúng 1 chu kỳ (Heartbeat + Telemetry + Process + FIM) rồi thoát.
  - `--debug`: Bật log chi tiết mức DEBUG.
  - `--server <URL>`: Ghi đè địa chỉ Server (ví dụ `http://192.168.1.50:5000`).
  - `--agent-id <ID>`: Ghi đè định danh máy trạm (mặc định lấy từ `EDR_AGENT_ID`, hoặc `hostname` của máy, hoặc `lab-linux-01`).
- **Các biến môi trường tùy chỉnh chu kỳ thu thập (tùy chọn trong `.env` hoặc `export` trước khi chạy):**
  - `EDR_HEARTBEAT_INTERVAL=5.0` (giây)
  - `EDR_PROCESS_SCAN_INTERVAL=10.0` (giây)
  - `EDR_FIM_SCAN_INTERVAL=30.0` (giây)
  - `EDR_MONITORED_PATHS=/etc,/bin,/tmp`
- **Lệnh khởi chạy (tại Terminal 2, đã kích hoạt `.venv`):**
  ```bash
  python3 -m agent
  ```
  *(Hoặc `python3 -m agent.main`. Nếu muốn giám sát thêm các tệp chỉ root mới đọc được như `/etc/shadow`, dùng `.venv/bin/python -m agent` với `sudo`, nhưng cần chú ý quyền sở hữu tệp spool trong `data/`).*

#### Trường hợp B: Chạy Server và Agent trên HAI máy khác nhau (mạng LAN / 2 VM)
1. **Trên máy Server:**
   - Trong `.env`, đổi `EDR_HOST=0.0.0.0` để Server lắng nghe trên mọi card mạng (chỉ dùng trong mạng lab tin cậy).
   - Khởi chạy Server (`python3 -m server.app`) và kiểm tra IP máy Server bằng `ip addr` (ví dụ `192.168.1.50`).
   - Đảm bảo firewall trên máy Server cho phép TCP cổng `5000` (nếu dùng UFW: `sudo ufw allow 5000/tcp`).
2. **Trên máy Agent:**
   - Thiết lập `.env` trên máy Agent với `EDR_API_TOKEN` **trùng khớp tuyệt đối** với máy Server, và `EDR_SERVER_URL=http://192.168.1.50:5000` (hoặc truyền `--server http://192.168.1.50:5000` khi chạy).
   - Kiểm tra kết nối trước khi chạy Agent:
     ```bash
     curl http://192.168.1.50:5000/health
     ```
   - Chạy Agent:
     ```bash
     python3 -m agent --server http://192.168.1.50:5000 --agent-id vm-ubuntu-01
     ```

#### Kiểm tra log Agent và xác nhận Heartbeat
Khi Agent chạy thành công, log trên Terminal 2 sẽ hiển thị:
```text
[INFO] [mini_edr_agent] Starting Mini EDR Linux Agent v1.0.0
[INFO] [mini_edr_agent] Agent ID:    <ten-may-cua-ban>
[INFO] [mini_edr_agent] Server URL:  http://127.0.0.1:5000
[INFO] [mini_edr_agent] Monitored:   /etc, /bin, /tmp
[INFO] [mini_edr_agent] Heartbeat:   5.0s | Process: 10.0s | FIM: 30.0s
[INFO] [mini_edr_agent] Server connectivity verified (status: ok)
[INFO] [mini_edr_agent] Heartbeat transmitted successfully for agent '<ten-may-cua-ban>'
[INFO] [mini_edr_agent] System telemetry transmitted successfully for agent '<ten-may-cua-ban>'
[INFO] [mini_edr_agent] Process snapshot transmitted (<N> processes)
[INFO] [mini_edr_agent] Initial FIM baseline established and synced (<M> files)
```
Lúc này, truy cập Dashboard mục **Máy tính đầu cuối (`/endpoints`)** sẽ thấy endpoint mang `agent_id` đó ở trạng thái `ONLINE`.

---

### 9. Khởi chạy Dashboard

- **Địa chỉ truy cập:** Mở trình duyệt web và vào `http://127.0.0.1:5000` (hệ thống tự chuyển hướng tới `/dashboard`, và nếu chưa đăng nhập sẽ chuyển sang `/login`).
- **Đăng nhập:** Tại trang `/login`, nhập giá trị `EDR_API_TOKEN` trong tệp `.env` của bạn rồi bấm **AUTHENTICATE SESSION // ĐĂNG NHẬP**.
- **Các trang chính trên thanh điều hướng bên trái (Sidebar):**
  1. `Tổng quan SOC` (`/dashboard`)
  2. `Máy tính đầu cuối` (`/endpoints`)
  3. `Sự cố & Cảnh báo` (`/alerts`)
  4. `Nhật ký sự kiện` (`/events`)
- **Cách phân biệt dữ liệu thật từ Agent và dữ liệu do Demo Seeder tạo:**
  - **Dữ liệu từ Demo Seeder (`scripts/seed_demo_data.py`):** Tạo cố định 3 endpoint có `agent_id` là `endpoint-kali-soc`, `endpoint-ubuntu-prod`, `endpoint-debian-db` và các cảnh báo mẫu (`proc_reverse_shell`, `fim_sensitive_file`, `proc_suspicious_dir`). Nếu không có Agent thật gửi heartbeat cho các ID này, sau 15 giây chúng sẽ hiển thị `OFFLINE` (trong script, `endpoint-kali-soc` và `endpoint-ubuntu-prod` chỉ `ONLINE` trong 15 giây ngay sau khi chạy seeder vì `last_seen` được gán thời điểm lúc seed).
  - **Dữ liệu từ Agent thật:** Mang `agent_id` đúng với máy bạn đang chạy (hoặc giá trị `--agent-id`), cập nhật `last_seen` liên tục mỗi 5 giây nên duy trì trạng thái `ONLINE`, thông số CPU/RAM/Disk thay đổi theo tải thực tế của máy và danh sách tiến trình khớp với lệnh `ps aux` trên máy.

---

## PHẦN IV – HƯỚNG DẪN SỬ DỤNG DASHBOARD

Giao diện hiện tại được thiết kế theo bố cục **Sidebar bên trái + Topbar phía trên + Khung nội dung chính**. Trên Topbar luôn có đồng hồ UTC thời gian thực (`#hudClock`), nhãn `Chuyên viên SOC` và nút `Đăng xuất`.

### 10. Overview – Tổng quan

Đường dẫn: `/dashboard`

- **4 Thẻ KPI phía trên:**
  1. **`MONITORED ENDPOINTS`:** Tổng số máy trạm đã từng đăng ký vào database, kèm số lượng `ĐANG HOẠT ĐỘNG` (xanh lá) và `NGOẠI TUYẾN` (đỏ).
  2. **`SỰ CỐ ĐANG MỞ`:** Tổng số cảnh báo chưa đóng (`new` + `acknowledged`), chia chi tiết số lượng `MỚI` và `ĐANG XỬ LÝ`.
  3. **`MỐI ĐE DỌA NGUY HIỂM`:** Tổng số cảnh báo có mức độ `CRITICAL` và `HIGH` trong cơ sở dữ liệu (theo `AlertRepository.get_summary()`), kèm phân tách chi tiết số lượng `CRITICAL` và `HIGH` ở dòng bên dưới.
  4. **`NHẬT KÝ SỰ KIỆN AN NINH`:** Tổng số bản ghi `security_events` đã tiếp nhận, kèm số sự cố `ĐÃ GIẢI QUYẾT`.
- **2 Khối biểu đồ thanh đo giữa trang:**
  - **Hiệu năng tài nguyên máy trạm (`AVG CPU UTILIZATION`, `AVG MEMORY UTILIZATION`, `AVG DISK STORAGE`):** Tính trung bình cộng trên các endpoint đang `ONLINE`. Nếu toàn bộ endpoint đều `OFFLINE`, giá trị hiển thị `0.0%`. Màu thanh đo chuyển sang hổ phách khi `> 50%` và đỏ khi `> 80%`.
  - **Phân bố mức độ nguy hiểm sự cố:** Thống kê số lượng và tỷ lệ phần trăm của 4 nhóm `CRITICAL`, `HIGH`, `MEDIUM`, `LOW / INFO`.
- **2 Bảng dữ liệu phía dưới:**
  - **Sự cố an ninh gần đây:** Hiển thị tối đa 8 cảnh báo mới nhất, cho phép bấm nhanh `Minh chứng`, `Xác nhận`, `Giải quyết`.
  - **Nhật ký đo lường sự kiện an ninh:** Hiển thị 8 `security_events` gần nhất (`event_type`, `severity`, `title`, `agent_id`, thời gian).

---

### 11. Endpoints – Quản lý máy tính đầu cuối

Đường dẫn: `/endpoints`

- **Lọc và Tìm kiếm:**
  - Dùng các nút chip trạng thái: `TẤT CẢ`, `ĐANG HOẠT ĐỘNG`, `NGOẠI TUYẾN`.
  - Dùng ô tìm kiếm để lọc theo tên máy (`hostname`), địa chỉ IP, `agent_id` hoặc tên hệ điều hành (`os`), sau đó bấm `TÌM KIẾM`.
- **Đọc bảng danh sách:**
  - **Trạng thái (`ONLINE` / `OFFLINE`):** Server so sánh `last_seen` với thời gian hiện tại; nếu quá `EDR_OFFLINE_AFTER_SECONDS` (mặc định **15 giây**) chưa nhận được heartbeat, máy tự động chuyển sang `OFFLINE`.
  - **Tài nguyên:** Cột `CPU%`, `RAM%`, `DISK%`, `UPTIME`, và `HEARTBEAT CUỐI` (theo giờ UTC).
- **Sử dụng nút `Kiểm tra` (Inspect):**
  - Bấm nút **`Kiểm tra`** ở cuối mỗi dòng để mở cửa sổ **Thông tin giám sát máy trạm đầu cuối**.
  - Cửa sổ này gọi API `/endpoints/<agent_id>/telemetry` và hiển thị:
    - Thông số định danh, CPU/RAM, trạng thái, heartbeat cuối.
    - **`MONITORED FILES (FIM)`:** Tổng số tệp tin đang có trong hồ sơ baseline FIM của máy trạm đó.
    - **`ACTIVE PROCESS MATRIX`:** Tổng số tiến trình trong snapshot mới nhất và bảng **top 15 tiến trình** sắp xếp theo `CPU%` giảm dần (`PID`, `PROCESS`, `USER`, `CPU%`, `RAM%`, `EXECUTABLE PATH`).

---

### 12. Alerts – Quản lý cảnh báo

Đường dẫn: `/alerts`

- **Bộ lọc đa chiều:** Lọc theo `TRẠNG THÁI` (`all`, `new`, `acknowledged`, `resolved`), `MỨC ĐỘ` (`critical`, `high`, `medium`, `low`, `info`), và `MÁY TRẠM` (`agent_id`).
- **Quy trình xử lý cảnh báo (Incident Triage):**
  1. **Xem bằng chứng (`Minh chứng`):** Mở modal gọi `/alerts/<id>/detail`, hiển thị mô tả cảnh báo, `rule_id`, `agent_id`, thời gian phát hiện đầu/cuối và danh sách các **Security Events liên kết** kèm khối JSON Evidence.
  2. **Tiếp nhận xử lý (`Xác nhận`):** Gửi yêu cầu `POST /alerts/<id>/acknowledge` (có `X-CSRF-Token`), chuyển trạng thái từ `NEW` sang `ACKNOWLEDGED` (màu hổ phách) và ghi nhận `acknowledged_at`.
  3. **Giải quyết sự cố (`Giải quyết`):** Mở modal nhập **Ghi chú xử lý / Biện pháp khắc phục** (`resolution_note`), sau đó bấm `Xác nhận giải quyết` (`POST /alerts/<id>/resolve`). Trạng thái chuyển sang `RESOLVED` (màu xanh lá) và lưu `resolved_at`.
  4. **Bỏ qua cảnh báo giả (`Bỏ qua`):** Bấm nút `Bỏ qua`, xác nhận trên hộp thoại trình duyệt để gọi `POST /alerts/<id>/dismiss`. Cảnh báo chuyển sang `RESOLVED` với ghi chú mặc định `"Dismissed by operator (false positive / ignored)"`.
- *Lưu ý vòng đời:* Cảnh báo đã `RESOLVED` không thể lùi về `ACKNOWLEDGED`. Tuy nhiên, nếu hành vi vi phạm tái diễn với cùng `alert_key`, Server sẽ tự động mở lại cảnh báo về `new`.

---

### 13. Events – Nhật ký sự kiện

Đường dẫn: `/events`

- **Chức năng:** Hiển thị tối đa 100 sự kiện an ninh mới nhất từ bảng `security_events`.
- **Bộ lọc:** Lọc theo `MỨC ĐỘ` và `LOẠI SỰ KIỆN` (các giá trị có sẵn trong dropdown giao diện: `suspicious_process_spawn`, `fim_sensitive_file`, `fim_file_modified`, `fim_file_created`, `fim_file_deleted`).
- **Đọc chi tiết Evidence JSON:** Ở cột `DỮ LIỆU JSON`, bấm **`XEM JSON`** để mở rộng khung JSON hiển thị chi tiết như `file_path`, `current_sha256`, `previous_sha256`, `pid`, `exe_path`, `mitre_attack`, v.v.
- **Nhắc lại sự khác biệt:** Trang `/events` lưu mọi sự kiện ghi nhận được (kể cả cảnh báo mức `medium` đơn lẻ chưa đủ điều kiện tạo Alert), còn `/alerts` chỉ hiển thị các sự cố đã đủ điều kiện tạo cảnh báo cho SOC xử lý.

---

## PHẦN V – THỰC HIỆN DEMO CÁC CHỨC NĂNG

### 14. Kịch bản 1 – Endpoint Monitoring

1. **Mục tiêu:** Chứng minh Agent tự đăng ký danh tính và truyền thông số hệ thống định kỳ về Dashboard.
2. **Điều kiện ban đầu:** Server đang chạy tại `http://127.0.0.1:5000`, tệp `.env` hợp lệ, Dashboard đã đăng nhập.
3. **Lệnh thực hiện (Terminal 2):**
   ```bash
   python3 -m agent --agent-id demo-ep-01
   ```
4. **Hành vi tạo ra:** Agent chạy vòng lặp thu thập thông tin phần cứng qua `SystemCollector` và gửi bản tin Heartbeat mỗi 5 giây.
5. **Kết quả mong đợi trên Agent:** Log in `Heartbeat transmitted successfully for agent 'demo-ep-01'` và `System telemetry transmitted successfully`.
6. **Kết quả mong đợi trên Server:** Log Flask ghi nhận `POST /api/v1/heartbeat HTTP/1.1" 200` và `POST /api/v1/telemetry/system HTTP/1.1" 201`.
7. **Kết quả mong đợi trên Dashboard:** Tại `/endpoints`, dòng `demo-ep-01` xuất hiện với trạng thái `ONLINE`, hiển thị đúng `hostname`, IP nội bộ, tên OS Linux, CPU%, RAM%, Disk% và Uptime.
8. **Cách xác minh:** Mở thêm lệnh kiểm tra DB (tùy chọn):
   ```bash
   sqlite3 data/mini_edr.db "SELECT agent_id, status, cpu_percent, last_seen FROM endpoints WHERE agent_id='demo-ep-01';"
   ```
9. **Cách dọn dẹp:** Nhấn `Ctrl + C` tại Terminal 2 để dừng Agent an toàn (Agent bắt `SIGINT` và thoát sạch).

---

### 15. Kịch bản 2 – Process Monitoring

1. **Mục tiêu:** Chứng minh Agent quét được tiến trình đang chạy trên Linux và Dashboard hiển thị được trong Modal kiểm tra.
2. **Điều kiện ban đầu:** Server và Agent (`demo-ep-01`) đang chạy.
3. **Lệnh thực hiện (mở Terminal 3 để tạo một tiến trình kiểm thử an toàn):**
   ```bash
   python3 -c "import time; time.sleep(60)"
   ```
4. **Hành vi tạo ra:** Hệ điều hành khởi tạo một tiến trình `python3` bình thường, không gây hại, tồn tại trong 60 giây (đủ lâu để vượt qua chu kỳ quét 10 giây của `ProcessCollector`).
5. **Kết quả mong đợi trên Agent:** Trong vòng 10 giây, log Agent ghi nhận `Process snapshot transmitted (<N> processes)`.
6. **Kết quả mong đợi trên Server:** API `POST /api/v1/telemetry/processes` trả về `201`.
7. **Kết quả mong đợi trên Dashboard:** Vào `/endpoints`, bấm nút **`Kiểm tra`** tại dòng `demo-ep-01`, quan sát tổng số tiến trình và bảng tiến trình đang hoạt động. (Lưu ý: Modal sắp xếp theo `CPU%` giảm dần và hiển thị top 15 tiến trình; tiến trình `sleep` có CPU ~0% có thể nằm ngoài top 15 nếu máy đang có nhiều tiến trình khác bận hơn, bạn có thể xác nhận toàn bộ tiến trình qua SQLite).
8. **Cách xác minh:** Kiểm tra bản ghi snapshot trong DB:
   ```bash
   sqlite3 data/mini_edr.db "SELECT pid, process_name, username, exe_path FROM process_observations WHERE process_name='python3' ORDER BY id DESC LIMIT 5;"
   ```
9. **Cách dọn dẹp:** Nhấn `Ctrl + C` ở Terminal 3 (hoặc chờ 60 giây để tiến trình tự kết thúc).

---

### 16. Kịch bản 3 – File Integrity Monitoring

> **Lưu ý cấu hình thực tế:** Trong `agent/main.py`, `EDR_MONITORED_PATHS` mặc định là `/etc,/bin,/tmp`. Vì `/tmp` đã nằm sẵn trong phạm vi giám sát, ta tạo thư mục thử nghiệm riêng bên trong `/tmp` là `/tmp/mini-edr-demo` để demo **tuyệt đối an toàn**, không đụng vào `/etc/passwd`, `/etc/shadow` hay `/etc/sudoers`. Nếu muốn Agent quét nhanh hơn và chỉ tập trung vào thư mục demo (tránh quét toàn bộ `/etc`, `/bin`), bạn có thể cấu hình riêng `EDR_MONITORED_PATHS=/tmp/mini-edr-demo` và `EDR_FIM_SCAN_INTERVAL=10`.

1. **Mục tiêu:** Chứng minh FIM phát hiện đủ 3 hành vi: Tạo tệp (`fim_file_created`), Sửa tệp (`fim_file_modified`), Xóa tệp (`fim_file_deleted`) kèm mã băm SHA-256.
2. **Điều kiện ban đầu:** Server đang chạy. Chuẩn bị thư mục và tệp gốc **trước khi** khởi chạy Agent để thiết lập Baseline:
   ```bash
   mkdir -p /tmp/mini-edr-demo
   echo "baseline-content-v1" > /tmp/mini-edr-demo/test.txt
   ```
   Khởi chạy Agent giám sát thư mục demo với chu kỳ FIM 10 giây (tại Terminal 2):
   ```bash
   EDR_MONITORED_PATHS=/tmp/mini-edr-demo EDR_FIM_SCAN_INTERVAL=10 python3 -m agent --agent-id demo-fim-01
   ```
   Chờ dòng log `Initial FIM baseline established and synced` xuất hiện.
3. **Lệnh thực hiện & Hành vi tạo ra (tại Terminal 3):**
   - **Tạo tệp mới (Create):**
     ```bash
     echo "new-file" > /tmp/mini-edr-demo/created_file.txt
     ```
     *Chờ 10 giây để FIM quét xong chu kỳ.*
   - **Sửa tệp gốc (Modify):**
     ```bash
     echo "tampered-content-v2" > /tmp/mini-edr-demo/test.txt
     ```
     *Chờ 10 giây để FIM quét xong chu kỳ.*
   - **Xóa tệp (Delete):**
     ```bash
     rm /tmp/mini-edr-demo/created_file.txt
     ```
4. **Kết quả mong đợi trên Agent:** Sau mỗi chu kỳ 10 giây, Agent log `FIM detected and transmitted <N> file changes`.
5. **Kết quả mong đợi trên Server:** API `POST /api/v1/events` tiếp nhận từng sự kiện (`201 Created`).
6. **Kết quả mong đợi trên Dashboard:** Mở trang **Nhật ký sự kiện (`/events`)**, lọc hoặc quan sát 3 loại sự kiện `fim_file_created`, `fim_file_modified`, `fim_file_deleted`. Bấm **`XEM JSON`** để thấy rõ `previous_sha256` và `current_sha256` của tệp `/tmp/mini-edr-demo/test.txt`.
7. **Cách xác minh:** Đối chiếu mã băm bằng lệnh `sha256sum /tmp/mini-edr-demo/test.txt` trên terminal với giá trị `current_sha256` trong JSON Viewer trên Dashboard — hai chuỗi 64 ký tự hex khớp nhau hoàn toàn.
8. **Cách dọn dẹp:** Dừng Agent bằng `Ctrl + C` ở Terminal 2 và xóa thư mục thử nghiệm:
   ```bash
   rm -rf /tmp/mini-edr-demo
   ```

---

### 17. Kịch bản 4 – Rule-Based Detection

Dựa trên [`config/rules.json`](../config/rules.json) và [`detection/RULE_REGISTRY.md`](../detection/RULE_REGISTRY.md), hệ thống hiện có **8 quy tắc thực tế**:

| Rule ID | Tên quy tắc | Mức độ | Base Score | Điều kiện kích hoạt thực tế |
|---|---|---|---|---|
| `rule-process-high-cpu` | High CPU Consumption | `medium` | 30 | `cpu_percent >= 85.0` |
| `rule-process-high-memory` | High Memory Usage | `medium` | 30 | `memory_percent >= 85.0` |
| `rule-process-suspicious-path` | Process Running from Suspicious Path | `high` | 50 | `exe_path` thuộc `/tmp`, `/var/tmp`, `/dev/shm` |
| `rule-process-hidden-binary` | Hidden Executable Execution | `high` | 50 | `process_name` hoặc thư mục trong `exe_path` bắt đầu bằng `.` |
| `rule-proc-shell-spawn` | Suspicious Shell Spawned by Server or Daemon | `high` | 60 | Shell (`sh`,`bash`,`dash`,`zsh`) chạy dưới user dịch vụ hoặc tiến trình cha là `nginx`, `apache2`, `python3`, `php`, `node`... |
| `rule-fim-sensitive-tampered` | Critical System File Tampering | `high` / `critical` | 60 / 80 | Sửa/xóa tệp nhạy cảm trong danh sách (`critical` cho `/etc/shadow`, `/etc/sudoers`) |
| `rule-fim-dropped-binary` | Dropped Binary in Temporary Directory | `medium` | 40 | Tạo tệp mới trong `/tmp`, `/var/tmp`, `/dev/shm` |
| `rule-correlated-multistage` | Multi-Stage Suspicious Activity | `high` / `critical` | $\ge 75$ | $\ge 2$ yếu tố trên cùng tiến trình (hoặc kèm FIM drop trong 300s) đạt tổng điểm $\ge 75$ ($\ge 85 \rightarrow$ `critical`) |

> **Lưu ý quan trọng về nguyên lý EDR:** Trong `DetectionEngine.evaluate_process_snapshot()`, một quy tắc mức `medium` đơn lẻ của tiến trình (như `rule-process-high-cpu` do biên dịch code hay nén file, hoặc `rule-process-high-memory`) **chỉ ghi nhận `Security Event`**, **KHÔNG tự tạo `Alert`** để tránh báo động giả (CPU cao đơn lẻ không đồng nghĩa với malware). Đối với `process`, `Alert` chỉ sinh ra khi quy tắc đạt mức `high`/`critical`, hoặc khi có từ 2 yếu tố trở lên kết hợp qua Correlation Engine đạt $\ge 75$ điểm. Riêng đối với sự kiện FIM (`evaluate_security_event`), `rule-fim-dropped-binary` có thể tạo `Alert` mức `medium` khi phát hiện tệp mới trong `/tmp`, và sẽ leo thang thành `rule-correlated-multistage` (`CRITICAL`) nếu tệp đó được thực thi trong vòng 300 giây.

**Thực hành demo an toàn (Minh họa Suspicious Path + Dropped Binary Correlation):**
1. **Mục tiêu:** Kích hoạt đồng thời sự kiện FIM tạo tệp trong `/tmp` (`+50` điểm correlation `fim_dropped_and_executed`) và tiến trình thực thi từ `/tmp` (`+50` điểm `suspicious_execution_path`) để đạt tổng điểm `100/100` (`CRITICAL`).
2. **Điều kiện ban đầu:** Khởi chạy Server và Agent giám sát `/tmp/mini-edr-demo` với chu kỳ nhanh:
   ```bash
   mkdir -p /tmp/mini-edr-demo
   EDR_MONITORED_PATHS=/tmp/mini-edr-demo EDR_PROCESS_SCAN_INTERVAL=5 EDR_FIM_SCAN_INTERVAL=5 python3 -m agent --agent-id demo-detect-01
   ```
   Chờ 1 chu kỳ để baseline ban đầu hoàn tất.
3. **Lệnh thực hiện & Hành vi tạo ra (Terminal 3 — sử dụng bản sao an toàn của `/bin/sleep`):**
   ```bash
   cp /bin/sleep /tmp/mini-edr-demo/demo_worker
   chmod +x /tmp/mini-edr-demo/demo_worker
   /tmp/mini-edr-demo/demo_worker 60
   ```
4. **Kết quả mong đợi trên Agent:**
   - FIM phát hiện `created` đối với `/tmp/mini-edr-demo/demo_worker` và gửi `fim_file_created`.
   - Process Collector phát hiện tiến trình `demo_worker` có `exe_path=/tmp/mini-edr-demo/demo_worker` và gửi Process Snapshot.
5. **Kết quả mong đợi trên Server:** Detection Engine đánh giá snapshot, khớp `rule-process-suspicious-path`, đối chiếu sự kiện FIM trong 300 giây gần nhất, kích hoạt `rule-correlated-multistage` với điểm rủi ro **100/100 (`CRITICAL`)** (hoặc tối thiểu `rule-process-suspicious-path` mức `HIGH` nếu snapshot đến trước FIM).
6. **Kết quả mong đợi trên Dashboard:** Tại `/alerts`, xuất hiện cảnh báo mới cho `demo-detect-01`.
7. **Cách xác minh:** Mở nút **`Minh chứng`** trên Alert để kiểm tra JSON Evidence gồm `factors`, `total_risk_score`, `exe_path`, `pid`, và các Security Events liên kết.
8. **Cách dọn dẹp:** Nhấn `Ctrl + C` ở Terminal 3 (hoặc chờ 60s để `demo_worker` kết thúc), dừng Agent ở Terminal 2, và chạy:
   ```bash
   rm -rf /tmp/mini-edr-demo
   ```

---

### 18. Kịch bản 5 – Alert Lifecycle

1. **Mục tiêu:** Chứng minh quy trình xử lý sự cố an ninh (Incident Triage) của chuyên viên SOC từ lúc phát hiện đến lúc đóng sự cố.
2. **Điều kiện ban đầu:** Đã có ít nhất 1 Alert trạng thái `NEW` trên trang `/alerts` (sinh ra từ Kịch bản 4 hoặc từ script mô phỏng).
3. **Lệnh / Thao tác thực hiện trên Dashboard (`/alerts`):**
   - **Bước 1:** Chọn Alert cần xử lý, bấm **`Minh chứng`** để đọc `rule_id`, `agent_id`, `evidence_json` của các event liên kết. Đóng modal.
   - **Bước 2:** Bấm nút **`Xác nhận`** (ACK). Quan sát badge trạng thái chuyển từ `NEW` sang `ACKNOWLEDGED` (màu hổ phách) và Toast notification hiện ở góc dưới phải.
   - **Bước 3:** Bấm nút **`Giải quyết`**. Trong modal `Xác nhận xử lý sự cố an ninh`, nhập ghi chú: `Đã kiểm tra tiến trình kiểm thử demo_worker trong /tmp/mini-edr-demo và dọn dẹp tệp.` rồi bấm **`Xác nhận giải quyết`**.
4. **Kết quả mong đợi:** Trạng thái chuyển sang `RESOLVED` (màu xanh lá), hiển thị thời gian `Xử lý:` và nội dung ghi chú khắc phục ngay trên bảng mà không cần tải lại trang.
5. **Cách xác minh:** Tải lại trang (`F5`) hoặc truy vấn SQLite:
   ```bash
   sqlite3 data/mini_edr.db "SELECT id, status, acknowledged_at, resolved_at, resolution_note FROM alerts ORDER BY id DESC LIMIT 3;"
   ```
   *(Vai trò người quản trị: Mini EDR không tự ý diệt tiến trình để tránh làm gián đoạn hệ thống thật; chuyên viên SOC là người xác minh bằng chứng và quyết định xử lý).*
6. **Cách dọn dẹp:** Không cần dọn dẹp thêm; trạng thái `RESOLVED` đã đóng vòng đời sự cố.

---

### 19. Kịch bản 6 – Endpoint Offline / Online

1. **Mục tiêu:** Chứng minh Server tự động nhận diện máy trạm mất kết nối khi vượt ngưỡng `EDR_OFFLINE_AFTER_SECONDS` (cấu hình thực tế trong `.env`: **15 giây**) và phục hồi trạng thái khi Agent chạy lại.
2. **Điều kiện ban đầu:** Agent (`demo-ep-01`) đang chạy và hiển thị `ONLINE` trên `/endpoints`.
3. **Thao tác thực hiện:**
   - Tại Terminal đang chạy Agent, nhấn **`Ctrl + C`** để dừng Agent một cách an toàn.
   - Chờ hơn **15 giây** (ví dụ **20 giây** để đảm bảo vượt ngưỡng `15` giây trong `.env`).
   - Nhấn nút **`LÀM MỚI`** (hoặc `F5`) trên trang `/endpoints`.
4. **Kết quả mong đợi (giai đoạn Offline):** Trạng thái của `demo-ep-01` chuyển sang `OFFLINE`, bộ đếm `NGOẠI TUYẾN` ở đầu trang và trên `/dashboard` tăng lên.
5. **Thao tác phục hồi:** Khởi động lại Agent với cùng `agent-id`:
   ```bash
   python3 -m agent --agent-id demo-ep-01
   ```
   Chờ 5 giây cho Heartbeat đầu tiên, sau đó tải lại trang `/endpoints`.
6. **Kết quả mong đợi (giai đoạn Online):** Trạng thái `demo-ep-01` chuyển lại thành `ONLINE` (huy hiệu xanh lá), thông số `HEARTBEAT CUỐI` cập nhật thời gian UTC mới nhất.
7. **Cách xác minh:** Kiểm tra trường `status` trả về từ API `GET /api/v1/endpoints` hoặc quan sát trực tiếp trên giao diện `/endpoints`.
8. **Cách dọn dẹp:** Nhấn `Ctrl + C` để dừng Agent khi kết thúc thử nghiệm.

---

## PHẦN VI – KỊCH BẢN BÁO CÁO NHANH 5–7 PHÚT

### 20. Demo Flow

Bố cục trình diễn tối ưu trong **6 phút 30 giây** (khớp với tốc độ Heartbeat 5s, Process 10s và kịch bản tương tác `scripts/simulate_attack_scenario.py`).

> **Mẹo tối ưu thời gian khi demo trực tiếp với Agent thật:** Chu kỳ FIM mặc định là `30s` (hơi lâu khi đứng thuyết trình). Trước buổi demo, hãy khởi chạy Agent với chu kỳ rút ngắn chỉ cho thư mục thử nghiệm:
> `EDR_MONITORED_PATHS=/tmp/mini-edr-demo EDR_PROCESS_SCAN_INTERVAL=5 EDR_FIM_SCAN_INTERVAL=5 python3 -m agent --agent-id demo-live-01`
> Khi đó, mọi thay đổi FIM và tiến trình sẽ xuất hiện trên Dashboard chỉ sau **5 giây**.

| Thời gian | Nội dung | Thao tác thực hiện | Loại dữ liệu |
|---|---|---|---|
| **0:00 – 0:45** | Giới thiệu bài toán & Kiến trúc | Trình bày sơ đồ kiến trúc Agent $\rightarrow$ Flask API $\rightarrow$ SQLite WAL $\rightarrow$ Detection Engine $\rightarrow$ Web Dashboard | Lý thuyết |
| **0:45 – 1:30** | Khởi chạy Server & Endpoint Monitoring | Mở `/dashboard` & `/endpoints`, chỉ ra Server đang chạy và bật `python3 -m agent --agent-id demo-live-01` | **Dữ liệu thật từ Agent** |
| **1:30 – 2:30** | Process Monitoring & FIM | Mở Modal **`Kiểm tra`** trên endpoint xem tiến trình & số tệp FIM; hoặc chạy bước 1–2 của `simulate_attack_scenario.py` | **Dữ liệu thật** hoặc **Simulator** |
| **2:30 – 4:00** | Tạo hành vi thử nghiệm & Phát hiện | Chạy kịch bản tấn công mẫu (`python3 scripts/simulate_attack_scenario.py` hoặc Kịch bản 4 với `demo_worker` trong `/tmp`) | **Simulator / Thử nghiệm an toàn** |
| **4:00 – 5:30** | Xem Alert, Evidence & Xử lý (Triage) | Vào `/alerts` và `/events`, bấm `Minh chứng`, `Xác nhận` (ACK), `Giải quyết` (Resolve) kèm ghi chú | **Tương tác trực tiếp trên UI** |
| **5:30 – 6:30** | Kết luận & Giới hạn hệ thống | Dừng Agent hoặc tổng kết ưu điểm (Pure Python, O_NOFOLLOW, WAL, Spool) và giới hạn (Polling `/proc`, Rule-based, không auto-kill) | Tổng kết |

**Lời dẫn gợi ý cho người thuyết trình ở từng mốc:**

- **0:00 – 0:45:** *"Em xin trình bày hệ thống Mini EDR for Linux giải quyết bài toán giám sát tập trung tiến trình và tính toàn vẹn tệp tin trên máy trạm Linux. Dữ liệu từ Linux Agent được đóng gói theo chuẩn Envelope 1.0 gửi về Flask API Server, lưu vào SQLite chế độ WAL, qua Detection Engine để phân tích tương quan và hiển thị lên SOC Dashboard."*
- **0:45 – 1:30:** *"Hiện tại Server đang lắng nghe ở cổng 5000. Khi em khởi chạy Agent trên máy trạm, cứ mỗi 5 giây Agent gửi Heartbeat báo cáo CPU, RAM, Disk và trạng thái Online lên trang Quản lý máy tính đầu cuối. Điều này chứng minh hệ thống kiểm soát được sự sống còn của các node trong mạng."*
- **1:30 – 2:30:** *"Khi bấm nút Kiểm tra, Dashboard truy vấn snapshot tiến trình mới nhất thu thập từ `/proc` (gồm PID, PPID, user, đường dẫn thực thi) và hồ sơ baseline SHA-256 của FIM. Phân hệ FIM sử dụng cờ `O_NOFOLLOW` của Linux kernel để chống tấn công symlink."*
- **2:30 – 4:00:** *"Bây giờ em mô phỏng kịch bản kẻ tấn công chỉnh sửa tệp cấu hình và thực thi tiến trình từ thư mục `/tmp`. Trên Server, Detection Engine không chỉ bắt từng lỗi riêng lẻ mà dùng Correlation Engine đối chiếu sự kiện FIM và Process trong cửa sổ 300 giây, nâng điểm rủi ro lên mức CRITICAL."*
- **4:00 – 5:30:** *"Chuyển sang giao diện Sự cố & Cảnh báo, chuyên viên SOC có thể mở Minh chứng JSON để xem chi tiết PID, đường dẫn và mã băm đối chiếu, sau đó thực hiện Xác nhận và Giải quyết sự cố kèm ghi chú. Toàn bộ thao tác AJAX được bảo vệ bằng CSRF token và cơ chế chống XSS."*
- **5:30 – 6:30:** *"Về phạm vi đồ án, hệ thống ưu tiên sự minh bạch giải thích được và an toàn tuyệt đối khi bảo vệ nên dùng User-space polling và không tự động diệt tiến trình. Em xin kết thúc phần trình diễn và sẵn sàng nhận câu hỏi từ Hội đồng."*

---

### 21. Chuẩn bị trước buổi demo

Checklist kiểm tra trước giờ báo cáo (phân biệt rõ phần dùng **Dữ liệu thật** và phần **Seeder dự phòng**):

- [ ] Máy Linux (Ubuntu/Debian/Kali) hoạt động ổn định.
- [ ] Mã nguồn repository đầy đủ tại thư mục dự án.
- [ ] Môi trường ảo `.venv` hoạt động (`source .venv/bin/activate`).
- [ ] Các thư viện trong `requirements.txt` đã cài đủ.
- [ ] Tệp `.env` hợp lệ với `EDR_API_TOKEN` $\ge 32$ ký tự.
- [ ] Ghi nhớ hoặc lưu sẵn `EDR_API_TOKEN` ở chỗ dễ copy để đăng nhập `/login`.
- [ ] Cơ sở dữ liệu `data/mini_edr.db` sạch sẽ (hoặc đã dọn các bản ghi test thừa nếu cần hiển thị gọn).
- [ ] Flask Server khởi động thành công (`curl http://127.0.0.1:5000/health` trả về `ok`).
- [ ] **(Luồng thật)** Linux Agent kết nối thành công tới Server (`python3 -m agent`).
- [ ] Web Dashboard truy cập và đăng nhập được trên trình duyệt.
- [ ] Thư mục demo FIM `/tmp/mini-edr-demo` đã chuẩn bị sẵn hoặc kiểm tra quyền ghi.
- [ ] Tệp `config/rules.json` tồn tại và hợp lệ.
- [ ] Đã chạy thử toàn bộ kịch bản demo ít nhất 1 lần trước buổi bảo vệ.
- [ ] **(Dự phòng)** Biết cách chạy `python3 scripts/seed_demo_data.py` nếu mạng hoặc Agent gặp sự cố đột xuất.
- [ ] **(Dự phòng)** Có video quay màn hình kịch bản chạy thành công dự phòng trường hợp máy chiếu/môi trường gặp trục trặc.

---

### 22. Demo bằng dữ liệu mẫu

Dự án cung cấp sẵn hai script hỗ trợ trong thư mục `scripts/`:

#### A. Script nạp dữ liệu tĩnh (`scripts/seed_demo_data.py`)
- **Mục đích:** Nạp nhanh dữ liệu hoàn chỉnh vào `data/mini_edr.db` để trình diễn giao diện Dashboard ngay lập tức khi không tiện chạy Agent thật.
- **Tham số CLI:** Không nhận tham số CLI; hàm `seed()` đọc đường dẫn database từ `create_app()`.
- **Cách chạy:**
  ```bash
  python3 scripts/seed_demo_data.py
  ```
- **Dữ liệu được tạo:**
  - 3 Endpoint: `endpoint-kali-soc` (`ONLINE`), `endpoint-ubuntu-prod` (`ONLINE`), `endpoint-debian-db` (`OFFLINE`, `last_seen` cũ).
  - 1 Process Snapshot trên `endpoint-ubuntu-prod` (gồm các tiến trình mẫu như `nc` ở `/tmp/nc`, `bash`, `nginx`, `python3`).
  - Các bản ghi FIM Baseline cho `/etc/passwd`, `/etc/shadow`, `/etc/sudoers`.
  - 3 Security Events và 3 Alerts (1 `critical` trạng thái `new`, 1 `high` trạng thái `acknowledged`, 1 `medium` trạng thái `new`).
- **Phân biệt dữ liệu mẫu và dữ liệu thật:** Dữ liệu mẫu dùng `agent_id` bắt đầu bằng `endpoint-` (`endpoint-kali-soc`, `endpoint-ubuntu-prod`, `endpoint-debian-db`). Do không có tiến trình Agent chạy nền gửi Heartbeat cho 3 ID này, chúng sẽ chuyển sang `OFFLINE` sau 15 giây.

#### B. Script mô phỏng tấn công tương tác (`scripts/simulate_attack_scenario.py`)
- **Mục đích:** Gửi dữ liệu tấn công mô phỏng qua HTTP API thật tới Server đang chạy (từng bước nhấn `ENTER` hoặc tự động).
- **Tham số CLI thực tế:**
  - Chạy tương tác (nhấn `ENTER` từng bước): `python3 scripts/simulate_attack_scenario.py`
  - Chạy tự động hoàn toàn: `python3 scripts/simulate_attack_scenario.py --auto`
- **Lưu ý:** Script tạo endpoint `demo-workstation-01`, tạo và sửa tệp tạm `/tmp/mini_edr_demo/secure_config.conf`, gửi sự kiện FIM và gửi Process Snapshot giả lập `/tmp/nc -lvnp 4444 -e /bin/bash`, sau đó tự dọn thư mục `/tmp/mini_edr_demo` ở cuối script.

#### C. Làm sạch / Reset dữ liệu sau demo (quy trình an toàn có sao lưu)

> **CẢNH BÁO AN TOÀN:** Thao tác xóa `data/mini_edr.db` sẽ **xóa vĩnh viễn toàn bộ** lịch sử Endpoint, Process Snapshot, Security Event và Alert hiện có. Chỉ thực hiện khi bạn muốn làm sạch dữ liệu thử nghiệm và luôn sao lưu trước khi xóa.

1. Dừng Server và Agent (`Ctrl + C`) để giải phóng khóa SQLite.
2. **Sao lưu (Backup)** cơ sở dữ liệu hiện tại vào thư mục `backups/`:
   ```bash
   mkdir -p backups
   cp data/mini_edr.db "backups/mini_edr.db.bak.$(date +%Y%m%d_%H%M%S)"
   ```
3. Xóa tệp SQLite database cũ (chỉ thực hiện sau khi đã xác nhận có bản sao lưu ở bước 2):
   ```bash
   rm -f data/mini_edr.db data/mini_edr.db-wal data/mini_edr.db-shm
   ```
4. Khởi động lại Server (`python3 -m server.app`) để tự động tạo lại schema sạch 100%.

---

## PHẦN VII – XỬ LÝ SỰ CỐ VÀ GIỚI HẠN

### 23. Troubleshooting

| Hiện tượng | Nguyên nhân có thể | Cách kiểm tra | Hướng xử lý |
|---|---|---|---|
| **Server không khởi động** (`ValueError: EDR_API_TOKEN is missing or too weak`) | Chưa tạo `.env`, hoặc `EDR_API_TOKEN` ngắn hơn 32 ký tự, hoặc đang để chuỗi mẫu | Kiểm tra nội dung `.env`: `cat .env` | Sinh token mới bằng `python3 -c "import secrets; print(secrets.token_urlsafe(32))"` và dán vào `EDR_API_TOKEN` trong `.env`. |
| **Port đã được sử dụng** (`Address already in use`) | Đã có một tiến trình Flask hoặc dịch vụ khác đang chiếm cổng `5000` | `ss -tulpn \| grep 5000` hoặc `lsof -i :5000` | Dừng tiến trình cũ (`kill <PID>`) hoặc đổi `EDR_PORT` trong `.env` (ví dụ `5001`). |
| **Agent không kết nối được Server** | Server chưa chạy, sai `EDR_SERVER_URL`, hoặc tường lửa chặn cổng `5000` trên máy khác | `curl -i http://<server-ip>:5000/health` | Khởi động Server; kiểm tra `EDR_HOST=0.0.0.0` nếu chạy khác máy; mở cổng firewall `5000/tcp`. |
| **Lỗi HTTP 401 Unauthorized** | `EDR_API_TOKEN` giữa Agent và Server không khớp, hoặc thiếu header `Authorization: Bearer ...` | Kiểm tra log Agent và so sánh `EDR_API_TOKEN` trên 2 máy | Đồng bộ chính xác giá trị `EDR_API_TOKEN` trong `.env` của cả Server và Agent. |
| **Agent không xuất hiện trên Dashboard** | Chưa qua chu kỳ Heartbeat đầu tiên, hoặc nhầm database path | Xem log Agent xem có dòng `Heartbeat transmitted successfully`, kiểm tra `EDR_DATABASE_PATH` | Đợi tối thiểu 5 giây; kiểm tra bảng `endpoints` bằng `sqlite3 data/mini_edr.db "SELECT agent_id FROM endpoints;"`. |
| **Endpoint hiển thị Offline** | Agent đã dừng, mất mạng, hoặc chưa gửi Heartbeat quá `EDR_OFFLINE_AFTER_SECONDS` (15s) | Kiểm tra tiến trình Agent còn chạy không, kiểm tra `last_seen` trong DB | Chạy lại `python3 -m agent` và chờ 5 giây rồi tải lại Dashboard. |
| **FIM không phát hiện thay đổi** | Tệp nằm ngoài `EDR_MONITORED_PATHS`, chưa hết chu kỳ `EDR_FIM_SCAN_INTERVAL` (30s), tệp là symlink, hoặc lớn hơn 50 MiB | Xem log Agent (`Monitored: ...`), kiểm tra `ls -la` xem có phải symlink không | Đặt tệp trong thư mục nằm trong `EDR_MONITORED_PATHS`, tránh dùng symlink (FIM cố tình chặn symlink để chống TOCTOU). |
| **Không tạo Alert dù đã có Event** | Sự kiện chỉ đạt mức `medium` đơn lẻ (như High CPU đơn lẻ hoặc mới tạo tệp `/tmp` chưa thực thi) | Mở `/events` kiểm tra xem Security Event đã được ghi nhận chưa | Kiểm tra điều kiện trong `config/rules.json`: Alert đơn lẻ chỉ tự tạo cho `high`/`critical`, còn `medium` cần Correlation $\ge 75$ điểm. |
| **Dashboard không hiển thị dữ liệu** | Chưa đăng nhập session (`/login`), chưa chạy Agent/Seeder, hoặc bộ lọc đang chọn sai điều kiện | Kiểm tra URL có đang ở `/login` hoặc bộ lọc `/alerts` có đang chọn `status`/`severity` hẹp quá không | Đăng nhập bằng `EDR_API_TOKEN`; bấm `ĐẶT LẠI BỘ LỌC` ở `/alerts` hoặc `/events`. |
| **SQLite database lỗi hoặc không thể ghi** | Chạy bằng user không có quyền ghi vào `data/`, hoặc quên tắt các tiến trình đang giữ khóa | `ls -ld data/ data/mini_edr.db` | Đảm bảo user chạy Server có quyền ghi vào thư mục `data/` (`chown` nếu trước đó chạy nhầm bằng `sudo`). |
| **Permission denied khi đọc tệp** | Agent chạy bằng user thường nhưng quét tệp chỉ `root` mới đọc được (như `/etc/shadow`) | Xem log `--debug` của Agent | Đây là cơ chế an toàn bình thường (Agent bỏ qua tệp không đủ quyền và chạy tiếp). Để test demo FIM không cần root, hãy giám sát thư mục `/tmp/mini-edr-demo`. |

---

### 24. Giới hạn hệ thống

Các giới hạn dưới đây đã được xác nhận trong mã nguồn và tài liệu nghiệm thu của dự án (`README.md`, `detection/RULE_REGISTRY.md`, `docs/THESIS_DEFENSE_QA.md`):

1. **Cơ chế thu thập tiến trình dạng Polling (`/proc`):**
   - `ProcessCollector` quét định kỳ mỗi 10 giây (mặc định). Các tiến trình tồn tại siêu ngắn (dưới 10 giây, kết thúc trước khi chu kỳ quét diễn ra) có thể bị bỏ lỡ.
2. **Phạm vi giám sát FIM giới hạn:**
   - Chỉ giám sát danh sách thư mục cấu hình trong `EDR_MONITORED_PATHS` (mặc định `/etc,/bin,/tmp`), bỏ qua symbolic link, và bỏ qua tệp có kích thước lớn hơn `50 MiB` (`DEFAULT_MAX_FILE_SIZE`).
   - Nếu chạy Agent không có quyền `root`, một số tệp nhạy cảm như `/etc/shadow` không thể băm được do giới hạn quyền hệ điều hành.
3. **Phát hiện dựa trên Rule (Rule-Based Heuristics):**
   - Các quy tắc trong `config/rules.json` giúp minh bạch và giải thích được, nhưng không thể phát hiện các kỹ thuật né tránh nâng cao như kernel rootkit, memory-only injection hoặc mã độc làm xáo trộn đường dẫn/hành vi ngoài tập rule đã định nghĩa.
4. **Không tự động ngăn chặn (No Active Response / No Auto-Kill):**
   - Hệ thống **không** tự động kill process hay cách ly (quarantine) tệp tin nhằm đảm bảo an toàn cho máy chủ và môi trường chấm thi; mọi quyết định xử lý do chuyên viên SOC thực hiện.
5. **Xác thực bằng Bearer Token dùng chung:**
   - Các Agent và người vận hành Web Console hiện dùng chung `EDR_API_TOKEN` cấu hình qua `.env`, phù hợp cho môi trường lab một người quản trị, chưa có hệ thống quản lý đa tài khoản (RBAC) hay cấp phát token riêng từng Agent.
6. **Khả năng mở rộng của SQLite và Spool:**
   - SQLite WAL phù hợp cho mô hình phòng lab/quy mô nhỏ (single-writer, multiple-reader), không thiết kế cho hệ thống doanh nghiệp hàng nghìn máy trạm đồng thời.
   - Local Event Spool của Agent giới hạn `max_spool_size = 1000` sự kiện; nếu mất mạng quá lâu làm đầy hàng đợi, spool sẽ thả sự kiện chưa xác nhận cũ nhất theo chính sách FIFO.

**Định hướng phát triển trong tương lai (nếu mở rộng sau đồ án):**
- Bổ sung theo dõi sự kiện kernel thời gian thực (như `eBPF` hoặc `auditd`) để bắt tiến trình sống ngắn.
- Tách tài khoản người dùng Web Dashboard (RBAC) và cấp khóa xác thực riêng biệt cho từng Agent (mTLS hoặc per-agent API key).
- Hỗ trợ cơ chế cô lập/diệt tiến trình có xác nhận hai bước từ Dashboard và nâng cấp lên cơ sở dữ liệu phân tán (PostgreSQL) khi cần mở rộng quy mô.
