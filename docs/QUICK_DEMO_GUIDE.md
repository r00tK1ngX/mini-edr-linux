# MINI EDR FOR LINUX – QUICK DEMO & OPERATION GUIDE

Tài liệu hướng dẫn vận hành nhanh và trình diễn thực tế hệ thống **Mini EDR for Linux** trong thời lượng **5–7 phút**, đối chiếu trực tiếp với mã nguồn hiện tại trên nhánh `main`.

---

## Mục lục

- [PHẦN 1 – Tổng quan cực nhanh](#phần-1--tổng-quan-cực-nhanh)
- [PHẦN 2 – Chuẩn bị môi trường](#phần-2--chuẩn-bị-môi-trường)
- [PHẦN 3 – Khởi động hệ thống](#phần-3--khởi-động-hệ-thống)
- [PHẦN 4 – Kịch bản demo nhanh 5–7 phút](#phần-4--kịch-bản-demo-nhanh-57-phút)
  - [Bảng điều phối thời gian tổng thể](#bảng-điều-phối-thời-gian-tổng-thể)
  - [Demo 1 – Endpoint Registration & Heartbeat](#demo-1--endpoint-registration--heartbeat)
  - [Demo 2 – Process Monitoring](#demo-2--process-monitoring)
  - [Demo 3 – File Integrity Monitoring](#demo-3--file-integrity-monitoring)
  - [Demo 4 – Detection Engine](#demo-4--detection-engine)
  - [Demo 5 – Alert Investigation](#demo-5--alert-investigation)
  - [Demo 6 – Endpoint Offline/Online](#demo-6--endpoint-offlineonline)
- [PHẦN 5 – Các lệnh hữu ích](#phần-5--các-lệnh-hữu-ích)
- [PHẦN 6 – Troubleshooting](#phần-6--troubleshooting)
- [PHẦN 7 – Dừng hệ thống và bảo vệ dữ liệu](#phần-7--dừng-hệ-thống-và-bảo-vệ-dữ-liệu)
- [PHẦN 8 – Checklist trước buổi báo cáo](#phần-8--checklist-trước-buổi-báo-cáo)
- [PHẦN 9 – Lời dẫn thuyết trình nhanh](#phần-9--lời-dẫn-thuyết-trình-nhanh)

---

## PHẦN 1 – Tổng quan cực nhanh

**Mini EDR for Linux** là hệ thống giám sát và phát hiện mối đe dọa đầu cuối (*Endpoint Detection and Response*) quy mô đồ án học thuật, viết bằng Python cho môi trường Linux.

- **Các thành phần chính:**
  - `agent/` — Linux Agent thu thập tài nguyên (`SystemCollector`), tiến trình (`/proc` qua `ProcessCollector`), toàn vẹn tệp (`FileIntegrityMonitor` dùng SHA-256 + `os.O_NOFOLLOW`) và hàng đợi SQLite cục bộ (`EventSpool`).
  - `server/` — Flask API (`server/routes.py`) & Web Console (`server/web.py`) xác thực Bearer Token / Session / CSRF, lưu trữ qua DAL (`server/repositories/`).
  - `detection/` — Động cơ đánh giá quy tắc (`RuleRegistry`), phân tích tương quan (`CorrelationEngine`), quản lý quy tắc tại `config/rules.json`.
  - `templates/` & `static/` — Giao diện Web Dashboard **Minimal Cyberpunk SOC Command Center** (tiếng Việt, phông `Be Vietnam Pro` lưu cục bộ offline).
- **Luồng hoạt động cốt lõi:**
  `Linux Agent → Flask API → SQLite (WAL) → Detection Engine → Dashboard`
- **Chức năng hiện có:** Giám sát máy trạm Online/Offline (`Heartbeat`), chụp danh sách tiến trình (`Process Snapshot`), giám sát toàn vẹn tệp tạo/sửa/xóa (`FIM`), phát hiện dựa trên quy tắc + tương quan đa tín hiệu (`Correlation`), quản lý vòng đời cảnh báo (`ACK`, `Resolve`, `Dismiss`) và xem JSON `Evidence`.
- **Chức năng chưa triển khai (ngoài phạm vi đồ án):** Giám sát nhân hệ điều hành thời gian thực bằng `eBPF`, tự động diệt tiến trình (`auto-kill`), tự động cách ly tệp (`quarantine`), phân quyền nhiều tài khoản (`RBAC`), hoặc mô hình học máy (`Machine Learning`).

---

## PHẦN 2 – Chuẩn bị môi trường

- **Hệ điều hành & Python:** Linux (Ubuntu 22.04+, Debian 12+, Kali Linux) và **Python 3.10+** (do `agent/system_collector.py` dùng `platform.freedesktop_os_release()`).
- **Gói phụ thuộc (`requirements.txt`):** `Flask==3.1.3`, `Werkzeug==3.1.9`, `Jinja2==3.1.6`, `psutil==7.2.2`, `python-dotenv==1.2.4`, `pytest==9.1.1`, cùng các thư viện phụ trợ đi kèm.

### Phân biệt ngữ cảnh chạy lệnh

Mọi lệnh khởi chạy Python (`server.app`, `agent`, `scripts/*`) **bắt buộc chạy tại thư mục gốc repository** (ví dụ `/home/kali/Projects/mini-edr-linux`) sau khi đã kích hoạt `.venv`:
- **Terminal 1 (Server):** Chạy Flask API & Web Dashboard.
- **Terminal 2 (Agent):** Chạy Linux Agent thu thập dữ liệu.
- **Terminal 3 (Mô phỏng tình huống):** Tạo tệp thử nghiệm trong `/tmp` hoặc chạy tiến trình kiểm thử an toàn.

### Thiết lập nhanh môi trường & `.env`

Chạy tại **thư mục gốc repository**:

```bash
cd /home/kali/Projects/mini-edr-linux
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Nếu chưa có tệp `.env`, tạo từ mẫu và sinh `EDR_API_TOKEN` (bắt buộc $\ge 32$ ký tự theo `server/app.py`):

```bash
cp .env.example .env
python3 -c "import secrets; print(secrets.token_urlsafe(32))"
```

Mở `.env` và điền token vừa sinh:

```env
EDR_API_TOKEN=<dan-token-toi-thieu-32-ky-tu-vao-day>
EDR_DATABASE_PATH=data/mini_edr.db
EDR_OFFLINE_AFTER_SECONDS=15
EDR_HOST=127.0.0.1
EDR_PORT=5000
```

Kiểm tra nhanh cấu hình trước khi chạy (không in lộ giá trị token ra màn hình trình chiếu):

```bash
python3 -c "from dotenv import load_dotenv; import os; load_dotenv(); t=os.getenv('EDR_API_TOKEN',''); print('Token OK (len>=32):', len(t)>=32); print('Host:', os.getenv('EDR_HOST'), 'Port:', os.getenv('EDR_PORT'), 'Offline(s):', os.getenv('EDR_OFFLINE_AFTER_SECONDS'))"
```

*Lưu ý đăng nhập:* Web Dashboard sử dụng chính giá trị `EDR_API_TOKEN` trong `.env` làm mã xác thực tại trang `/login` (không dùng cặp username/password riêng).

---

## PHẦN 3 – Khởi động hệ thống

### Terminal 1 – Server

Chạy tại thư mục gốc repository (đã `source .venv/bin/activate`):

```bash
python3 -m server.app
```

- **Kết quả mong đợi:**
  ```text
   * Serving Flask app 'server.app'
   * Debug mode: off
   * Running on http://127.0.0.1:5000
  ```
- **Kiểm tra `/health` (ở terminal khác):**
  ```bash
  curl -i http://127.0.0.1:5000/health
  ```
  Trả về `HTTP/1.1 200 OK` và JSON `{"service":"mini-edr-server","status":"ok","version":"0.2.0"}`.
- **Xử lý nếu cổng `5000` đang bị chiếm (`Address already in use`):**
  ```bash
  ss -tulpn | grep 5000
  ```
  Dừng tiến trình cũ (`kill <PID>`) hoặc đổi `EDR_PORT=5001` trong `.env` rồi chạy lại Server.

### Terminal 2 – Agent

Chạy tại thư mục gốc repository (đã `source .venv/bin/activate`). Để demo nhanh trong 5–7 phút mà không phải chờ chu kỳ FIM mặc định `30s`, đặt biến môi trường rút ngắn chu kỳ và chỉ định thư mục demo riêng trong `/tmp`:

```bash
mkdir -p /tmp/mini-edr-demo
echo "baseline-v1" > /tmp/mini-edr-demo/config.txt
EDR_MONITORED_PATHS=/tmp/mini-edr-demo EDR_PROCESS_SCAN_INTERVAL=5 EDR_FIM_SCAN_INTERVAL=5 python3 -m agent --agent-id demo-node-01
```

- **Tùy chọn CLI thực tế (`agent/main.py`):**
  - `--server http://<IP>:<PORT>`: Chỉ định Server URL (mặc định đọc từ `EDR_SERVER_URL` hoặc `http://127.0.0.1:5000`).
  - `--agent-id <ID>`: Ghi đè Agent ID (mặc định dùng `EDR_AGENT_ID`, hoặc hostname của máy, hoặc `lab-linux-01`).
  - `--once` / `--debug`: Chạy 1 chu kỳ rồi thoát / bật log chi tiết.
- **Kết quả mong đợi & xác minh Heartbeat:** Log trên Terminal 2 in ra:
  ```text
  [INFO] [mini_edr_agent] Server connectivity verified (status: ok)
  [INFO] [mini_edr_agent] Heartbeat transmitted successfully for agent 'demo-node-01'
  [INFO] [mini_edr_agent] Process snapshot transmitted (<N> processes)
  [INFO] [mini_edr_agent] Initial FIM baseline established and synced (1 files)
  ```

### Browser – Dashboard

- **URL truy cập:** `http://127.0.0.1:5000` (tự chuyển hướng tới `/dashboard`, nếu chưa xác thực sẽ chuyển tới `/login`).
- **Đăng nhập:** Dán `EDR_API_TOKEN` từ `.env` và bấm **`AUTHENTICATE SESSION // ĐĂNG NHẬP`**.
- **Các trang chính:**
  - `/dashboard` — **Tổng quan SOC**: 4 thẻ KPI, thanh đo CPU/RAM/Disk trung bình, phân bố mức độ sự cố, bảng sự cố & nhật ký gần đây.
  - `/endpoints` — **Máy tính đầu cuối**: danh sách máy trạm, lọc `TẤT CẢ` / `ĐANG HOẠT ĐỘNG` / `NGOẠI TUYẾN`, tìm kiếm, nút **`Kiểm tra`**.
  - `/alerts` — **Sự cố & Cảnh báo**: lọc đa chiều, nút **`Minh chứng`**, **`Xác nhận`**, **`Giải quyết`**, **`Bỏ qua`**.
  - `/events` — **Nhật ký sự kiện**: lọc theo mức độ và loại sự kiện, nút **`XEM JSON`**.

---

## PHẦN 4 – Kịch bản demo nhanh 5–7 phút

### Bảng điều phối thời gian tổng thể

| Thời gian | Thao tác | Kết quả mong đợi | Nội dung cần giải thích |
|---|---|---|---|
| **0:00 – 0:45** | Mở `/dashboard` & chạy Agent ở Terminal 2 (`Demo 1`) | Endpoint `demo-node-01` lên `ONLINE` trên `/endpoints` | Kiến trúc Agent $\rightarrow$ API $\rightarrow$ SQLite WAL $\rightarrow$ Dashboard và cơ chế Heartbeat `5s` |
| **0:45 – 1:30** | Bấm **`Kiểm tra`** trên `demo-node-01` (`Demo 2`) | Modal hiển thị số tệp FIM (`1`) và Top 15 tiến trình từ `/proc` | Cách `ProcessCollector` chụp snapshot định kỳ mà không dùng kernel driver |
| **1:30 – 2:45** | Tạo, sửa, xóa tệp trong `/tmp/mini-edr-demo` (`Demo 3`) | `/events` ghi nhận `fim_file_created`, `fim_file_modified`, `fim_file_deleted` | Cơ chế băm SHA-256, chống symlink `O_NOFOLLOW`, lưu spool cục bộ khi mất mạng |
| **2:45 – 4:00** | Chạy bản sao `/bin/sleep` tại `/tmp/mini-edr-demo/demo_worker` (`Demo 4`) | Sinh Alert mức `CRITICAL` (`rule-correlated-multistage`) hoặc `HIGH` (`rule-process-suspicious-path`) | Phân biệt Rule đơn lẻ vs Correlation đa tín hiệu (cửa sổ `300s`, ngưỡng `75` điểm) |
| **4:00 – 5:15** | Vào `/alerts`: bấm **`Minh chứng`**, **`Xác nhận`**, **`Giải quyết`** (`Demo 5`) | Modal hiển thị JSON + event liên kết; trạng thái chuyển `NEW` $\rightarrow$ `ACKNOWLEDGED` $\rightarrow$ `RESOLVED` | Quy trình Incident Triage của SOC, bảo vệ CSRF và chống DOM XSS |
| **5:15 – 6:15** | Nhấn `Ctrl + C` dừng Agent, chờ $>15$s rồi bật lại (`Demo 6`) | Endpoint chuyển `OFFLINE` sau 15s và chuyển lại `ONLINE` khi bật Agent | Cơ chế phát hiện mất kết nối dựa trên `EDR_OFFLINE_AFTER_SECONDS=15` |

---

### Demo 1 – Endpoint Registration & Heartbeat

1. Quan sát Terminal 2 đang chạy `python3 -m agent --agent-id demo-node-01`.
2. Trên trình duyệt, mở **`/endpoints`** (hoặc bấm `LÀM MỚI`).
3. **Kết quả mong đợi:** `demo-node-01` xuất hiện với huy hiệu xanh **`ONLINE`**, kèm hostname, IP nội bộ, OS, CPU%, RAM%, Disk%, Uptime và thời gian `HEARTBEAT CUỐI`.
4. *Giải thích:* Mỗi 5 giây (`EDR_HEARTBEAT_INTERVAL=5.0`), Agent gửi `POST /api/v1/heartbeat` và `POST /api/v1/telemetry/system`; Server cập nhật bảng `endpoints` bằng ngữ nghĩa partial-update (`COALESCE`).

### Demo 2 – Process Monitoring

1. Tại **`/endpoints`**, bấm nút **`Kiểm tra`** ở dòng `demo-node-01`.
2. **Kết quả mong đợi:** Modal mở ra hiển thị tổng số tiến trình trong snapshot mới nhất, số tệp đang theo dõi (`MONITORED FILES (FIM)`), và bảng Top 15 tiến trình theo CPU% (`PID`, `PROCESS`, `USER`, `CPU%`, `RAM%`, `EXECUTABLE PATH`).
3. *Giải thích:* `ProcessCollector` thu thập snapshot từ `/proc` mỗi 10 giây mặc định (hoặc `5s` theo tham số demo đã đặt) và gửi qua `POST /api/v1/telemetry/processes`.

### Demo 3 – File Integrity Monitoring

Thực hiện tuần tự tại **Terminal 3** trong thư mục `/tmp/mini-edr-demo` (tuyệt đối không thao tác trên tệp hệ thống):

```bash
# 1. Tạo tệp mới (Create)
echo "created-content" > /tmp/mini-edr-demo/new_test.txt
sleep 6

# 2. Sửa tệp gốc (Modify)
echo "modified-content-v2" > /tmp/mini-edr-demo/config.txt
sleep 6

# 3. Xóa tệp vừa tạo (Delete)
rm /tmp/mini-edr-demo/new_test.txt
```

Chờ ~6 giây rồi mở **`/events`** (bấm **`ĐỒNG BỘ SỰ KIỆN`**):
- **Kết quả mong đợi:** Xuất hiện đủ 3 loại sự kiện `fim_file_created`, `fim_file_modified`, `fim_file_deleted`. Bấm **`XEM JSON`** để thấy `file_path`, `previous_sha256`, `current_sha256`.

### Demo 4 – Detection Engine

Tạo tình huống kích hoạt rule thực tế bằng bản sao an toàn của `/bin/sleep` tại **Terminal 3**:

```bash
cp /bin/sleep /tmp/mini-edr-demo/demo_worker
chmod +x /tmp/mini-edr-demo/demo_worker
/tmp/mini-edr-demo/demo_worker 45
```

Chờ ~6 giây để Agent quét FIM + Process Snapshot, sau đó mở **`/alerts`**:
- **Cơ chế phân biệt bắt buộc nắm rõ khi thuyết trình:**
  1. **Quy tắc đánh giá Process Snapshot (`DetectionEngine.evaluate_process_snapshot`):** Các quy tắc mức `high`/`critical` (như `rule-process-suspicious-path`, `rule-process-hidden-binary`, `rule-proc-shell-spawn`) luôn tạo Alert ngay. Ngược lại, quy tắc mức `medium` đơn lẻ của tiến trình (`rule-process-high-cpu`, `rule-process-high-memory`) **chỉ ghi nhận `Security Event`**, không tự sinh Alert để tránh báo động giả.
  2. **Quy tắc đánh giá Security Event (`DetectionEngine.evaluate_security_event`):** Khi Agent gửi sự kiện FIM, `rule-fim-sensitive-tampered` (`high`/`critical`) và `rule-fim-dropped-binary` (`medium` khi tạo tệp mới trong `/tmp`, `/var/tmp`, `/dev/shm`) đều có thể tạo Alert tương ứng.
  3. **Quy tắc Correlation (`rule-correlated-multistage`):** Kết hợp $\ge 2$ yếu tố trên cùng tiến trình (ví dụ `suspicious_execution_path` +50 điểm và `fim_dropped_and_executed` +50 điểm trong cửa sổ `300s`), đạt ngưỡng $\ge 75$ điểm ($\ge 85$ điểm $\rightarrow$ `CRITICAL`).
- **Kết quả mong đợi:** Trong ví dụ trên, nếu `demo_worker` được quét sau sự kiện tạo tệp FIM, hệ thống sinh Alert `CRITICAL` (`rule-correlated-multistage`, điểm 100/100); nếu snapshot chạy trước khi FIM gửi sự kiện tạo tệp, tối thiểu vẫn sinh Alert `HIGH` (`rule-process-suspicious-path`) và Alert `MEDIUM` (`rule-fim-dropped-binary`).

### Demo 5 – Alert Investigation

Tại trang **`/alerts`**:
1. Chọn Alert vừa sinh ra, bấm **`Minh chứng`** $\rightarrow$ Quan sát thông tin `RULE ID`, `AGENT`, và danh sách các `Security Events` liên kết bên dưới. Đóng modal.
2. Bấm **`Xác nhận`** (ACK) $\rightarrow$ Huy hiệu trạng thái đổi sang `ACKNOWLEDGED` (màu hổ phách) và hiện thông báo góc dưới phải mà không cần reload trang.
3. Bấm **`Giải quyết`** (Resolve) $\rightarrow$ Nhập ghi chú: `Đã kiểm tra tiến trình demo_worker trong /tmp/mini-edr-demo và dừng tiến trình thử nghiệm.` $\rightarrow$ Bấm **`Xác nhận giải quyết`**.
4. **Kết quả mong đợi:** Trạng thái chuyển sang **`RESOLVED`** (màu xanh lá), hiển thị thời gian xử lý và ghi chú. (Ngoài ra có nút **`Bỏ qua`** cho thao tác Dismiss cảnh báo giả).

### Demo 6 – Endpoint Offline/Online

1. Quay lại **Terminal 2**, nhấn **`Ctrl + C`** để dừng Agent sạch sẽ.
2. Chờ **16–20 giây** (vượt ngưỡng `EDR_OFFLINE_AFTER_SECONDS=15` trong `.env`).
3. Trên **`/endpoints`**, bấm **`LÀM MỚI`** $\rightarrow$ `demo-node-01` chuyển sang **`OFFLINE`**.
4. Khởi động lại Agent ở Terminal 2 bằng lệnh cũ, chờ **5 giây** rồi bấm **`LÀM MỚI`** $\rightarrow$ `demo-node-01` trở lại **`ONLINE`**.

---

## PHẦN 5 – Các lệnh hữu ích

| Mục đích | Lệnh thực hiện | Chạy ở thư mục | Thay đổi dữ liệu? |
|---|---|---|---|
| **Khởi động Server** | `python3 -m server.app` | Thư mục gốc repo | Tạo/cập nhật DB nếu chưa có |
| **Khởi động Agent** | `python3 -m agent` | Thư mục gốc repo | Ghi telemetry vào DB & spool |
| **Kiểm tra Health API** | `curl -i http://127.0.0.1:5000/health` | Bất kỳ | Không |
| **Kiểm tra log Server/Agent** | Quan sát trực tiếp stdout ở Terminal 1 / Terminal 2 | - | Không |
| **Kiểm tra process đang chạy** | `ps aux \| grep -E "server\.app\|agent"` | Bất kỳ | Không |
| **Kiểm tra port 5000** | `ss -tulpn \| grep 5000` | Bất kỳ | Không |
| **Kiểm tra trạng thái Git** | `git status -sb && git log -1 --oneline` | Thư mục gốc repo | Không |
| **Chạy bộ Test Suite** | `.venv/bin/pytest -v` | Thư mục gốc repo | Không (dùng DB tạm trong `tmp_path`) |
| **Nạp dữ liệu mẫu (Seeder)** | `python3 scripts/seed_demo_data.py` | Thư mục gốc repo | **Có** (upsert 3 endpoint mẫu, events, alerts vào DB) |
| **Chạy Attack Simulation** | `python3 scripts/simulate_attack_scenario.py` (hoặc `--auto`) | Thư mục gốc repo | **Có** (gửi dữ liệu mô phỏng qua API vào DB) |

---

## PHẦN 6 – Troubleshooting

| STT | Hiện tượng & Dấu hiệu | Nguyên nhân có thể | Lệnh kiểm tra | Cách khắc phục |
| :---: | :--- | :--- | :--- | :--- |
| **1** | **Server không khởi động** (`ValueError: EDR_API_TOKEN is missing or too weak`) | Thiếu `.env` hoặc token $< 32$ ký tự / còn placeholder | `grep EDR_API_TOKEN .env` | Sinh token 32+ ký tự (`secrets.token_urlsafe(32)`) và lưu vào `.env`. |
| **2** | **Port bị chiếm** (`Address already in use`) | Đã có tiến trình khác lắng nghe trên cổng `5000` | `ss -tulpn \| grep 5000` | Dừng tiến trình cũ (`kill <PID>`) hoặc đổi `EDR_PORT` trong `.env`. |
| **3** | **Agent không kết nối được Server** (`Connection refused` / warning unreachable) | Server chưa chạy, sai `EDR_SERVER_URL`, hoặc firewall chặn khi chạy 2 máy | `curl -i http://127.0.0.1:5000/health` | Bật Server trước; nếu khác máy đặt `EDR_HOST=0.0.0.0` và mở port `5000/tcp`. |
| **4** | **Endpoint không xuất hiện** | Agent lỗi HTTP 401 hoặc chưa qua chu kỳ Heartbeat đầu | Xem log Terminal 2; `sqlite3 data/mini_edr.db "SELECT agent_id FROM endpoints;"` | Kiểm tra `EDR_API_TOKEN` khớp giữa Server & Agent; chờ 5 giây rồi F5. |
| **5** | **Endpoint luôn OFFLINE** | Agent đã dừng hoặc `last_seen` cũ hơn `15s` (ví dụ máy từ demo seeder) | `ps aux \| grep agent` | Chạy `python3 -m agent --agent-id <ID>` để duy trì Heartbeat mỗi 5 giây. |
| **6** | **Không có Process Snapshot** | Chưa hết chu kỳ `EDR_PROCESS_SCAN_INTERVAL` (`10s` mặc định) | Xem log Terminal 2 dòng `Process snapshot transmitted` | Chờ hết chu kỳ quét hoặc đặt `EDR_PROCESS_SCAN_INTERVAL=5`. |
| **7** | **FIM không tạo Event** | Tệp nằm ngoài `EDR_MONITORED_PATHS`, chưa hết chu kỳ `30s`, là symlink, hoặc $>50$ MiB | Xem dòng `Monitored:` khi Agent khởi động; `ls -la <file>` | Đặt tệp thường (không phải symlink) vào đúng thư mục giám sát và đợi hết chu kỳ FIM. |
| **8** | **Không xuất hiện Alert** | Quy tắc `medium` đơn lẻ của process (High CPU/RAM) chỉ tạo Event, chưa đủ ngưỡng Alert | Kiểm tra trang `/events` | Chạy hành vi mức `high`/`critical` hoặc kích hoạt tổ hợp Correlation $\ge 75$ điểm. |
| **9** | **Không tải được Evidence** | Phiên đăng nhập hết hạn (HTTP 401) hoặc không có event liên kết | Mở DevTools tab Network xem mã trạng thái `/alerts/<id>/detail` | Đăng nhập lại tại `/login`. |
| **10** | **ACK / Resolve thất bại** | Thiếu/hết hạn `X-CSRF-Token`, hoặc Alert đã ở trạng thái `resolved` (không thể ACK lại) | Kiểm tra trạng thái hiện tại của Alert trên bảng | Tải lại trang (`F5`) để làm mới CSRF token; lưu ý Alert đã `RESOLVED` không thể ACK. |
| **11** | **Không đăng nhập được Dashboard** | Nhập sai `EDR_API_TOKEN` hoặc trình duyệt tắt cookie session | Kiểm tra `.env` (`wc -c`) và thông báo lỗi trên `/login` | Copy chính xác giá trị sau `EDR_API_TOKEN=` trong `.env` (không kèm khoảng trắng). |

---

## PHẦN 7 – Dừng hệ thống và bảo vệ dữ liệu

1. **Dừng Agent (Terminal 2):** Nhấn `Ctrl + C` (Agent bắt `SIGINT`, ghi log `Mini EDR Linux Agent stopped cleanly.`).
2. **Dừng Server (Terminal 1):** Nhấn `Ctrl + C`.
3. **Dọn tệp thử nghiệm tạm trong `/tmp`:**
   ```bash
   rm -rf /tmp/mini-edr-demo
   ```
4. **Kiểm tra không còn process chạy nền:**
   ```bash
   ps aux | grep -E "server\.app|agent" | grep -v grep
   ```
5. **Giữ nguyên & sao lưu SQLite database (`data/mini_edr.db`):**
   Không xóa database sau khi dừng hệ thống nếu bạn muốn giữ lại lịch sử để kiểm tra. Khi cần sao lưu trước buổi demo:
   ```bash
   mkdir -p backups
   cp data/mini_edr.db "backups/mini_edr.db.bak.$(date +%Y%m%d_%H%M%S)"
   ```

> **CẢNH BÁO:** Không sử dụng `rm -f data/mini_edr.db*` như một thao tác dọn dẹp mặc định. Lệnh đó sẽ **xóa vĩnh viễn toàn bộ** dữ liệu Endpoint, Process Snapshot, Security Event và Alert đã thu thập.
> Nếu cần môi trường sạch riêng cho buổi demo mà không ảnh hưởng dữ liệu chính, hãy chạy cả Server và Agent với một đường dẫn database demo riêng qua biến môi trường:
> ```bash
> EDR_DATABASE_PATH=data/demo_session.db python3 -m server.app
> ```

---

## PHẦN 8 – Checklist trước buổi báo cáo

- [ ] Server hoạt động (`curl http://127.0.0.1:5000/health` trả về `ok`).
- [ ] Agent kết nối thành công.
- [ ] Dashboard truy cập được (`http://127.0.0.1:5000`).
- [ ] Endpoint ONLINE trên `/endpoints`.
- [ ] Process Snapshot có dữ liệu trong modal **`Kiểm tra`**.
- [ ] FIM hoạt động (đã tạo sẵn `/tmp/mini-edr-demo/config.txt`).
- [ ] Detection tạo Alert khi chạy thử kịch bản.
- [ ] Evidence hiển thị đầy đủ khi bấm **`Minh chứng`**.
- [ ] ACK/Resolve hoạt động trên `/alerts`.
- [ ] OFFLINE/ONLINE hoạt động (đợi $>15$s sau khi dừng Agent).
- [ ] Đã chuẩn bị ảnh chụp màn hình (hoặc video quay dự phòng).
- [ ] Đã chuẩn bị môi trường dự phòng (`python3 scripts/seed_demo_data.py` hoặc `python3 scripts/simulate_attack_scenario.py --auto`).

---

## PHẦN 9 – Lời dẫn thuyết trình nhanh

- **[0:00 – 0:45 | Mở đầu & Kết nối Endpoint]:**
  *"Thưa thầy/cô, em xin trình bày hệ thống Mini EDR for Linux phục vụ giám sát tiến trình và tính toàn vẹn tệp tin trên máy trạm Linux. Dữ liệu từ Linux Agent được gửi qua REST API về Flask Server, lưu tại SQLite chế độ WAL, qua Detection Engine để đánh giá quy tắc và hiển thị lên Web Dashboard. Khi em khởi chạy Agent `demo-node-01`, Agent gửi Heartbeat mỗi 5 giây nên trên màn hình Quản lý máy tính đầu cuối, thiết bị lập tức chuyển trạng thái ONLINE cùng các thông số CPU, RAM, Disk thực tế."*
- **[0:45 – 1:30 | Process Monitoring]:**
  *"Khi bấm nút Kiểm tra, hệ thống tải Process Snapshot gần nhất đọc từ `/proc` bằng `psutil`, cho phép quan sát PID, PPID, user và đường dẫn tệp thực thi của các tiến trình đang chạy mà không cần can thiệp kernel eBPF."*
- **[1:30 – 2:45 | File Integrity Monitoring]:**
  *"Tiếp theo là chức năng giám sát toàn vẹn tệp tin FIM. Trong thư mục thử nghiệm `/tmp/mini-edr-demo`, khi em tạo tệp mới, chỉnh sửa nội dung và xóa tệp, Agent tính mã băm SHA-256 kết hợp cờ `O_NOFOLLOW` chống tấn công symlink, đẩy sự kiện về trang Nhật ký sự kiện. Ở đây ta thấy đầy đủ 3 sự kiện tạo, sửa, xóa kèm mã băm trước và sau khi thay đổi."*
- **[2:45 – 4:00 | Detection Engine & Correlation]:**
  *"Để minh họa Detection Engine, em chạy một tiến trình thử nghiệm an toàn được đặt trong `/tmp/mini-edr-demo`. Khác với các chỉ số đơn lẻ mức trung bình như CPU cao vốn chỉ ghi nhận Event để tránh báo động giả, hành vi chạy tệp thực thi từ thư mục tạm kết hợp với sự kiện FIM mới tạo tệp trong vòng 300 giây được Correlation Engine chấm 100 điểm rủi ro và sinh Alert mức CRITICAL."*
- **[4:00 – 5:15 | Alert Investigation – ACK vs Resolve]:**
  *"Chuyển sang trang Sự cố & Cảnh báo, chuyên viên SOC bấm Minh chứng để kiểm tra JSON chi tiết và các Event liên kết. Sau đó, em bấm Xác nhận (ACK) để đánh dấu đang tiếp nhận xử lý, rồi bấm Giải quyết (Resolve) kèm ghi chú biện pháp khắc phục để đóng sự cố. Việc tách riêng ACK và Resolve giúp phân biệt rõ giai đoạn đang điều tra với giai đoạn đã xử lý xong."*
- **[5:15 – 6:15 | Offline/Online & Giới hạn hệ thống]:**
  *"Cuối cùng, khi em dừng Agent và chờ vượt ngưỡng 15 giây, Server tự động cập nhật trạng thái thiết bị sang OFFLINE; khi bật lại Agent, thiết bị phục hồi ONLINE. Về giới hạn, đây là hệ thống quy mô đồ án nên dùng cơ chế polling định kỳ (có thể bỏ sót tiến trình sống quá ngắn), chưa tự động diệt tiến trình để đảm bảo an toàn khi vận hành, và không phải giải pháp EDR thương mại. Em xin cảm ơn thầy/cô."*
