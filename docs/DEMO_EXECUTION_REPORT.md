# BÁO CÁO THỰC THI DEMO & MINH CHỨNG THỰC TẾ — MINI EDR FOR LINUX

**Tài liệu minh chứng vận hành trực tiếp (Live Demo Execution Report)**
**Kết luận tổng thể:** **PASS** (**7/7 kịch bản PASS** — **11 ảnh chụp thực tế** từ trình duyệt Chromium đang kết nối Flask Server & Linux Agent thật)

---

## 1. Thông tin môi trường demo

| Thông số | Giá trị thực tế |
|---|---|
| **Hệ điều hành (OS)** | Kali GNU/Linux Rolling (`x86_64`) |
| **Kernel** | `Linux kali 6.18.12+kali-amd64 #1 SMP PREEMPT_DYNAMIC Kali 6.18.12-1kali1 (2026-02-25)` |
| **Python version** | `Python 3.14.8` (`.venv` cho Server & Agent) |
| **Commit được demo** | `edd59e2` trên nhánh `main` |
| **Database demo** | `data/demo_session.db` (tách biệt hoàn toàn với `data/mini_edr.db` hiện có) |
| **Spool cục bộ** | `/tmp/mini_edr_demo_spool.db` |
| **Thư mục FIM demo** | `/tmp/mini-edr-demo` (`EDR_FIM_SCAN_INTERVAL=5.0`, `EDR_PROCESS_SCAN_INTERVAL=5.0`) |
| **Ngưỡng Offline** | `EDR_OFFLINE_AFTER_SECONDS=15` |
| **Công cụ chụp màn hình** | Chromium (`/usr/bin/chromium` headless + Chrome DevTools Protocol `1440x960`) |
| **Thời gian thực hiện** | `2026-12-02 18:33:20 – 18:34:23 UTC` (`13:33 – 13:34 EST`) |

---

## 2. Sơ đồ luồng demo

```text
Linux Agent (kali-demo-node, /tmp/mini-edr-demo)
  → Flask API (http://127.0.0.1:5000/api/v1/*)
  → SQLite WAL (data/demo_session.db)
  → Detection Engine (Security Event rules & Process Snapshot rules)
  → Alert (tạo trong bảng alerts)
  → Dashboard (Minimal Cyberpunk SOC Command Center)
  → Evidence (/alerts/<id>/detail Modal)
  → ACK / Resolve (X-CSRF-Token)
```

---

## 3. Bảng kết quả

| STT | Kịch bản | Kết quả thực tế | Ảnh minh chứng | Trạng thái |
| :---: | :--- | :--- | :--- | :---: |
| **1** | **Dashboard Overview** | Đăng nhập `/login` thành công, tải `/dashboard`, hiển thị 4 thẻ KPI, thanh đo tài nguyên (`58.1%` RAM, `23.7%` Disk) và 1 endpoint `ONLINE` | `assets/demo/01-dashboard-overview.png` | **PASS** |
| **2** | **Endpoint Heartbeat** | Agent `kali-demo-node` gửi Heartbeat mỗi `5s`, `/endpoints` hiển thị `ONLINE`, hostname `kali`, IP `192.168.1.18`, OS `Kali GNU/Linux Rolling` | `assets/demo/02-endpoint-online.png` | **PASS** |
| **3** | **Process Monitoring** | Agent thu thập `193` tiến trình thực tế; Modal **`Kiểm tra`** hiển thị thông tin máy trạm, `1` FIM file và bảng Top tiến trình từ `/proc` | `assets/demo/03-process-monitoring.png` | **PASS** |
| **4** | **FIM (Create/Modify/Delete)** | Tạo `new_file.txt`, sửa `config.txt`, xóa `new_file.txt` trong `/tmp/mini-edr-demo`; `/events` ghi nhận đủ `fim_file_created`, `fim_file_modified`, `fim_file_deleted` kèm SHA-256 | `assets/demo/04-fim-events.png` | **PASS** |
| **5** | **Detection Engine & Correlation** | Ban đầu gặp `AttributeError` tại `detection/rules.py:466` khi gặp tiến trình kernel `exe_path=None`. Sau khi vá lỗi an toàn + chạy regression test (`303 passed`), chạy lại Agent thật: `Evaluation error = False`, kích hoạt thành công `rule-fim-dropped-binary` (`MEDIUM`), `rule-process-suspicious-path` (`HIGH`) và `rule-correlated-multistage` (`CRITICAL`) trên `demo_worker` | `assets/demo/05-detection-engine.png`, `assets/demo/06-correlation-detection.png` | **PASS** |
| **6** | **Alert Investigation** | Mở modal **`Minh chứng`** xem JSON & Linked Event (`#4`), thực hiện **`Xác nhận`** (ACK -> `ACKNOWLEDGED` + Toast) và **`Giải quyết`** (Resolve -> `RESOLVED` + Toast) thành công | `assets/demo/07-alert-evidence.png`, `08-alert-acknowledged.png`, `09-alert-resolved.png` | **PASS** |
| **7** | **Endpoint Offline / Online** | Dừng Agent và chờ `17s` (> ngưỡng `15s`) -> chuyển `OFFLINE`; bật lại Agent -> phục hồi `ONLINE` | `assets/demo/10-endpoint-offline.png`, `11-endpoint-recovered.png` | **PASS** |

---

## 4. Giải thích từng ảnh minh chứng

### 4.1. DEMO 01 — Dashboard Overview (`01-dashboard-overview.png`)
![Dashboard Overview](assets/demo/01-dashboard-overview.png)
- **Chứng minh:** Giao diện Web Dashboard Minimal Cyberpunk hoạt động ổn định, tải đúng phông chữ cục bộ và đọc dữ liệu thật từ `data/demo_session.db`.
- **Thao tác tạo ra:** Khởi động Server & Agent `kali-demo-node`, đăng nhập `/login` bằng `EDR_API_TOKEN` hợp lệ và truy cập `/dashboard`.
- **Kết quả quan sát:** KPI `MONITORED ENDPOINTS` hiển thị `1` (`1 ĐANG HOẠT ĐỘNG • 0 NGOẠI TUYẾN`), `AVG MEMORY UTILIZATION` là `58.1%`, `AVG DISK STORAGE` là `23.7%`.

### 4.2. DEMO 02 — Endpoint Heartbeat (`02-endpoint-online.png`)
![Endpoint Online](assets/demo/02-endpoint-online.png)
- **Chứng minh:** Agent tự đăng ký và duy trì kết nối qua Heartbeat định kỳ.
- **Thao tác tạo ra:** Chờ Agent gửi bản tin Heartbeat + System Telemetry đầu tiên, sau đó mở `/endpoints`.
- **Kết quả quan sát:** Bảng hiển thị `kali-demo-node`, trạng thái `ONLINE`, hostname `kali`, IP `192.168.1.18`, OS `Kali GNU/Linux Rolling`, `CPU 15.8%`, `RAM 67.7%`, `DISK 23.7%`, `HEARTBEAT CUỐI: 2026-12-02 18:33:26 UTC`.

### 4.3. DEMO 03 — Process Monitoring (`03-process-monitoring.png`)
![Process Monitoring](assets/demo/03-process-monitoring.png)
- **Chứng minh:** `ProcessCollector` thu thập Process Snapshot thực tế từ `/proc` và giao diện hiển thị được qua AJAX.
- **Thao tác tạo ra:** Bấm nút **`Kiểm tra`** trên dòng `kali-demo-node` tại `/endpoints` (gọi `/endpoints/kali-demo-node/telemetry`).
- **Kết quả quan sát:** Modal hiển thị `193 TOTAL PROCESSES`, `MONITORED FILES (FIM): 1 files`, và các tiến trình thực tế đang chạy trên máy (`agy`, `python`, `Xorg`, `kswapd0`, `qterminal`, `kdiamond.0`).

### 4.4. DEMO 04 — File Integrity Monitoring (`04-fim-events.png`)
![FIM Events](assets/demo/04-fim-events.png)
- **Chứng minh:** FIM phát hiện đủ 3 hành vi Create / Modify / Delete trong `/tmp/mini-edr-demo` kèm mã băm SHA-256.
- **Thao tác tạo ra:** Tạo `/tmp/mini-edr-demo/new_file.txt`, sửa `/tmp/mini-edr-demo/config.txt`, đợi `6s`, xóa `/tmp/mini-edr-demo/new_file.txt`, đợi `6s`, rồi mở `/events` và mở khối **`XEM JSON`**.
- **Kết quả quan sát:** Trang `/events` hiển thị 3 sự kiện `#3 fim_file_deleted`, `#2 fim_file_modified`, `#1 fim_file_created` cùng cấu trúc JSON chứa `file_path`, `change_type`, `current_sha256`, `previous_sha256`, `current_size`, `current_mode`.

### 4.5. DEMO 05 — Detection Engine (`05-detection-engine.png`)
![Detection Engine](assets/demo/05-detection-engine.png)
- **Chứng minh:** Security Event rule (`rule-fim-dropped-binary` qua `DetectionEngine.evaluate_security_event()`) hoạt động thực tế và tự động sinh Alert.
- **Thao tác tạo ra:** Tạo tệp mới trong `/tmp/mini-edr-demo` (`new_file.txt` và `demo_worker`) và chạy `demo_worker` (bản sao `/bin/sleep`).
- **Kết quả quan sát:** Trang `/alerts` ghi nhận 2 Alert mức `MEDIUM` trạng thái `NEW` (`#1` và `#2`) thuộc quy tắc `rule-fim-dropped-binary`.

### 4.5b. DEMO 05b — Correlation Detection (`06-correlation-detection.png`)
![Correlation Detection](assets/demo/06-correlation-detection.png)
- **Chứng minh:** Sau khi sửa lỗi `exe_path=None` tại `detection/rules.py:466`, `DetectionEngine.evaluate_process_snapshot()` và `CorrelationEngine` hoạt động hoàn chỉnh trên dữ liệu Linux thật (193+ tiến trình bao gồm cả tiến trình kernel).
- **Thao tác tạo ra:** Tạo và thực thi `/tmp/mini-edr-demo/demo_worker` (bản sao `/bin/sleep`), chờ 2 chu kỳ quét (`12s`), mở `/alerts` và bấm **`Minh chứng`** trên Alert `rule-correlated-multistage`.
- **Kết quả quan sát:** Hệ thống tự động liên kết `suspicious_execution_path` + `fim_dropped_and_executed` trong cửa sổ 300s để sinh Alert `CRITICAL`: *Multi-stage threat detected on process 'demo_worker' (PID: 422779)* kèm 4 Security Events liên kết (`T1036: Masquerading`).

### 4.6. DEMO 06 — Alert Investigation (`07`, `08`, `09`)
![Alert Evidence](assets/demo/07-alert-evidence.png)
![Alert Acknowledged](assets/demo/08-alert-acknowledged.png)
![Alert Resolved](assets/demo/09-alert-resolved.png)
- **Chứng minh:** Vòng đời xử lý sự cố (`NEW` $\rightarrow$ `ACKNOWLEDGED` $\rightarrow$ `RESOLVED`) và tra cứu bằng chứng JSON hoạt động mượt mà qua AJAX có CSRF Token.
- **Thao tác tạo ra:** Bấm **`Minh chứng`** trên Alert `#2` (`07`), đóng modal và bấm **`Xác nhận`** (`08`), sau đó bấm **`Giải quyết`** nhập ghi chú và xác nhận (`09`).
- **Kết quả quan sát:**
  - `07-alert-evidence.png`: Hiển thị `RULE ID: rule-fim-dropped-binary`, `AGENT: kali-demo-node` và `EVENT #4: fim_file_created` kèm JSON evidence.
  - `08-alert-acknowledged.png`: Trạng thái Alert `#2` chuyển sang `ACKNOWLEDGED` (màu hổ phách) và hiện thông báo `Alert #2 acknowledged.`.
  - `09-alert-resolved.png`: Trạng thái Alert `#2` chuyển sang `RESOLVED` (màu xanh lá) và hiện thông báo `Alert #2 marked as RESOLVED.`.

### 4.7. DEMO 07 — Endpoint Offline / Online (`10`, `11`)
![Endpoint Offline](assets/demo/10-endpoint-offline.png)
![Endpoint Recovered](assets/demo/11-endpoint-recovered.png)
- **Chứng minh:** Cơ chế theo dõi trạng thái mất kết nối và phục hồi hoạt động chính xác theo `EDR_OFFLINE_AFTER_SECONDS=15`.
- **Thao tác tạo ra:** Dừng Agent bằng `SIGTERM`, chờ `17` giây và tải lại `/endpoints` (`10`); sau đó khởi động lại Agent, chờ `6` giây và tải lại `/endpoints` (`11`).
- **Kết quả quan sát:**
  - `10-endpoint-offline.png`: Bộ đếm chuyển thành `NGOẠI TUYẾN (1)` và dòng `kali-demo-node` mang huy hiệu `OFFLINE`.
  - `11-endpoint-recovered.png`: Bộ đếm chuyển lại `ĐANG HOẠT ĐỘNG (1)` và `kali-demo-node` phục hồi trạng thái `ONLINE`.

---

## 5. Những lỗi gặp phải và cách khắc phục

1. **Lỗi `AttributeError` khi quét tiến trình kernel (`detection/rules.py:466`) — ĐÃ SỬA & XÁC MINH:**
   - **Dấu hiệu:** Trong lần chạy thử đầu tiên, log Flask Server ghi `WARNING in routes: Detection engine evaluation error: 'NoneType' object has no attribute 'endswith'` khi nhận Process Snapshot có tiến trình kernel (`kswapd0`, `kdiamond.0` có `exe_path=None`).
   - **Nguyên nhân:** `ShellSpawnRule.evaluate()` dùng `context.get("exe_path", "")` nhưng khi key tồn tại với giá trị `None`, `.get()` vẫn trả về `None` khiến `exe_path.endswith(...)` báo lỗi.
   - **Cách khắc phục:** Sửa phạm vi tối thiểu tại `detection/rules.py:460-463` thành `context.get("...") or ""` và bổ sung regression test `test_shell_spawn_rule_handles_none_exe_path_in_snapshot` trong `tests/test_detection.py`.
   - **Xác minh lại:** Toàn bộ **303/303** test `pytest` PASS; chạy lại Server + Agent thật ghi nhận `Any Detection engine evaluation error: False` và kích hoạt thành công `rule-correlated-multistage` (`06-correlation-detection.png`).
2. **Lỗi công cụ Playwright thiếu `/usr/bin/node`:**
   - **Khắc phục:** Điều khiển trực tiếp `/usr/bin/chromium --headless --remote-debugging-port=9229 --remote-allow-origins=*` qua Chrome DevTools Protocol (`websocket-client`) để mở Dashboard thật và chụp ảnh.

---

## 6. Những kịch bản chưa thực hiện được

- **Không còn.** Toàn bộ 7/7 kịch bản demo (bao gồm cả Correlation Detection `06-correlation-detection.png`) đã được thực thi và có ảnh chụp minh chứng thực tế.

---

## 7. Hạn chế còn tồn tại

- Trên giao diện `/alerts` ở độ phân giải `1440px`, cột ngoài cùng `THAO TÁC` nằm trong vùng cuộn ngang của `.table-responsive` (nên ảnh `08` và `09` thấy rõ cột `TRẠNG THÁI` đổi màu và Toast thông báo, còn cột nút bấm nằm bên phải thanh cuộn ngang).
- Đây là phiên bản đồ án môn học Python (user-space polling qua `/proc`, rule-based heuristics, không auto-kill), không phải giải pháp EDR thương mại.

---

## 8. Kết luận

**Trạng thái:** **PASS**

- **7/7 kịch bản PASS** trên hệ thống thật với **11 ảnh chụp màn hình thực tế** (`01` đến `11`), chứng minh hoàn chỉnh từ đầu đến cuối: Dashboard, Heartbeat, Process Monitoring, FIM (Create/Modify/Delete), Detection Engine & Multi-stage Correlation (`CRITICAL`), Evidence Modal, ACK/Resolve với CSRF, và Offline/Online.
