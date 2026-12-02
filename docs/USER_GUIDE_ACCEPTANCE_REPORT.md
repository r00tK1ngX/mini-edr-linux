# BÁO CÁO NGHIỆM THU CUỐI CÙNG — HƯỚNG DẪN SỬ DỤNG & DEMO MINI EDR FOR LINUX

**Tài liệu nghiệm thu cho:** [`docs/USER_GUIDE_DEMO.md`](USER_GUIDE_DEMO.md) và liên kết tại [`README.md`](../README.md)  
**Ngày kiểm tra:** 2026-12-02  
**Trạng thái kết luận:** **READY FOR DEMO**

---

## 1. Tổng quan kết quả

Quá trình nghiệm thu đã rà soát toàn diện tài liệu [`docs/USER_GUIDE_DEMO.md`](USER_GUIDE_DEMO.md), đối chiếu trực tiếp với mã nguồn thực tế trong repository (`agent/`, `server/`, `detection/`, `config/rules.json`, `templates/`, `static/`, `scripts/`), kiểm tra an toàn nội dung, đánh giá kịch bản thuyết trình 5–7 phút và **thực thi kiểm thử End-to-End đầy đủ 10 bước** trên tiến trình Server & Agent thật (chạy cô lập bằng database/port tạm trong `/tmp` để không làm thay đổi `data/mini_edr.db` của người dùng).

- **Tính chính xác kỹ thuật:** Khớp với mã nguồn về lệnh, biến môi trường, đường dẫn, cổng mặc định, API/Web routes, tên nút giao diện tiếng Việt, Rule ID, ngưỡng correlation (`min_correlation_score = 75`, `time_window_seconds = 300`), chu kỳ Agent (`5s / 10s / 30s`), ngưỡng offline (`15s`) và vòng đời Alert.
- **Kiểm thử End-to-End thực tế:** **10/10 bước PASS**.
- **An toàn tài liệu:** Không lộ API token/secret thật; kịch bản FIM và Detection đều chạy trong `/tmp/mini-edr-demo` an toàn, không sửa tệp hệ thống; thao tác xóa DB đã bổ sung cảnh báo và hướng dẫn sao lưu vào `backups/`.

---

## 2. Những mục đã kiểm tra

1. **Rà soát tài liệu và liên kết Markdown:**
   - Kiểm tra 33 heading và 31 liên kết mục lục trong `docs/USER_GUIDE_DEMO.md` theo chuẩn anchor GitHub Flavored Markdown (0 liên kết lỗi).
   - Kiểm tra liên kết từ `README.md` (dòng 397) trỏ tới `docs/USER_GUIDE_DEMO.md`.
2. **Đối chiếu mã nguồn:**
   - Entrypoint và CLI flags: `agent/__main__.py`, `agent/main.py` (`--once`, `--debug`, `--server`, `--agent-id`).
   - Cấu hình Server & biến môi trường: `server/app.py`, `.env.example`, `server/db.py`.
   - API & Web Dashboard routes: `server/routes.py`, `server/web.py`, `templates/*.html`, `static/dashboard.js`.
   - Detection Rules & Correlation: `config/rules.json`, `detection/engine.py`, `detection/correlation.py`, `detection/RULE_REGISTRY.md`, `server/repositories/alert_repository.py`.
3. **Kiểm tra an toàn:**
   - Rà soát không có chuỗi `EDR_API_TOKEN` thật nào xuất hiện trong tài liệu.
   - Rà soát kịch bản demo chỉ thao tác trong `/tmp/mini-edr-demo` (sao chép `/bin/sleep` thành `demo_worker`), không chỉnh sửa `/etc/passwd`, `/etc/shadow`, `/etc/sudoers`.
   - Xác nhận quy trình reset DB có cảnh báo rõ ràng và bước backup sang `backups/`.
4. **Đánh giá kịch bản báo cáo 5–7 phút:**
   - Kiểm tra số thao tác, thời gian chờ Heartbeat (`5s`), Process (`10s`), FIM (`30s` mặc định) và phương án dự phòng (`seed_demo_data.py`, `simulate_attack_scenario.py`).

---

## 3. Những lệnh đã thực thi thành công

Các lệnh sau đã được chạy trực tiếp trong môi trường `.venv` (`Python 3.14.8`):

1. `.venv/bin/python -m agent --help` (tại thư mục gốc dự án): Xác nhận 4 tùy chọn `--once`, `--debug`, `--server`, `--agent-id`.
2. Script kiểm thử End-to-End cô lập trên cổng `5055` với `EDR_DATABASE_PATH=/tmp/mini_edr_acc/test.db` và `EDR_SPOOL_PATH=/tmp/mini_edr_acc/spool.db`:
   - Khởi chạy `.venv/bin/python -m server.app`
   - Truy vấn `GET http://127.0.0.1:5055/health`
   - Khởi chạy `.venv/bin/python -m agent` (với `EDR_AGENT_ID=acc-demo-01`, `EDR_MONITORED_PATHS=/tmp/mini-edr-demo-acc`, `EDR_OFFLINE_AFTER_SECONDS=15`)
   - Thực hiện đăng nhập `/login`, đọc `/dashboard`, `/endpoints`, `/endpoints/acc-demo-01/telemetry`, `/events`, `/alerts`, `/alerts/<id>/detail`
   - Tạo, sửa, xóa tệp trong `/tmp/mini-edr-demo-acc` để kiểm tra FIM
   - Chạy `/tmp/mini-edr-demo-acc/demo_worker 30` (bản sao `/bin/sleep`) để kích hoạt Detection Engine
   - Thực hiện `POST /alerts/<id>/acknowledge` và `POST /alerts/<id>/resolve` kèm `X-CSRF-Token`
   - Dừng Agent, chờ 16 giây xác nhận `OFFLINE`, khởi động lại Agent xác nhận trở lại `ONLINE`.
3. Kiểm tra toàn vẹn Markdown & phát hiện lộ secret bằng script Python: xác nhận 31/31 anchor mục lục khớp heading và không chứa token thật.

---

## 4. Những lệnh chỉ đối chiếu mã nguồn (chưa chạy trực tiếp trong phiên nghiệm thu này)

- Cài đặt môi trường từ đầu (`git clone`, `python3 -m venv .venv`, `pip install -r requirements.txt`, `cp .env.example .env`).
- Chạy `python3 scripts/seed_demo_data.py` và `python3 scripts/simulate_attack_scenario.py` (không chạy để tránh làm thay đổi `data/mini_edr.db` hiện tại của người dùng).
- Chạy `rm -f data/mini_edr.db*` và `cp data/mini_edr.db backups/...` (không chạy để bảo toàn database hiện tại).
- Chạy Agent với quyền `root` (`sudo`) hoặc chạy trên 2 máy VM qua mạng LAN (`EDR_HOST=0.0.0.0`).

---

## 5. Kết quả từng bước End-to-End (chạy thực tế trên môi trường cô lập `/tmp`)

| Bước | Nội dung kiểm thử | Kết quả thực tế quan sát | Trạng thái |
| :---: | :--- | :--- | :---: |
| **1** | Server khởi động | `server.app` khởi động trên `127.0.0.1:5055`; `GET /health` trả `200 OK` (`{"service":"mini-edr-server","status":"ok","version":"0.2.0"}`) | **PASS** |
| **2** | Agent khởi động | `python -m agent` khởi động sạch với cấu hình từ env | **PASS** |
| **3** | Agent gửi Heartbeat | Sau ~4.5s, Agent gửi Heartbeat và System Telemetry thành công | **PASS** |
| **4** | Endpoint xuất hiện trên Dashboard | Đăng nhập `/login` thành công; `/dashboard` tải đầy đủ; `/endpoints` hiển thị `acc-demo-01` trạng thái `ONLINE` | **PASS** |
| **5** | Process Snapshot được cập nhật | `/endpoints/acc-demo-01/telemetry` trả về `success: true`, ghi nhận `180` tiến trình và `1` FIM baseline | **PASS** |
| **6** | FIM phát hiện thay đổi file thử nghiệm | Tạo/sửa `created.txt`, `test.txt` rồi xóa `created.txt` trong `/tmp/mini-edr-demo-acc` -> trang `/events` hiển thị đủ `fim_file_created`, `fim_file_modified`, `fim_file_deleted` | **PASS** |
| **7** | Detection Engine tạo Security Event / Alert | Chạy `demo_worker` (copy từ `/bin/sleep`) trong `/tmp/mini-edr-demo-acc` -> `GET /api/v1/alerts` ghi nhận Alert `#2` (`rule-fim-dropped-binary`, `severity=medium`) | **PASS** |
| **8** | Dashboard hiển thị Evidence | `GET /alerts/2/detail` trả `success: true` kèm `1` Security Event liên kết | **PASS** |
| **9** | ACK và Resolve hoạt động | `POST /alerts/2/acknowledge` trả `status=acknowledged`; `POST /alerts/2/resolve` trả `status=resolved` (có xác thực `X-CSRF-Token`) | **PASS** |
| **10** | Agent Offline / Online cập nhật đúng | Dừng Agent và chờ `16s` (> ngưỡng `15s`) -> `/endpoints` hiển thị `OFFLINE`; bật lại Agent và chờ `3.5s` -> `/endpoints` trở lại `ONLINE` | **PASS** |

---

## 6. Các lỗi phát hiện trong quá trình kiểm tra

1. **Sót ghi chú nháp trong tài liệu:** Tại Mục 10 của `docs/USER_GUIDE_DEMO.md` (dòng 380) còn sót cụm câu tự kiểm tra nháp (`(không tính các alert đã giải quyết hay đã lọc? *Lưu ý kiểm tra*: ...)`).
2. **Mô tả chưa đủ chi tiết về Alert từ FIM mức `medium`:** Khi kiểm thử thực tế Bước 7, `DetectionEngine.evaluate_security_event()` đã tạo Alert mức `medium` cho `rule-fim-dropped-binary` khi thấy file mới trong `/tmp`, trong khi đoạn ghi chú ở Mục 17 trước đó chỉ nhấn mạnh quy tắc `medium` đơn lẻ không tự tạo Alert (điều này chỉ đúng với `evaluate_process_snapshot()`, không áp dụng cho `evaluate_security_event()`).
3. **Thiếu cảnh báo rõ và bước backup ở mục Reset DB:** Mục 22.C chỉ dẫn lệnh `rm -f data/mini_edr.db*` nhưng chưa có khối cảnh báo nổi bật và lệnh sao lưu sang `backups/` trước khi xóa.
4. **Rủi ro chờ đợi trong kịch bản 5–7 phút:** Chu kỳ FIM mặc định là `30s`; nếu người thuyết trình không chỉnh biến môi trường khi demo trực tiếp bằng Agent thật thì phải chờ tới 30 giây mới thấy thay đổi tệp.

---

## 7. Các lỗi đã sửa trong tài liệu

Đã cập nhật trực tiếp trong [`docs/USER_GUIDE_DEMO.md`](USER_GUIDE_DEMO.md):
- Xóa đoạn ghi chú nháp ở Mục 10 và diễn đạt chuẩn xác theo `AlertRepository.get_summary()`.
- Bổ sung phân biệt rõ giữa `evaluate_process_snapshot()` (rule `medium` đơn lẻ không tự tạo Alert) và `evaluate_security_event()` (`rule-fim-dropped-binary` có tạo Alert mức `medium` và nâng cấp lên `CRITICAL` nếu tệp được thực thi trong 300s) tại Mục 17.
- Bổ sung mẹo cấu hình nhanh (`EDR_FIM_SCAN_INTERVAL=5 EDR_PROCESS_SCAN_INTERVAL=5 EDR_MONITORED_PATHS=/tmp/mini-edr-demo`) ngay đầu Mục 20 (`Demo Flow`) để tối ưu thời gian demo trực tiếp.
- Bổ sung khối `CẢNH BÁO AN TOÀN` và bước sao lưu (`mkdir -p backups && cp data/mini_edr.db ...`) trước lệnh xóa database tại Mục 22.C.

---

## 8. Các vấn đề còn tồn tại

- **Chưa chụp ảnh màn hình Dashboard thật (`docs/assets/`):** Tài liệu sử dụng hướng dẫn chi tiết theo tên nút và đường dẫn trên giao diện thực tế, chưa đính kèm ảnh chụp màn hình trình duyệt (không tạo ảnh giả).
- **Kịch bản chạy 2 máy VM qua mạng LAN (`EDR_HOST=0.0.0.0`) và chạy Agent bằng `sudo`:** Được đối chiếu từ mã nguồn nhưng chưa kiểm thử thực tế trên 2 máy riêng biệt trong phiên nghiệm thu này.
- **Một số tài liệu cũ khác (`README.md` các mục đầu, `docs/DEMO_SCENARIO.md`):** Vẫn còn dùng tên nút tiếng Anh của giao diện cũ (`EVIDENCE`, `ACK`, `RESOLVE`, `INSPECT`); không thuộc phạm vi sửa đổi của đợt nghiệm thu này.

---

## 9. Kết luận

**READY FOR DEMO**

Tài liệu [`docs/USER_GUIDE_DEMO.md`](USER_GUIDE_DEMO.md) và liên kết tại [`README.md`](../README.md) đã đạt độ chính xác cao, khớp với mã nguồn thực tế, an toàn khi thực hành và đã được chứng minh chạy thông suốt toàn bộ 10 bước End-to-End trên Server & Agent thật. Người dùng có thể sử dụng ngay để cài đặt, vận hành và trình diễn đồ án trong thời lượng 5–7 phút.
