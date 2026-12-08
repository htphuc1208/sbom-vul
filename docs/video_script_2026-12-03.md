# Kịch bản quay video báo cáo tiến độ — 03/12/2026

- **Thời lượng mục tiêu:** ~6–7 phút.
- **Phong cách nói:** Tự nhiên, nói bằng tiếng Việt bình thường (tránh đọc thuật ngữ tiếng Anh dài dòng), bám sát đúng 2 ví dụ thật từ đầu đến cuối để người nghe hiểu ngay.
- **Tài liệu mở kèm khi quay:** [`docs/progress_report_2026-12-03.md`](progress_report_2026-12-03.md) và giao diện **SBOM Studio** (`http://127.0.0.1:8765`).

---

## A. Chuẩn bị 5 phút trước khi bấm Record (OBS)

1. **Bật sẵn SBOM Studio** ở 1 terminal nền (không cần quay đoạn bật server):
   ```bash
   .studio-venv/bin/python -m studio
   ```
2. **Mở sẵn 3 thứ để chuyển qua lại bằng `Alt+Tab`:**
   - **Trình duyệt (zoom 115–125%):**
     - Tab 1: `http://127.0.0.1:8765` (SBOM Studio — bấm thử tab **Research Lab** trước cho chắc).
     - Tab 2: Preview file [`docs/progress_report_2026-12-03.md`](progress_report_2026-12-03.md) (hoặc mở sẵn trong VS Code phóng to chữ).
   - **Terminal (font 14–16pt, gõ `clear` cho sạch màn hình):** đứng ở thư mục `/home/phucht/project/recovery_sbom2`.
3. **OBS Studio (`/usr/bin/obs`):** `1920x1080`, `30 fps`, lưu `.mkv` (quay xong vào `File → Remux Recordings` đổi sang `.mp4`), bật filter lọc ồn **Noise Suppression (RNNoise)** cho mic. Quay nháp 10 giây nghe thử giọng trước khi quay chính.
4. **Mẹo quay đỡ áp lực:** Không cần học thuộc. Nói vấp câu nào cứ **im 2 giây rồi nói lại câu đó**, lát cắt bỏ chỗ vấp là xong.

---

## B. Kịch bản 5 cảnh (nói tự nhiên, dễ nhớ)

---

### Cảnh 1 — Vấn đề là gì? (0:00 – 1:15)

- **Trên màn hình:** Mục 1 trong [`docs/progress_report_2026-12-03.md`](progress_report_2026-12-03.md).
- **Ý chính cần nói:**
  - Mở bằng 2 lỗi ngoài đời thực của công cụ quét SBOM truyền thống (Syft, OSV-Scanner, Trivy, Grype) vì chúng chỉ đọc thông tin khai báo:
    1. **Bỏ sót thư viện bị giấu:** vd. `flink-shaded-netty` gộp thư viện `netty` vào trong và đổi tên package → công cụ quét không thấy Netty đâu, bỏ lọt luôn lỗ hổng.
    2. **Báo nhầm do lệch phiên bản và bản vá:** vd. Debian ghép bản vá vào `jackson-databind 2.12.1` nhưng giữ nguyên số phiên bản `2.12.1` → công cụ quét thấy số cũ liền báo lỗi oan.
  - Từ đó nêu **2 bài toán nối tiếp nhau** của đề tài:
    1. Đọc thẳng bytecode để **tìm thư viện bị ẩn** (mở đường để biết có những CVE nào cần kiểm tra).
    2. Kiểm tra thẳng mã của các **hàm liên quan đến bản vá** xem lỗ hổng còn thật hay đã được vá (kiểm chứng lại bước 1 để hết báo nhầm và bỏ sót).

- **Lời thoại mẫu (nói theo ý, không cần đọc từng chữ):**
  > "Chào thầy/cô, em xin báo cáo tiến độ đề tài **Tìm thư viện bị ẩn trong file Java JAR và kiểm tra lỗ hổng CVE còn tồn tại hay đã được vá**.
  >
  > Hiện nay các công cụ quét SBOM và lỗ hổng như Syft, OSV-Scanner, Trivy hay Grype chủ yếu đọc file khai báo bên trong JAR. Cách này gặp hai lỗi lớn ngoài thực tế:
  > Thứ nhất là **bỏ lọt lỗ hổng** khi thư viện bị đóng gói gộp và đổi tên package — ví dụ `flink-shaded-netty` giấu thư viện Netty bên trong khiến Syft không nhìn thấy.
  > Thứ hai là **báo nhầm** khi hệ điều hành như Debian tự vá lỗi vào bản cũ — ví dụ `jackson-databind 2.12.1` đã vá xong nhưng vẫn ghi số phiên bản là `2.12.1`, nên scanner báo lỗi oan.
  >
  > Vì vậy đề tài của em giải 2 bài toán nối tiếp nhau: bước 1 đọc trực tiếp bytecode để **tìm ra thư viện bị ẩn**, còn bước 2 kiểm tra thẳng bytecode ở **mức từng hàm** để biết lỗ hổng đó còn thật hay đã được vá."

---

### Cảnh 2 — Quá trình làm từ đầu đến nay & Cách hệ thống chạy (1:15 – 2:30)

- **Trên màn hình:** Cuộn nhẹ qua Mục 2 và sơ đồ 4 bước ở Mục 3 trong [`docs/progress_report_2026-12-03.md`](progress_report_2026-12-03.md).
- **Ý chính cần nói:**
  - **Chặng 1 (Thử nghiệm ban đầu):** Thử Unshade trên 135 biến thể thấy quá khắt khe (chỉ cần thiếu 1 class hay biên dịch lại là trượt). Khảo sát 523 thư viện Java thật trên Maven Central thấy 0/523 bị làm rối mã (*obfuscate*), nên tập trung vào bài toán gộp/đổi package và lệch bản vá. Thử kiểm tra ở mức hàm thấy giảm sạch báo nhầm và phát hiện được cả trường hợp ProGuard xóa nhầm hàm vá.
  - **Chặng 2 (Nâng cấp v3 thuần Python):** Trước kia dùng jNorm qua Docker quá chậm (~45 giây/JAR). Em đã viết lại toàn bộ lõi bằng **Python thuần, bỏ hoàn toàn Docker và Java**, nạp kho tham chiếu SQLite chỉ mất **~0,45 giây** (nhanh hơn ~100 lần).
  - **Luồng 4 bước hiện tại (chỉ vào sơ đồ Mục 3):**
    1. Đọc & chuẩn hóa bytecode (chịu được đổi tên package, khác bản JDK).
    2. Tìm thư viện ẩn trong kho SQLite (có cơ chế chống gói bọc che mất thư viện gốc).
    3. Kiểm tra từng CVE ở mức hàm + xem hàm lỗi có đường gọi tới không (*Reachability*) — với CVE mới có thể tự tải patch trên mạng về dựng chữ ký.
    4. Xuất SBOM CycloneDX 1.6 **kèm file VEX rời** cho OSV-Scanner, Trivy, Grype và file **SARIF** cho GitHub.

- **Lời thoại mẫu:**
  > "Từ đầu đề tài đến nay em đi qua 3 chặng. Ở chặng đầu, em kiểm chứng Unshade trên 135 biến thể và thấy nó trượt gần hết khi bị cắt bớt class hoặc biên dịch lại. Em cũng quét 523 thư viện Java phổ biến trên Maven Central thì thấy không thư viện nào bị làm rối mã, nên em tập trung vào xử lý gộp thư viện, đổi package và kiểm tra lỗ hổng ở mức hàm.
  >
  > Nút thắt lớn ở giai đoạn trước là công cụ chuẩn hóa cũ (jNorm) phải chạy qua Docker rất chậm, mất khoảng 45 giây một JAR. Ở phiên bản mới nhất hiện tại, em đã viết lại toàn bộ lõi bằng **Python thuần, không cần Docker hay Java**, lưu kho tham chiếu bằng SQLite nạp chỉ mất chưa tới nửa giây.
  >
  > Hệ thống hiện tại chạy qua đúng 4 bước như trên hình: đọc và chuẩn hóa bytecode → săn thư viện ẩn → kiểm tra mã lỗi ở mức hàm kèm xem hàm đó có bị gọi tới không → rồi xuất SBOM kèm file VEX và SARIF để các scanner thật đọc được."

---

### Cảnh 3 — Demo trực tiếp trên Terminal (`sbom-proof`) (2:30 – 4:15)

- **Trên màn hình:** Chuyển sang cửa sổ **Terminal** (font to, màn hình trống).
- **Bước 1 — Chạy nhanh 33 test tự động (10 giây):**
  ```bash
  .studio-venv/bin/python -m unittest discover -s studio/tests
  ```
  > *"Trước khi demo, em chạy nhanh 33 bài kiểm thử tự động của hệ thống — tất cả đều chạy qua bình thường."*

- **Bước 2 — Demo Ví dụ 1: Tìm thư viện Netty bị ẩn trong `flink-shaded-netty` (`q07.jar`):**
  ```bash
  .studio-venv/bin/python -m sbom_recovery.cli hunt pilot/work/heldout/inputs/q07.jar \
    --watchlist .studio-data/runtime/references/norm_watchlist.db \
    --seed-forms .studio-data/runtime/references/method_forms.json \
    --emit-dir /tmp/demo_q07
  ```
  *(Chờ ~1 giây ra kết quả, chỉ chuột vào dòng `io.netty:netty-codec-http2 | 4.1.100.Final | 277/278 | YES | CVE-2025-55163=affected`.)*
  > *"Đây là ví dụ thứ nhất: em chạy lệnh `hunt` trên file `q07.jar`, chính là `flink-shaded-netty`. Kho SQLite nạp chỉ mất ~450 mili-giây. Công cụ tìm ra ngay thư viện `netty-codec-http2` bản `4.1.100.Final` đang bị ẩn (`HIDDEN = YES`), khớp 277 trên 278 class, và xác nhận `CVE-2025-55163` đang còn lỗi."*

- **Bước 3 — Demo Ví dụ 2: Cặp Debian `jackson-databind 2.12.1` (`q27.jar` chưa vá vs `q28.jar` đã vá backport):**
  ```bash
  .studio-venv/bin/python -m sbom_recovery.cli hunt pilot/work/heldout/inputs/q27.jar \
    --watchlist .studio-data/runtime/references/norm_watchlist.db \
    --seed-forms .studio-data/runtime/references/method_forms.json

  .studio-venv/bin/python -m sbom_recovery.cli hunt pilot/work/heldout/inputs/q28.jar \
    --watchlist .studio-data/runtime/references/norm_watchlist.db \
    --seed-forms .studio-data/runtime/references/method_forms.json \
    --emit-dir /tmp/demo_q28 && ls -lh /tmp/demo_q28
  ```
  *(Chỉ chuột so sánh 2 dòng kết quả: cùng `jackson-databind 2.12.1`, nhưng `q27.jar` báo `affected`, còn `q28.jar` báo `not_affected`, và chỉ danh sách 6 file xuất ra trong `/tmp/demo_q28`.)*
  > *"Còn đây là ví dụ thứ hai với cặp file của Debian. Cả `q27.jar` và `q28.jar` đều ghi cùng phiên bản là `jackson-databind 2.12.1`. Nhưng khi đối chiếu bytecode ở mức hàm, hệ thống phân biệt rõ: `q27.jar` là bản trước vá nên báo **`affected`**, còn `q28.jar` đã ghép bản vá nên báo **`not_affected`**. Đồng thời công cụ xuất sẵn trọn bộ file CycloneDX, VEX cho Trivy/Grype/OSV-Scanner và file SARIF cho GitHub."*

---

### Cảnh 4 — Demo giao diện web SBOM Studio & Research Lab (4:15 – 5:25)

- **Trên màn hình:** Chuyển sang trình duyệt mở **SBOM Studio** (`http://127.0.0.1:8765`).
- **Thao tác nhanh:**
  1. Ở trang **New Analysis**, chỉ nhanh lựa chọn engine mặc định **`norm` (Python thuần, không cần Docker)**, chính sách xuất kèm **VEX**, và 3 scanner chạy offline (**OSV-Scanner / Trivy / Grype**).
  2. Mở 1 kết quả phân tích (có thể chạy sẵn trước khi quay để bấm vào xem luôn cho mượt): lướt qua màn hình **Recovery** (ứng viên tìm được + bằng chứng + nút duyệt/từ chối) và chỗ tải file **CycloneDX / VEX / SARIF**.
  3. Bấm qua tab **Research Lab**, cho thấy toàn bộ 4 bộ thí nghiệm đã được tích hợp sẵn lên giao diện.
- **Lời thoại mẫu:**
  > *"Bên cạnh lệnh dòng lệnh cho CI/CD, em cũng hoàn thiện giao diện web cục bộ **SBOM Studio**. Ở đây người dùng có thể nạp file JAR hoặc WAR, chọn động cơ Python thuần không cần Docker và chạy đánh giá offline cùng lúc qua OSV-Scanner, Trivy và Grype. Kết quả hiển thị rõ từng thư viện khôi phục được kèm bằng chứng để kiểm duyệt, và cho phép tải ngay bộ file SBOM, VEX, SARIF. Ngoài ra em còn tích hợp sẵn mục **Research Lab** để xem và kiểm tra lại toàn bộ số liệu thí nghiệm."*

---

### Cảnh 5 — Tóm tắt kết quả chính, hạn chế & việc làm tiếp (5:25 – 6:30)

- **Trên màn hình:** Mở bảng tóm tắt duy nhất ở **Mục 4** rồi cuộn xuống **Mục 5** trong [`docs/progress_report_2026-12-03.md`](progress_report_2026-12-03.md).
- **Ý chính cần nói (chỉ nói 4 con số lớn, KHÔNG đọc từng ô chi tiết):**
  1. **So với Unshade (107 biến thể):** Lõi Python thuần không Docker đạt F1 **0,86** (vượt jNorm chạy Docker `0,84` và nhanh hơn ~100 lần); ghép thêm kiểm tra ở mức hàm đẩy F1 lên **0,99** (theo binary) / **0,96** (theo source).
  2. **Trên 30 JAR thật (held-out):** Tìm đủ **20/20** thư viện (Syft chỉ tìm được 5/20), cả 3 scanner OSV/Trivy/Grype đạt **F1 1,00** (11 đúng, 0 báo nhầm, 0 bỏ sót). Kể cả khi rút 16 bản đúng khỏi kho tham chiếu, OSV và Grype vẫn giữ **F1 1,00**.
  3. **Mở rộng lên 79 JAR thật (0 file trùng kho tham chiếu):** Tìm đủ **52/52** thư viện, phân biệt đúng **5/5 cặp Debian backport**. Trên OSV và Grype đạt **37 đúng / 0 báo nhầm / 0 bỏ sót (F1 1,00)**, so với Syft chỉ đạt F1 **0,62** (bỏ lọt 18 lỗi). Thực nghiệm cũng cho thấy phải xuất **file VEX rời** thì các scanner mới xóa sạch 6 ca báo nhầm backport (riêng Trivy gặp lỗi nội bộ cờ `--vex` ở 3 ca).
  4. **Tự động hóa trên 120 CVE Maven thật (0 cấu hình tay):** **43/120 (35,8%)** tự tải patch và sinh chữ ký thành công; khi thử trên các phiên bản cũ/mới chưa từng thấy đạt **Recall 1,00** (không bỏ sót ca nào) và **Precision 0,91**.
  - **Hạn chế & làm tiếp (30 giây cuối):** Nói thẳng 3 điểm: (1) nhận diện tên gói ngoài còn thấp (`25/69`) và còn `22` thành phần dư trên fat JAR cỡ lớn; (2) tỉ lệ tự động hóa `35,8%` cần hỗ trợ thêm các dự án có nhiều nhánh phiên bản song song; (3) sắp tới sẽ mở rộng thêm dữ liệu Debian/Spring Boot và bổ sung so sánh với một công cụ kiểm tra bản vá Java để chốt báo cáo cuối.

- **Lời thoại kết:**
  > *"Tóm lại, hệ thống hiện đã chạy độc lập không cần Docker, giải quyết tốt cả bài toán săn thư viện ẩn lẫn xác minh bản vá ở mức hàm trên 79 JAR thật và mở rộng tự động được trên 120 CVE. Sắp tới em sẽ tập trung mở rộng thêm tập dữ liệu Debian và Spring Boot, xử lý thêm trường hợp nhánh song song trong tự động hóa, và bổ sung đối chứng học thuật để hoàn thiện báo cáo cuối. Em cảm ơn thầy/cô đã lắng nghe ạ."*

---

## C. Bảng lệnh copy-paste sẵn lúc quay

```bash
# 0. Chạy sẵn SBOM Studio ở terminal nền (TRƯỚC khi bấm Record)
.studio-venv/bin/python -m studio

# 1. Chạy 33 bài test tự động
.studio-venv/bin/python -m unittest discover -s studio/tests

# 2. Demo Ví dụ 1: săn Netty bị ẩn trong flink-shaded-netty
.studio-venv/bin/python -m sbom_recovery.cli hunt pilot/work/heldout/inputs/q07.jar \
  --watchlist .studio-data/runtime/references/norm_watchlist.db \
  --seed-forms .studio-data/runtime/references/method_forms.json \
  --emit-dir /tmp/demo_q07

# 3. Demo Ví dụ 2: cặp Debian backport (q27 chưa vá vs q28 đã vá)
.studio-venv/bin/python -m sbom_recovery.cli hunt pilot/work/heldout/inputs/q27.jar \
  --watchlist .studio-data/runtime/references/norm_watchlist.db \
  --seed-forms .studio-data/runtime/references/method_forms.json

.studio-venv/bin/python -m sbom_recovery.cli hunt pilot/work/heldout/inputs/q28.jar \
  --watchlist .studio-data/runtime/references/norm_watchlist.db \
  --seed-forms .studio-data/runtime/references/method_forms.json \
  --emit-dir /tmp/demo_q28 && ls -lh /tmp/demo_q28

# 4. Dọn file tạm sau khi quay xong
rm -rf /tmp/demo_q07 /tmp/demo_q28
```
