# Kịch bản quay video demo — SBOM Studio & `sbom-proof`

- **Thời lượng mục tiêu:** khoảng 5 phút.
- **Mục tiêu:** cho người xem thấy công cụ **chạy thật** trên hai tình huống lỗi của công cụ quét truyền thống:
  - **Case 1, bỏ sót:** thư viện bị ẩn khiến scanner bỏ lọt CVE.
  - **Case 2, báo nhầm:** bản backport của Debian khiến scanner báo lỗi oan.
- **Khác với video báo cáo tiến độ:** video này không trình bày lý thuyết hay bảng số liệu dài. Phần lớn thời lượng là thao tác trên màn hình.
- **Mọi số liệu trong kịch bản đều đã được chạy thử ngày 07/12/2026.**

---

## A. Chuẩn bị trước khi quay

1. **Bật SBOM Studio ở một terminal nền.** Không cần quay đoạn này.
   ```bash
   .studio-venv/bin/python -m studio
   ```
   Các project demo đã có sẵn trong workspace:
   - **Case 1 · Bỏ sót thư viện ẩn (FN):** `flink-shaded-netty (q07.jar JAR-only)`.
   - **Case 2 · Báo nhầm Backport Debian (FP):** `q27.jar` (chưa vá) và `q28.jar` (đã vá).
2. **Trình duyệt:** mở `http://127.0.0.1:8765/#projects`, zoom 110–125%.
3. **Terminal:**
   - font 14–16pt;
   - đứng tại thư mục gốc repo;
   - chạy `clear` trước khi quay;
   - chạy thử các lệnh ở mục C một lần để "làm nóng" cache.
4. **Không chạy bộ test khi quay.** Bộ 35 test mất khoảng 5 phút. Nếu muốn nhắc tới, chỉ cần nói "35 test tự động đều đạt" hoặc chèn một ảnh chụp kết quả `Ran 35 tests … OK`.
5. **Ghi hình:**
   - 1920x1080, 30 fps;
   - bật lọc ồn cho mic;
   - nói vấp thì dừng 2 giây rồi nói lại câu đó, khi dựng cắt bỏ chỗ vấp.

---

## B. Kịch bản

### Cảnh 1 — Đặt vấn đề (0:00 – 0:30)

- **Màn hình:** trang **Projects** của SBOM Studio, thấy hai project Case 1 và Case 2.
- **Lời thoại:**
  > "Các công cụ quét lỗ hổng như OSV-Scanner, Trivy hay Grype xác định thư viện trong file JAR chủ yếu dựa vào metadata khai báo. Cách làm này gây ra hai loại lỗi: bỏ sót khi thư viện bị đóng gói ẩn, và báo nhầm khi bản vá được backport mà số phiên bản không đổi. Em sẽ demo cách công cụ của em xử lý từng trường hợp."

---

### Cảnh 2 — Case 1: Thư viện bị ẩn (0:30 – 1:50)

**Bước 2a — Cấu trúc JAR (0:30 – 1:00)**

- **Thao tác:** tại dòng `flink-shaded-netty (q07.jar JAR-only)`, bấm **◰ Cấu trúc JAR**.
- **Chỉ vào màn hình:**
  - thẻ **Tệp pom.properties = 0**;
  - thẻ **Tệp bytecode .class = 2988**, kèm ghi chú "1 nhánh relocated";
  - nhánh `org/apache/flink/shaded/netty4/io/netty/` có nhãn **Relocated**.
- **Lời thoại:**
  > "Đây là `flink-shaded-netty`. Trong JAR không có file `pom.properties` nào, còn gần 3.000 class của Netty đã bị đổi package sang `org/apache/flink/shaded/netty4`. Công cụ chỉ đọc metadata sẽ không biết bên trong có Netty."

**Bước 2b — So sánh Trước / Sau (1:00 – 1:50)**

- **Thao tác:** bấm **⇄ Xem Trước / Sau**.
- **Chỉ vào 4 thẻ trên cùng:**
  - **Component: 0 → 2**;
  - **CVE trước: 0**;
  - **CVE sau: 8**;
  - **Chênh lệch: +8 / −0**.
- **Cuộn xuống bảng đa scanner:** OSV, Trivy và Grype đều cho kết quả giống nhau, từ **0** lên **8** CVE.
- **Cuộn xuống bảng chi tiết:** chỉ vào `CVE-2025-55163`, trạng thái **Affected**, reachability **UNREACHABLE_STATIC**, bằng chứng "strong method match".
- **Lời thoại:**
  > "Trước khi khôi phục, SBOM không có thành phần nào, nên cả ba scanner đều báo 0 lỗ hổng. Sau khi đọc bytecode, hệ thống tìm ra `netty-codec-http2` phiên bản 4.1.100.Final đang bị ẩn bên trong. Cả ba scanner lập tức thấy 8 CVE từng bị bỏ sót.
  >
  > Với `CVE-2025-55163`, hệ thống đã so bytecode ở mức hàm và khẳng định mã lỗi thực sự có mặt. Phân tích đường gọi cho thấy trong JAR này không có đường gọi tĩnh tới hàm lỗi. 7 CVE còn lại được đánh dấu cần rà soát, vì hệ thống chưa có chữ ký mức hàm cho chúng. Hệ thống không tự đoán là an toàn."

---

### Cảnh 3 — Case 2: Báo nhầm do backport (1:50 – 2:50)

- **Thao tác:** quay lại **Projects**. Tại dòng `jackson-databind 2.12.1 ĐÃ VÁ (q28.jar)`, bấm **⇄ Trước / Sau**.
- **Chỉ vào màn hình:**
  - **Component: 1 → 1**, đều là `jackson-databind 2.12.1`;
  - **CVE trước: 15**, **CVE sau: 14**, **Chênh lệch: +0 / −1**;
  - bảng đa scanner: OSV, Trivy và Grype đều loại **`CVE-2022-42003`**;
  - dòng `CVE-2022-42003` có nhãn **"Cảnh báo giả — đã loại nhờ VEX"**.
- **Lời thoại:**
  > "Case thứ hai là gói `jackson-databind` của Debian. Debian đã vá `CVE-2022-42003` nhưng vẫn giữ số phiên bản 2.12.1, nên cả ba scanner đều báo lỗi này. Hệ thống của em so bytecode của các hàm bị sửa trong bản vá và thấy chúng khớp với bản đã vá. Từ đó hệ thống sinh file VEX, và khi đọc VEX thì cả ba scanner đều tự loại cảnh báo giả này.
  >
  > Những CVE còn lại vẫn được giữ ở trạng thái cần rà soát. Hệ thống chỉ loại một cảnh báo khi có bằng chứng."

---

### Cảnh 4 — Dùng trong CI/CD qua dòng lệnh (2:50 – 4:10)

- **Màn hình:** chuyển sang **Terminal**.

**Bước 4a — Lệnh `hunt` trên Case 1 (khoảng 3 giây)**

```bash
.studio-venv/bin/python -m sbom_recovery.cli hunt pilot/work/heldout/inputs/q07.jar \
  --watchlist .studio-data/runtime/references/norm_watchlist.db \
  --seed-forms .studio-data/runtime/references/method_forms.json \
  --emit-dir /tmp/demo_q07
```

- **Chỉ vào kết quả:**
  - `io.netty:netty-codec-http2 | 4.1.100.Final | 277/278 | YES | CVE-2025-55163=affected(UNREACHABLE_STATIC)`;
  - `org.apache.flink:flink-shaded-netty | … | 2854/2854 | YES`, nghĩa là chính gói ngoài cũng được nhận dạng bằng bytecode.
- **Lời thoại:**
  > "Toàn bộ chức năng này cũng có ở dạng dòng lệnh để chạy trong CI/CD. Lệnh `hunt` không cần Docker hay Java. Trong khoảng 3 giây, nó tìm ra `netty-codec-http2` với 277 trên 278 class khớp, và đưa ra cùng kết luận như trên giao diện."

**Bước 4b — Lệnh `hunt` trên cặp Debian**

```bash
.studio-venv/bin/python -m sbom_recovery.cli hunt pilot/work/heldout/inputs/q27.jar \
  --watchlist .studio-data/runtime/references/norm_watchlist.db \
  --seed-forms .studio-data/runtime/references/method_forms.json

.studio-venv/bin/python -m sbom_recovery.cli hunt pilot/work/heldout/inputs/q28.jar \
  --watchlist .studio-data/runtime/references/norm_watchlist.db \
  --seed-forms .studio-data/runtime/references/method_forms.json
```

- **Chỉ vào hai dòng kết quả:** cùng là `jackson-databind 2.12.1`, nhưng:
  - `q27.jar` cho `CVE-2022-42003=affected`;
  - `q28.jar` cho `CVE-2022-42003=not_affected`.
- **Lời thoại:**
  > "Đặt hai bản Debian cạnh nhau: cùng tên, cùng số phiên bản, nhưng bản trước vá được kết luận là còn lỗi, còn bản sau vá được kết luận là không bị ảnh hưởng."

**Bước 4c — Lệnh `verify` xác minh một CVE cụ thể (dưới 1 giây)**

```bash
.studio-venv/bin/python -m sbom_recovery.cli verify pilot/work/heldout/inputs/q28.jar \
  --cve com.fasterxml.jackson.core:jackson-databind:2.12.1:CVE-2022-42003 \
  --seed-forms .studio-data/runtime/references/method_forms.json \
  --offline --emit-dir /tmp/demo_v28 && ls /tmp/demo_v28
```

- **Chỉ vào:**
  - dòng `detail: strong method match (0 vulnerable, 10 fixed) — backport detected`;
  - danh sách 6 file xuất ra: `bom.cdx.json`, `bom.vex.cdx.json`, `bom.openvex.json`, `osv-scanner.toml`, `results.sarif`, `proof-report.json`.
- **Lời thoại:**
  > "Lệnh `verify` dùng khi đã có sẵn cảnh báo từ scanner và cần kiểm chứng lại. Cả 10 hàm liên quan đều khớp bản đã vá, nên hệ thống kết luận đây là backport. Đầu ra gồm SBOM CycloneDX, VEX cho Trivy, OpenVEX cho Grype, file cấu hình cho OSV-Scanner và SARIF để đưa lên GitHub Code Scanning."

**Tùy chọn (10 giây):** chạy `cat /tmp/demo_v28/osv-scanner.toml` để thấy mục `[[IgnoredVulns]]` có `id = "CVE-2022-42003"`.

---

### Cảnh 5 — Kết (4:10 – 4:50)

- **Màn hình:** quay lại trang **Trước / Sau** của Case 1, hoặc trang **Research Lab**.
- **Lời thoại:**
  > "Tóm lại, nhờ đọc trực tiếp bytecode thay vì tin vào metadata, công cụ vừa tìm ra thư viện bị ẩn để scanner không bỏ sót lỗ hổng, vừa chứng minh ở mức hàm các trường hợp đã vá để loại cảnh báo giả. Kết quả xuất ra dưới dạng chuẩn để OSV-Scanner, Trivy và Grype dùng trực tiếp.
  >
  > Trên tập 79 JAR thật, hệ thống khôi phục đủ 52 trên 52 thư viện ẩn. Kết hợp VEX, OSV-Scanner và Grype đạt 37 phát hiện đúng, không báo nhầm, không bỏ sót. Hạn chế hiện tại là nhiều CVE vẫn phải rà soát thủ công, vì pipeline mới tự sinh được chữ ký cho khoảng một phần ba số CVE. Đây là hướng em sẽ tiếp tục cải thiện. Em cảm ơn đã theo dõi."

---

## C. Lệnh copy sẵn khi quay

```bash
# Chạy nền trước khi quay
.studio-venv/bin/python -m studio

# Cảnh 4a — Case 1: thư viện ẩn
.studio-venv/bin/python -m sbom_recovery.cli hunt pilot/work/heldout/inputs/q07.jar \
  --watchlist .studio-data/runtime/references/norm_watchlist.db \
  --seed-forms .studio-data/runtime/references/method_forms.json \
  --emit-dir /tmp/demo_q07

# Cảnh 4b — Case 2: cặp Debian (chưa vá / đã vá)
.studio-venv/bin/python -m sbom_recovery.cli hunt pilot/work/heldout/inputs/q27.jar \
  --watchlist .studio-data/runtime/references/norm_watchlist.db \
  --seed-forms .studio-data/runtime/references/method_forms.json
.studio-venv/bin/python -m sbom_recovery.cli hunt pilot/work/heldout/inputs/q28.jar \
  --watchlist .studio-data/runtime/references/norm_watchlist.db \
  --seed-forms .studio-data/runtime/references/method_forms.json

# Cảnh 4c — verify một CVE, chạy offline
.studio-venv/bin/python -m sbom_recovery.cli verify pilot/work/heldout/inputs/q28.jar \
  --cve com.fasterxml.jackson.core:jackson-databind:2.12.1:CVE-2022-42003 \
  --seed-forms .studio-data/runtime/references/method_forms.json \
  --offline --emit-dir /tmp/demo_v28 && ls /tmp/demo_v28

# Dọn file tạm sau khi quay
rm -rf /tmp/demo_q07 /tmp/demo_v28
```

---

## D. Ghi chú để tránh sai khi nói

- Tên file xuất ra thực tế là `bom.cdx.json`, `bom.vex.cdx.json`, `bom.openvex.json`, `osv-scanner.toml`, `results.sarif`, `proof-report.json`. Một số tên trong README (`sbom.cdx.json`, `sbom-proof.sarif`) đã cũ.
- Trong Case 1, chỉ **1/8** CVE được khẳng định ở mức hàm. 7 CVE còn lại ở trạng thái in-triage. Không nên nói "xác minh được cả 8 CVE".
- `UNREACHABLE_STATIC` nghĩa là không tìm thấy đường gọi **tĩnh**. Không nên nói "an toàn" hay "không khai thác được".
- Bộ test có **35** test và mất khoảng 5 phút. Kịch bản báo cáo ngày 03/12 ghi 33 test, chạy trong 10 giây, nay không còn đúng.
