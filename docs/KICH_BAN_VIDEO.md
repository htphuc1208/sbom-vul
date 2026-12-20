# Kịch bản quay video giới thiệu & demo dự án (gửi cô hướng dẫn)

- **Thời lượng mục tiêu:** khoảng 6 đến 7 phút.
- **Mục đích:** giúp cô nắm nhanh bản chất bài toán, xem công cụ chạy thật trên hai tình huống lỗi phổ biến, nắm các kết quả chính cùng những điểm còn yếu, từ đó góp ý định hướng cho bước tiếp theo.
- **Tài liệu mở kèm khi quay:** [`docs/TONG_QUAN_DU_AN.md`](TONG_QUAN_DU_AN.md) và giao diện **SBOM Studio** (`http://127.0.0.1:8765`).

---

## A. Chuẩn bị 5 phút trước khi bấm Record

1. **Khởi động SBOM Studio** ở một cửa sổ terminal nền (chạy trước khi quay):
   ```bash
   .studio-venv/bin/python -m studio
   ```
   Các project mẫu đã có sẵn trong workspace:
   - **Case 1 · Bỏ sót thư viện ẩn (FN):** `flink-shaded-netty (q07.jar JAR-only)` và `flink-shaded-netty (q07.jar + Syft SBOM)`.
   - **Case 2 · Báo nhầm Backport Debian (FP):** `jackson-databind 2.12.1 CHƯA VÁ (q27.jar)` và `jackson-databind 2.12.1 ĐÃ VÁ (q28.jar)`.
2. **Mở sẵn 2 cửa sổ để chuyển qua lại bằng `Alt+Tab`:**
   - **Trình duyệt (zoom 115–120%):**
     - Tab 1: `http://127.0.0.1:8765/#projects` (bấm mở thử trang Projects trước).
     - Tab 2: preview file `docs/TONG_QUAN_DU_AN.md` (hoặc mở sẵn trong VS Code / PDF `docs/slide_bao_ve_IT3940_HUST.pdf`).
   - **Terminal (font 15–16pt):** đứng tại `/home/phucht/project/recovery_sbom2`, chạy thử trước một lượt các lệnh ở Mục C rồi gõ `clear`.
3. **OBS Studio (`/usr/bin/obs`):**
   - Quay ở `1920x1080`, `30 fps`, định dạng `.mkv` (quay xong vào `File → Remux Recordings` để xuất `.mp4`).
   - Bật bộ lọc **Noise Suppression (RNNoise)** cho micro; quay thử 10 giây nghe lại tiếng trước khi quay chính.
   - Không cần học thuộc lời thoại. Nếu nói vấp, chỉ cần im lặng khoảng 2 giây rồi đọc lại nguyên câu đó, lát dựng cắt bỏ đoạn vấp là mượt.

### Cách đọc gọn các ký hiệu dễ vấp

| Chữ trên màn hình | Gợi ý cách đọc tự nhiên |
|---|---|
| `SBOM` | "ét-bom" |
| `CVE-2025-55163` | "C-V-E 2025 55163" (hoặc nói gọn "lỗ hổng của Netty") |
| `VEX` | "vếch" |
| `q07.jar`, `q27.jar`, `q28.jar` | "tệp quy 07", "tệp quy 27", "tệp quy 28" |
| `F1 = 0,952` | "ép một bằng không phẩy chín năm hai" |
| `8,3 ms` | "khoảng tám mili giây" |

---

## B. Kịch bản 5 cảnh

### Cảnh 1 — Đặt vấn đề (0:00 – 1:10)

- **Trên màn hình:** Mục 2 của `docs/TONG_QUAN_DU_AN.md` (hoặc Slide 2 của `docs/slide_bao_ve_IT3940_HUST.pdf`).
- **Thao tác:** Để yên màn hình ở phần 2 ví dụ thật, di chuột nhẹ vào ý 1 và ý 2 khi nói.
- **Lời thoại:**
  > "Em chào cô ạ. Trong video khoảng 6 phút này, em xin trình bày ngắn gọn hiện trạng đề tài khôi phục SBOM từ Java bytecode và xác minh lỗ hổng CVE, chạy demo trực tiếp công cụ, rồi nêu các điểm còn hạn chế để xin cô góp ý hướng làm tiếp.
  >
  > Hiện nay các công cụ quét bảo mật Java như Syft, OSV-Scanner, Trivy hay Grype chủ yếu đọc thông tin khai báo trong file JAR như `pom.properties` để biết phần mềm dùng thư viện nào và phiên bản bao nhiêu. Cách làm này gặp hai lỗi lớn ngoài thực tế.
  >
  > Lỗi thứ nhất là bỏ sót lỗ hổng. Nhiều dự án đóng gói gộp thư viện bên thứ ba vào chung một file JAR và đổi tên package để tránh xung đột, ví dụ gói `flink-shaded-netty` giấu thư viện Netty bên trong và xóa tệp khai báo của Netty. Khi đó công cụ quét không thấy Netty đâu nên báo 0 lỗ hổng.
  >
  > Lỗi thứ hai là báo nhầm. Các bản phân phối như Debian thường vá ngược lỗ hổng vào phiên bản cũ nhưng giữ nguyên số phiên bản cũ trong file JAR, gọi là backport. Ví dụ bản `jackson-databind 2.12.1` của Debian đã vá xong nhưng vẫn ghi số `2.12.1`, nên các scanner vẫn báo lỗi oan."

---

### Cảnh 2 — Cách hệ thống giải quyết (1:10 – 2:15)

- **Trên màn hình:** Cuộn xuống sơ đồ 4 bước ở Mục 3 của `docs/TONG_QUAN_DU_AN.md`.
- **Thao tác:** Chỉ chuột lần lượt từ Bước 1 xuống Bước 4.
- **Lời thoại:**
  > "Để xử lý đồng thời hai lỗi đó, em viết một bộ lõi thuần Python, không cần cài Docker hay JDK, chạy qua bốn bước.
  >
  > Ở bước một, hệ thống đọc trực tiếp các tệp `.class` trong JAR, kể cả JAR lồng trong Spring Boot hay các lớp của ảnh Docker. Bytecode được xóa tiền tố package để chịu được việc đổi tên gói, đồng thời chuẩn hóa các khác biệt phổ biến giữa các bản JDK để biên dịch lại vẫn khớp.
  >
  > Ở bước hai, hệ thống so khớp từng phần trên kho tham chiếu SQLite để tìm thư viện bị ẩn, ngay cả khi một phần class đã bị cắt bớt. Em tách riêng mã gốc với mã nhúng lại ngay trong kho để gói bọc không che mất thư viện gốc bên trong. Nếu nhiều phiên bản hòa điểm, hệ thống giữ cả tập ứng viên thay vì đoán bừa.
  >
  > Ở bước ba, với từng CVE, hệ thống trích các hàm bị sửa từ commit vá lỗi rồi so trực tiếp bytecode mức hàm trong file JAR. Đầu ra có đúng ba trạng thái: còn lỗi, đã vá, hoặc cần rà soát nếu thiếu bằng chứng hay tệp bị làm rối tên. Song song, hệ thống dựng đồ thị gọi hàm tĩnh để kiểm tra xem hàm lỗi có đường gọi tới hay không.
  >
  > Ở bước bốn, vì thực nghiệm cho thấy cả OSV-Scanner, Trivy và Grype đều bỏ qua thông tin bản vá ghi bên trong trường `pedigree` của SBOM, hệ thống xuất SBOM CycloneDX 1.6 đi kèm tệp miễn trừ VEX rời đúng định dạng của từng công cụ, cùng tệp SARIF cho GitHub."

---

### Cảnh 3 — Demo trực tiếp trên giao diện SBOM Studio (2:15 – 4:05)

- **Trên màn hình:** Chuyển sang Tab 1 trình duyệt (`http://127.0.0.1:8765/#projects`).

#### Bước 3a — Case 1: Thư viện bị ẩn (`flink-shaded-netty`, tệp `q07.jar`) (2:15 – 3:15)

- **Thao tác:**
  1. Tại project **Case 1 · Bỏ sót thư viện ẩn (FN)**, dòng `flink-shaded-netty (q07.jar JAR-only)`, bấm **◰ Cấu trúc JAR**.
  2. Chỉ chuột vào thẻ **Tệp pom.properties = 0**, thẻ **Tệp bytecode .class = 2988**, và nhánh `org/apache/flink/shaded/netty4/io/netty/` có nhãn **Relocated**.
  3. Bấm **⇄ Xem Trước / Sau**, chọn **Bản đã duyệt**.
  4. Chỉ vào 4 thẻ trên cùng (`Component: 0 → 1`, `CVE trước: 0`, `CVE sau: 8`, `Chênh lệch: +8 / -0`), cuộn xuống bảng đa scanner (OSV, Trivy, Grype đều tăng từ 0 lên 8), rồi chỉ dòng `CVE-2025-55163` (`Affected`, `REACHABLE`).
- **Lời thoại:**
  > "Em xin demo trực tiếp trên giao diện web SBOM Studio với hai tình huống thật.
  >
  > Trường hợp đầu tiên là tệp `flink-shaded-netty`. Khi xem cấu trúc JAR ngay trên giao diện, ta thấy có 0 tệp `pom.properties`, nhưng bên trong có gần 3.000 tệp `.class` của Netty đã bị đổi đường dẫn sang `org/apache/flink/shaded/netty4`.
  >
  > Chuyển sang màn hình so sánh Trước và Sau ở bản đã duyệt. Trước khi khôi phục, SBOM không có thành phần nào nên cả OSV-Scanner, Trivy và Grype đều báo 0 lỗi. Sau khi đọc bytecode, hệ thống khôi phục được `netty-codec-http2` bản `4.1.100.Final` đang bị ẩn bên trong, và cả ba scanner lập tức phát hiện 8 CVE từng bị bỏ sót.
  >
  > Trong 8 CVE này, lỗ hổng `CVE-2025-55163` được xác nhận rõ ở mức hàm là còn lỗi và có đường gọi tĩnh tiếp cận được. Bảy CVE còn lại hệ thống giữ ở trạng thái cần rà soát vì chưa đủ chữ ký xác minh ở mức hàm."

#### Bước 3b — Case 2: Báo nhầm do backport Debian (`jackson-databind 2.12.1`, tệp `q28.jar`) (3:15 – 4:05)

- **Thao tác:**
  1. Quay lại **Projects**. Tại **Case 2 · Báo nhầm Backport Debian (FP)**, dòng `jackson-databind 2.12.1 ĐÃ VÁ (q28.jar)`, bấm **⇄ Trước / Sau**, chọn **Bản đã duyệt**.
  2. Chỉ vào `Component: 1 → 1` (`jackson-databind 2.12.1`), `CVE trước: 15`, `CVE sau: 14`, bảng 3 scanner đều tự loại `CVE-2022-42003`, và dòng `CVE-2022-42003` có nhãn đã lọc nhờ VEX.
- **Lời thoại:**
  > "Trường hợp thứ hai là gói `jackson-databind` bản `2.12.1` của Debian đã được vá backport cho `CVE-2022-42003`. Vì số phiên bản vẫn là `2.12.1`, trước khi xử lý cả ba công cụ quét đều báo 15 lỗ hổng, trong đó có lỗi đã được vá này.
  >
  > Sau khi hệ thống đối chiếu bytecode các hàm bị sửa và thấy khớp bản đã vá, tệp VEX được xuất ra và đưa trực tiếp vào cả OSV-Scanner, Trivy lẫn Grype. Cả ba công cụ đều tự động tắt cảnh báo giả `CVE-2022-42003`, giảm số cảnh báo xuống còn 14. Trong khi đó, với bản `q27.jar` chưa vá ở ngay phía dưới, cả ba vẫn giữ nguyên cảnh báo này."

---

### Cảnh 4 — Demo dòng lệnh `sbom-proof` cho CI/CD (4:05 – 5:15)

- **Trên màn hình:** Chuyển sang cửa sổ **Terminal** (đã `clear` sẵn).
- **Thao tác & lời thoại:**

1. **Chạy lệnh `hunt` trên `q07.jar` (khoảng 1–2 giây):**
   ```bash
   .studio-venv/bin/python -m sbom_recovery.cli hunt pilot/work/heldout/inputs/q07.jar \
     --watchlist .studio-data/runtime/references/norm_watchlist.db \
     --seed-forms .studio-data/runtime/references/method_forms.json \
     --emit-dir /tmp/demo_q07
   ```
   *(Chỉ chuột vào dòng nạp kho vài mili giây và dòng kết quả `io.netty:netty-codec-http2 | 4.1.100.Final | 216/219 | YES | CVE-2025-55163=affected(REACHABLE)`.)*
   > "Ngoài giao diện web, hệ thống có lệnh dòng lệnh `sbom-proof` để gắn vào quy trình CI/CD. Em chạy lệnh `hunt` trên tệp `q07.jar`. Kho chỉ mục SQLite nạp chỉ mất vài mili giây, tìm ra `netty-codec-http2` bản `4.1.100.Final` đang bị ẩn, khớp 216 trên 219 lớp gốc và xác nhận `CVE-2025-55163` còn lỗi."

2. **Chạy lệnh `hunt` cạnh nhau trên cặp Debian (`q27.jar` và `q28.jar`):**
   ```bash
   .studio-venv/bin/python -m sbom_recovery.cli hunt pilot/work/heldout/inputs/q27.jar \
     --watchlist .studio-data/runtime/references/norm_watchlist.db \
     --seed-forms .studio-data/runtime/references/method_forms.json

   .studio-venv/bin/python -m sbom_recovery.cli hunt pilot/work/heldout/inputs/q28.jar \
     --watchlist .studio-data/runtime/references/norm_watchlist.db \
     --seed-forms .studio-data/runtime/references/method_forms.json
   ```
   *(Chỉ vào hai dòng kết quả: cùng `jackson-databind 2.12.1`, nhưng `q27.jar` báo `affected`, còn `q28.jar` báo `not_affected`.)*
   > "Đặt hai tệp Debian cạnh nhau: cùng tên thư viện, cùng phiên bản `2.12.1`, nhưng bản trước vá `q27.jar` cho kết quả `affected`, còn bản sau vá `q28.jar` cho kết quả `not_affected`."

3. **Chạy lệnh `verify` trên `q28.jar` và liệt kê 6 tệp đầu ra (dưới 1 giây):**
   ```bash
   .studio-venv/bin/python -m sbom_recovery.cli verify pilot/work/heldout/inputs/q28.jar \
     --cve com.fasterxml.jackson.core:jackson-databind:2.12.1:CVE-2022-42003 \
     --seed-forms .studio-data/runtime/references/method_forms.json \
     --offline --emit-dir /tmp/demo_v28 && ls /tmp/demo_v28
   ```
   *(Chỉ vào dòng `exact normalized method match (0 vulnerable, 10 fixed) — backport detected` và 6 tệp xuất ra.)*
   > "Còn lệnh `verify` dùng khi đã có cảnh báo từ scanner và cần kiểm chứng lại. Ở đây cả 10 hàm bị sửa đều khớp bản đã vá nên hệ thống kết luận đây là backport, và xuất đủ 6 tệp đầu ra gồm SBOM CycloneDX, VEX cho Trivy, OpenVEX cho Grype, cấu hình lọc cho OSV-Scanner, báo cáo SARIF cho GitHub và tệp bằng chứng JSON."

---

### Cảnh 5 — Kết quả chính, hạn chế và xin cô hướng dẫn tiếp (5:15 – 6:40)

- **Trên màn hình:** Chuyển lại `docs/TONG_QUAN_DU_AN.md`, dừng nhẹ ở bảng Mục 5 rồi cuộn xuống Mục 6 và Mục 7. (Có thể lướt nhanh tab **Research Lab** trên SBOM Studio khoảng 5 giây nếu muốn cho cô thấy các bộ benchmark đã tích hợp sẵn.)
- **Lời thoại:**
  > "Về đánh giá thực nghiệm, em đã đóng băng mã nguồn thuật toán trước khi chạy các tập kiểm thử mù và khảo sát thực địa. Em xin nêu nhanh bốn kết quả chính.
  >
  > Thứ nhất, trên tập kiểm thử mù 17 JAR hoàn toàn chưa từng thấy, khi đưa SBOM và VEX chạy thật qua OSV-Scanner, Trivy và Grype, cả ba công cụ đều đạt ép một bằng không phẩy chín năm hai, vượt rõ Syft ở mức không phẩy hai tám sáu và Unshade ở mức không phẩy bốn không không.
  >
  > Thứ hai, khi đối đầu trên toàn bộ 42 CVE chưa thấy của bộ chuẩn Vul4J qua bốn điều kiện gồm cả xóa thông tin gỡ lỗi, đổi tên gói và tối ưu bằng ProGuard, hệ thống đạt 88,8 phần trăm độ chính xác tổng thể và 95,8 phần trăm trên các ca kết luận, đứng đầu trước Jaralyzer, jNorm và PPT4J, với tốc độ trung vị khoảng tám mili giây mỗi tệp.
  >
  > Thứ ba, trên 34 cặp gói Debian backport thu tự động, các scanner truyền thống báo nhầm 27 trên 34 bản đã vá; hệ thống của em tự tạo chữ ký được 12 cặp, đúng 100 phần trăm ở các ca kết luận và gỡ được 9 trên 10 cảnh báo giả trong nhóm tự giải.
  >
  > Thứ tư, khi quét thực địa bằng kho SQLite gần 5.000 JAR trên 246 uber-JAR ở Maven Central và 21 ảnh Docker Java chính thức, hệ thống tìm thấy 22 CVE ẩn trong uber-JAR và 20 CVE ẩn thật trong ảnh Docker mà cả ba scanner truyền thống đều bỏ sót. Toàn bộ 65 bài kiểm thử tự động của hệ thống hiện đều chạy qua bình thường.
  >
  > Tuy nhiên, hệ thống vẫn còn ba hạn chế rất rõ. Một là độ phủ tự động tạo chữ ký bản vá còn thấp, mới đạt 16,5 phần trăm trên 1.000 CVE Maven ngẫu nhiên do nhiều bản tin thiếu link commit hoặc chỉ sửa file cấu hình. Hai là nếu mã bị ProGuard đổi toàn bộ tên class và tên hàm sang các ký tự ngắn thì độ khớp giảm về 0 phần trăm, hiện hệ thống mới dừng ở phát hiện và chuyển sang cần rà soát. Ba là trên các fat JAR lớn vẫn còn một ít thành phần dư, và phân tích đường gọi hàm chưa nối xuyên nhiều file JAR rời trong ảnh Docker.
  >
  > Bước tiếp theo, em rất mong cô xem qua bản tổng quan em gửi kèm và cho em lời khuyên nên chọn hướng mũi nhọn nào cho giai đoạn sau: nâng độ phủ tự động tạo chữ ký bản vá, xử lý mã bị làm rối tên, hay mở rộng phân tích đường gọi hàm xuyên toàn bộ ảnh Docker; và nên định vị đóng góp chính theo hướng phương pháp kỹ thuật hay kết hợp với khảo sát thực địa. Em cảm ơn cô đã dành thời gian xem video ạ."

---

## C. Lệnh copy sẵn khi quay

```bash
# 0. Bật SBOM Studio ở terminal nền trước khi bấm Record
.studio-venv/bin/python -m studio

# 1. Cảnh 4a — Case 1: săn thư viện ẩn trong flink-shaded-netty
.studio-venv/bin/python -m sbom_recovery.cli hunt pilot/work/heldout/inputs/q07.jar \
  --watchlist .studio-data/runtime/references/norm_watchlist.db \
  --seed-forms .studio-data/runtime/references/method_forms.json \
  --emit-dir /tmp/demo_q07

# 2. Cảnh 4b — Case 2: đặt cặp Debian trước vá (q27) và sau vá (q28) cạnh nhau
.studio-venv/bin/python -m sbom_recovery.cli hunt pilot/work/heldout/inputs/q27.jar \
  --watchlist .studio-data/runtime/references/norm_watchlist.db \
  --seed-forms .studio-data/runtime/references/method_forms.json

.studio-venv/bin/python -m sbom_recovery.cli hunt pilot/work/heldout/inputs/q28.jar \
  --watchlist .studio-data/runtime/references/norm_watchlist.db \
  --seed-forms .studio-data/runtime/references/method_forms.json

# 3. Cảnh 4c — xác minh một CVE cụ thể (chạy offline) và xem 6 tệp đầu ra
.studio-venv/bin/python -m sbom_recovery.cli verify pilot/work/heldout/inputs/q28.jar \
  --cve com.fasterxml.jackson.core:jackson-databind:2.12.1:CVE-2022-42003 \
  --seed-forms .studio-data/runtime/references/method_forms.json \
  --offline --emit-dir /tmp/demo_v28 && ls /tmp/demo_v28

# 4. Dọn thư mục tạm sau khi quay xong
rm -rf /tmp/demo_q07 /tmp/demo_v28
```

---

## D. Lưu ý để tránh nói nhầm khi quay

- Trong Case 1 (`q07.jar` trên SBOM Studio), chỉ **1 trên 8 CVE** (`CVE-2025-55163`) được khẳng định ở mức hàm; 7 CVE còn lại ở trạng thái cần rà soát (`in_triage`). Không nói "xác minh được cả 8 CVE".
- Kết quả dòng lệnh `hunt` trên `q07.jar` hiện in **`216/219`** lớp gốc khớp (không còn là `218/219` hay `277/278` như các bản cũ).
- Danh sách 6 tệp xuất ra thực tế là: `bom.cdx.json`, `bom.vex.cdx.json`, `bom.openvex.json`, `osv-scanner.toml`, `results.sarif`, `proof-report.json`.
- Bộ kiểm thử tự động hiện tại có **65 test** (đều PASS khi chạy `.studio-venv/bin/python -m unittest discover -s studio/tests`).
