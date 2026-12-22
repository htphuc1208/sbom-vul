# Kịch bản quay video giới thiệu & demo dự án (gửi cô hướng dẫn)

- **Thời lượng mục tiêu:** khoảng 7 đến 8 phút.
- **Mục đích:** giúp cô nắm nhanh bản chất bài toán, xem công cụ chạy thật trên hai tình huống lỗi phổ biến, nắm các kết quả chính cùng những điểm còn yếu, từ đó góp ý định hướng cho bước tiếp theo.
- **Tài liệu mở kèm khi quay:** [`docs/TONG_QUAN_DU_AN.md`](TONG_QUAN_DU_AN.md) và giao diện **SBOM Studio** (`http://127.0.0.1:8765`).

---

## A. Chuẩn bị 5 phút trước khi bấm Record

1. **Khởi động SBOM Studio** ở một cửa sổ terminal nền (chạy trước khi quay). Nếu Studio đang mở từ trước, hãy **tắt rồi bật lại** để dùng mã nguồn mới nhất:
   ```bash
   .studio-venv/bin/python -m studio
   ```
   Vào trang **Kiểm tra JAR**, chạy trước ba tệp trong `pilot/work/heldout/inputs/` (mỗi tệp khoảng 30 giây), giữ nguyên các tùy chọn mặc định:
   - **Ví dụ 1 · Thư viện ẩn:** `q07.jar` (gói `flink-shaded-netty`).
   - **Ví dụ 2 · Bản vá backport:** `q27.jar` (Debian, trước vá) và `q28.jar` (Debian, sau vá).

   Khi quay, mở lại kết quả ở trang **Lịch sử**, mục **Kiểm tra nhanh**, chọn dòng có giờ mới nhất. Không mở các dòng ghi "Chạy bằng phiên bản cũ". **Chưa bấm xác nhận hay bỏ qua** cảnh báo nào, để số trên màn hình khớp với kịch bản.
2. **Mở sẵn 2 cửa sổ để chuyển qua lại bằng `Alt+Tab`:**
   - **Trình duyệt (zoom 115–120%):**
     - Tab 1: `http://127.0.0.1:8765/#runs` (trang Lịch sử).
     - Tab 2: preview file `docs/TONG_QUAN_DU_AN.md` (hoặc mở sẵn trong VS Code). Có thể chiếu thêm `slide_bao_ve_IT3940_HUST.pdf` (số liệu đã cập nhật ngày 22/12/2026).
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
| `354/364` | "ba trăm năm tư trên ba trăm sáu tư" |

---

## B. Kịch bản 5 cảnh

### Cảnh 1 — Đặt vấn đề (0:00 – 1:20)

- **Trên màn hình:** Mục 2 của `docs/TONG_QUAN_DU_AN.md`.
- **Thao tác:** Để yên màn hình ở phần 2 ví dụ thật, di chuột nhẹ vào ý 1 và ý 2 khi nói.
- **Lời thoại:**
  > "Em chào cô ạ. Trong video khoảng 8 phút này, em xin trình bày ngắn gọn hiện trạng đề tài khôi phục SBOM từ Java bytecode và xác minh lỗ hổng CVE, chạy demo trực tiếp công cụ, rồi nêu các điểm còn hạn chế để xin cô góp ý hướng làm tiếp.
  >
  > Hiện nay các công cụ quét bảo mật Java như Syft, OSV-Scanner, Trivy hay Grype chủ yếu đọc thông tin khai báo trong file JAR như `pom.properties` để biết phần mềm dùng thư viện nào và phiên bản bao nhiêu. Cách làm này gặp hai lỗi lớn ngoài thực tế.
  >
  > Lỗi thứ nhất là bỏ sót lỗ hổng. Nhiều dự án đóng gói gộp thư viện bên thứ ba vào chung một file JAR và đổi tên package để tránh xung đột, ví dụ gói `flink-shaded-netty` giấu thư viện Netty bên trong và xóa tệp khai báo của Netty. Khi đó công cụ quét không thấy Netty đâu nên báo 0 lỗ hổng. Em đã đo trên 162 thư viện nhúng kiểu này: Syft, Trivy và OSV-Scanner không nhận đúng thư viện nào.
  >
  > Lỗi thứ hai là báo nhầm. Nhà cung cấp như Red Hat thường vá ngược lỗ hổng vào phiên bản cũ, gọi là backport. Scanner chỉ so số phiên bản nên vẫn báo còn lỗi. Trên 28 bản build Red Hat mà em đã xác minh là có vá ngược, cả ba scanner báo nhầm cả 28. Em cũng xin nói rõ phạm vi: trên hệ thống Debian còn đủ dữ liệu gói thì Trivy và Grype báo đúng. Lỗi này xuất hiện khi file JAR bị tách khỏi gói, hoặc được tải từ kho Maven của nhà cung cấp."


---

### Cảnh 2 — Cách hệ thống giải quyết (1:20 – 2:40)

- **Trên màn hình:** Cuộn xuống sơ đồ 4 bước ở Mục 3 của `docs/TONG_QUAN_DU_AN.md`.
- **Thao tác:** Chỉ chuột lần lượt từ Bước 1 xuống Bước 4.
- **Lời thoại:**
  > "Để xử lý đồng thời hai lỗi đó, em viết một bộ lõi thuần Python, không cần cài Docker hay JDK, chạy qua bốn bước.
  >
  > Ở bước một, hệ thống đọc trực tiếp các tệp `.class` trong JAR, kể cả JAR lồng trong Spring Boot hay các lớp của ảnh Docker. Bytecode được xóa tiền tố package để chịu được việc đổi tên gói, đồng thời chuẩn hóa các khác biệt phổ biến giữa các bản JDK để biên dịch lại vẫn khớp.
  >
  > Ở bước hai, hệ thống so khớp từng phần trên kho tham chiếu SQLite để tìm thư viện bị ẩn, ngay cả khi một phần class đã bị cắt bớt. Em tách riêng mã gốc với mã nhúng lại ngay trong kho để gói bọc không che mất thư viện gốc bên trong. Nếu nhiều phiên bản hòa điểm, hệ thống giữ cả tập ứng viên thay vì đoán bừa.
  >
  > Ở bước ba, với từng CVE, hệ thống trích các hàm bị sửa từ commit vá lỗi rồi so trực tiếp bytecode mức hàm trong file JAR. Đầu ra có đúng ba trạng thái: còn lỗi, đã vá, hoặc cần rà soát nếu thiếu bằng chứng hay tệp bị làm rối tên. Nguyên tắc của em là thà để cần rà soát còn hơn kết luận an toàn sai. Song song, hệ thống dựng đồ thị gọi hàm tĩnh để kiểm tra xem hàm lỗi có đường gọi tới hay không.
  >
  > Ở bước bốn, vì thực nghiệm cho thấy cả OSV-Scanner, Trivy và Grype đều bỏ qua thông tin bản vá ghi bên trong trường `pedigree` của SBOM, hệ thống xuất SBOM CycloneDX 1.6 đi kèm tệp miễn trừ VEX rời đúng định dạng của từng công cụ, cùng tệp SARIF cho GitHub."

---

### Cảnh 3 — Demo trực tiếp trên giao diện SBOM Studio (2:40 – 4:40)

- **Trên màn hình:** Chuyển sang Tab 1 trình duyệt (`http://127.0.0.1:8765/#runs`).

#### Bước 3a — Ví dụ 1: Thư viện bị ẩn (`flink-shaded-netty`, tệp `q07.jar`) (2:40 – 3:45)

- **Thao tác:**
  1. Bấm **Kiểm tra JAR** ở menu trái, chỉ vào ô thả tệp khoảng 3 giây, rồi quay lại **Lịch sử** và bấm **Mở** ở dòng `q07.jar`.
  2. Chỉ vào câu tóm tắt: **"66 cảnh báo: 17 cần sửa và 49 cần xem lại"** và câu "Tìm thấy 23 thư viện không có trong khai báo Maven của JAR".
  3. Ở thẻ **Cảnh báo**, nhóm **Cần sửa**, tìm `netty-codec-http2`, bấm dòng `CVE-2025-55163`. Chỉ vào phần bằng chứng "1 hàm khớp bản còn lỗi, 0 hàm khớp bản đã vá" và "Có đường gọi tới hàm bị lỗi trong JAR này".
  4. Cuộn xuống cuối, mở **Số cảnh báo từ từng scanner**: cả ba scanner đều có **0** ở cột *Chỉ đọc khai báo* và **66** ở cột *Thêm thư viện tìm được*.
  5. Bấm thẻ **Thư viện**, chỉ dòng `netty-codec-http2 4.1.100.Final` (`215/218 lớp khớp`).
- **Lời thoại:**
  > "Em xin demo trực tiếp trên giao diện web SBOM Studio với hai ví dụ thật.
  >
  > Ví dụ đầu tiên là tệp `flink-shaded-netty`. Người dùng chỉ cần thả file JAR vào rồi bấm Kiểm tra. File này không có khai báo Maven của Netty, nên nếu chỉ đọc khai báo thì cả OSV-Scanner, Trivy và Grype đều báo 0 cảnh báo.
  >
  > Sau khi đọc bytecode, hệ thống tìm ra 23 thư viện Netty bị ẩn. Nhờ đó ba scanner thấy được 66 cảnh báo. Trong số này, 17 cảnh báo được xác nhận ở mức hàm là còn lỗi. Ví dụ `CVE-2025-55163` khớp bản còn lỗi và có đường gọi tới hàm lỗi. 49 cảnh báo còn lại chưa đủ bằng chứng nên hệ thống để cần xem lại chứ không đoán.
  >
  > Ở thẻ Thư viện, mỗi thư viện tìm được đều kèm số lớp khớp và chờ người dùng xác nhận trước khi đưa vào kết quả chính thức."

#### Bước 3b — Ví dụ 2: Bản vá backport (`jackson-databind 2.12.1`, tệp `q28.jar`) (3:45 – 4:40)

- **Thao tác:**
  1. Vào **Lịch sử**, bấm **Mở** ở dòng `q28.jar`. Chỉ vào câu tóm tắt: **"15 cảnh báo: 5 cần sửa, 9 cần xem lại và 1 có thể bỏ qua"**.
  2. Cuộn xuống nhóm **Có thể bỏ qua**, bấm dòng `CVE-2022-42003` ("Đã được vá dù số phiên bản vẫn là 2.12.1"). Chỉ vào "10 hàm khớp bản đã vá, 0 hàm khớp bản còn lỗi". **Không bấm bỏ qua.**
  3. Mở **Số cảnh báo từ từng scanner**: cả ba scanner đi từ **15** (*Chỉ đọc khai báo*) xuống **14** (*Áp dụng mọi gợi ý*).
  4. Bấm thẻ **Bằng chứng kỹ thuật**, lướt nhanh bốn bước.
- **Lời thoại:**
  > "Ví dụ thứ hai là file `jackson-databind` lấy ra từ gói Debian, đã được vá backport cho `CVE-2022-42003` nhưng vẫn ghi phiên bản `2.12.1`. Khi quét file JAR rời, cả ba scanner đều báo 15 cảnh báo, trong đó có lỗi đã được vá này.
  >
  > Hệ thống so 10 hàm bị sửa và thấy cả 10 đều khớp bản đã vá, nên đề nghị bỏ qua cảnh báo đó. Khi áp dụng tệp VEX, cả ba scanner giảm từ 15 xuống 14. Người dùng là người quyết định cuối cùng, và mọi kết luận đều truy ngược được về dữ liệu gốc ở thẻ Bằng chứng kỹ thuật. Với bản `q27.jar` chưa vá, 10 hàm này khớp bản còn lỗi nên cảnh báo được giữ nguyên."

---

### Cảnh 4 — Demo dòng lệnh `sbom-proof` cho CI/CD (4:40 – 5:45)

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

3. **Chạy lệnh `verify` trên `q28.jar` và liệt kê 7 tệp đầu ra:**
   ```bash
   .studio-venv/bin/python -m sbom_recovery.cli verify pilot/work/heldout/inputs/q28.jar \
     --cve com.fasterxml.jackson.core:jackson-databind:2.12.1:CVE-2022-42003 \
     --seed-forms .studio-data/runtime/references/method_forms.json \
     --offline --emit-dir /tmp/demo_v28 && ls /tmp/demo_v28
   ```
   *(Chỉ vào dòng `exact normalized method match (0 vulnerable, 10 fixed) — backport detected` và 7 tệp xuất ra.)*
   > "Còn lệnh `verify` dùng khi đã có cảnh báo từ scanner và cần kiểm chứng lại. Ở đây cả 10 hàm bị sửa đều khớp bản đã vá nên hệ thống kết luận đây là backport, và xuất đủ 7 tệp đầu ra gồm SBOM CycloneDX, VEX cho Trivy, OpenVEX cho Grype, cấu hình lọc cho OSV-Scanner, báo cáo SARIF cho GitHub và hai tệp bằng chứng JSON."

---

### Cảnh 5 — Kết quả chính, hạn chế và xin cô hướng dẫn tiếp (5:45 – 8:00)

- **Trên màn hình:** Chuyển lại `docs/TONG_QUAN_DU_AN.md`, dừng nhẹ ở bảng Mục 5 rồi cuộn xuống Mục 6 và Mục 7.
- **Lời thoại:**
  > "Về đánh giá thực nghiệm, gần đây em rà lại mã nguồn, sửa năm lỗi và chạy lại các khảo sát bị ảnh hưởng. Các số em nêu sau đây là số sau khi sửa. Em xin nêu nhanh bốn kết quả.
  >
  > Thứ nhất, trên tập mù 17 JAR, khi đưa SBOM và VEX chạy thật qua OSV-Scanner, Trivy và Grype, cả ba đều đạt ép một bằng không phẩy chín năm hai, so với Syft không phẩy hai tám sáu và Unshade không phẩy bốn. Riêng so với cách làm kiểu CENTRIS thì chưa có khác biệt.
  >
  > Thứ hai, trên 42 CVE của bộ chuẩn Vul4J với bốn điều kiện, hệ thống đưa ra kết luận cho 92,6 phần trăm số ca và đúng 95,8 phần trăm khi kết luận. Em cũng chạy Jaralyzer gốc của tác giả, một lần duy nhất, trên 22 CVE mới có nhãn từ test khai thác. Jaralyzer kết luận được 83 phần trăm số ca, nhiều hơn hẳn mức 29 phần trăm của em, vì kho bản vá của họ được thu thập thủ công. Hệ thống của em đúng cả 22 ca đã kết luận, còn Jaralyzer báo nhầm 5 trên 62 ca. Như vậy em chưa hơn Jaralyzer, và điểm cần cải thiện nhất là khâu tự tìm bản vá.
  >
  > Thứ ba, về bản vá backport của Red Hat, hệ thống nhận ra đúng 17 trên 28 bản đã vá mà cả ba scanner đều báo nhầm. Quan trọng hơn, trong 57 ca còn lỗi thật, hệ thống không gỡ nhầm ca nào.
  >
  > Thứ tư, khi khảo sát thực địa, hệ thống tìm thêm 31 phát hiện còn lỗi trong 246 uber-JAR và 24 phát hiện trong 21 ảnh Docker chính thức mà cả ba scanner đều bỏ sót. Trên các ảnh Docker này, hệ thống xác nhận được 69 phần trăm cảnh báo có sẵn nhưng không gỡ được cảnh báo nào.
  >
  > Hệ thống còn bốn hạn chế rõ. Một là độ phủ tự động tạo chữ ký bản vá còn thấp, mới đạt 21,2 phần trăm trên 1.000 CVE Maven, do nhiều bản tin thiếu link commit, không tải được JAR hoặc bản vá không sửa hàm Java. Hai là nếu mã bị ProGuard đổi toàn bộ tên class và tên hàm thì hệ thống mới dừng ở phát hiện và chuyển sang cần rà soát. Ba là trên các fat JAR lớn vẫn còn một ít thành phần dư, và phân tích đường gọi hàm chưa nối xuyên nhiều file JAR rời trong ảnh Docker. Bốn là khi đóng băng mã nguồn rồi chạy một lần trên 102 CVE mới, hệ thống chỉ kết luận được cho 55 CVE và có một ca còn lỗi bị gọi nhầm là an toàn. Em đã sửa quy tắc gây ra ca này, nhưng bản sửa cần được kiểm thử lại trên dữ liệu mới.
  >
  > Bước tiếp theo, em rất mong cô xem qua bản tổng quan em gửi kèm và cho em lời khuyên nên chọn hướng mũi nhọn nào cho giai đoạn sau: nâng độ phủ tự động tạo chữ ký bản vá, xử lý mã bị làm rối tên, hay mở rộng phân tích đường gọi hàm xuyên toàn bộ ảnh Docker; và nên định vị đóng góp chính theo hướng phương pháp kỹ thuật hay kết hợp với khảo sát thực địa. Em cảm ơn cô đã dành thời gian xem video ạ."

---

## C. Lệnh copy sẵn khi quay

```bash
# 0. Bật SBOM Studio ở terminal nền trước khi bấm Record
.studio-venv/bin/python -m studio

# 1. Cảnh 4a — Ví dụ 1: săn thư viện ẩn trong flink-shaded-netty
.studio-venv/bin/python -m sbom_recovery.cli hunt pilot/work/heldout/inputs/q07.jar \
  --watchlist .studio-data/runtime/references/norm_watchlist.db \
  --seed-forms .studio-data/runtime/references/method_forms.json \
  --emit-dir /tmp/demo_q07

# 2. Cảnh 4b — Ví dụ 2: đặt cặp Debian trước vá (q27) và sau vá (q28) cạnh nhau
.studio-venv/bin/python -m sbom_recovery.cli hunt pilot/work/heldout/inputs/q27.jar \
  --watchlist .studio-data/runtime/references/norm_watchlist.db \
  --seed-forms .studio-data/runtime/references/method_forms.json

.studio-venv/bin/python -m sbom_recovery.cli hunt pilot/work/heldout/inputs/q28.jar \
  --watchlist .studio-data/runtime/references/norm_watchlist.db \
  --seed-forms .studio-data/runtime/references/method_forms.json

# 3. Cảnh 4c — xác minh một CVE cụ thể (chạy offline) và xem 7 tệp đầu ra
.studio-venv/bin/python -m sbom_recovery.cli verify pilot/work/heldout/inputs/q28.jar \
  --cve com.fasterxml.jackson.core:jackson-databind:2.12.1:CVE-2022-42003 \
  --seed-forms .studio-data/runtime/references/method_forms.json \
  --offline --emit-dir /tmp/demo_v28 && ls /tmp/demo_v28

# 4. Dọn thư mục tạm sau khi quay xong
rm -rf /tmp/demo_q07 /tmp/demo_v28
```

---

## D. Lưu ý để tránh nói nhầm khi quay

- Ví dụ 1 (`q07.jar` trên Studio): chỉ **17 trên 66 cảnh báo** được khẳng định ở mức hàm; 49 cảnh báo còn lại cần xem lại. Không nói "xác minh được cả 66".
- Phiên bản `4.1.100.Final` do JAR tự ghi trong `META-INF/DEPENDENCIES`, tệp mà các scanner không đọc. Bytecode chứng minh Netty có mặt. Không nói "đoán ra phiên bản chỉ nhờ bytecode".
- Studio và dòng lệnh cho số khác nhau trên `q07.jar` vì dùng hai kho khác nhau: Studio dùng kho lớn 4.985 JAR (23 thư viện, `215/218` lớp cho `netty-codec-http2`), lệnh `hunt` trong kịch bản dùng kho nhỏ 183 bản tham chiếu (1 thư viện, `216/219` lớp).
- Số cảnh báo phụ thuộc dữ liệu lỗ hổng trên máy (số trong kịch bản đo ngày 22/12/2026). Nếu cập nhật dữ liệu scanner thì chạy lại và sửa số trong lời thoại.
- Ví dụ 2 là file JAR **đã lấy ra khỏi gói Debian**. Không nói "scanner sai trên Debian": khi còn đủ dữ liệu `dpkg`, Trivy và Grype đúng 34/34 cặp.
- Không nói "chính xác hơn Jaralyzer", "nhanh hơn hàng trăm lần", "đã đóng băng mã nguồn trước khi chạy" (chỉ đúng với kiểm thử chính trên 102 CVE, commit `2c49b09`) hay "kiểm toán độc lập".
- Danh sách 7 tệp của lệnh `verify`: `bom.cdx.json`, `bom.vex.cdx.json`, `bom.openvex.json`, `osv-scanner.toml`, `results.sarif`, `proof-report.json`, `proof-trace.json`.
- Bộ kiểm thử tự động hiện có **158 test**, đều chạy qua (`.studio-venv/bin/python -m unittest discover -s studio/tests`).
