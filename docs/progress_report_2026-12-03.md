# Báo cáo tiến độ đề tài — 03/12/2026

**Đề tài:** Tìm thư viện bị ẩn trong file Java (JAR) và kiểm tra lỗ hổng CVE còn tồn tại hay đã được vá.

---

## 1. Đề tài này giải quyết vấn đề gì? (Hiểu nhanh qua 2 ví dụ thật)

Khi phát triển phần mềm Java, người ta thường dùng các công cụ quét tự động (như **Syft**, **OSV-Scanner**, **Trivy**, **Grype**) để lập danh sách thư viện đang dùng (**SBOM**) rồi đối chiếu xem có lỗ hổng bảo mật (**CVE**) nào không.

Cách làm truyền thống chỉ đọc **thông tin khai báo** (tên file, `pom.properties`, `MANIFEST.MF`). Nhiều nghiên cứu gần đây cho thấy SBOM Java ngoài thực tế thường xuyên bị thiếu thành phần phụ thuộc (trung bình 6,18 thư viện bị thiếu mỗi SBOM [3], hơn 34% dự án có phụ thuộc ngầm [4], và gần 50% dự án Maven phổ biến có thư viện lỗ hổng bị đóng gói ẩn [1]). Cụ thể, cách làm truyền thống gặp **2 lỗi rất nghiêm trọng**:

1. **Ví dụ 1 — Bỏ sót thư viện bị giấu (*báo thiếu / bỏ lọt lỗ hổng*):**
   Gói `flink-shaded-netty` của Apache Flink đóng gói gộp thư viện `netty-codec-http2` (bản `4.1.100.Final` đang có lỗi `CVE-2025-55163`) vào bên trong nó và đổi tên thư mục gói (package) để tránh xung đột. Vì không còn file khai báo riêng của Netty, công cụ quét truyền thống (Syft) **không thấy Netty đâu cả** và báo "an toàn" — bỏ lọt hoàn toàn lỗ hổng.
2. **Ví dụ 2 — Bị đánh lừa bởi số phiên bản (*báo nhầm*):**
   Hệ điều hành Debian lấy thư viện `jackson-databind` bản `2.12.1` (bản gốc có lỗi `CVE-2022-42003`), tự ghép bản vá bảo mật vào (*backport*), nhưng **vẫn giữ nguyên số phiên bản là `2.12.1`** trong file JAR. Công cụ quét thấy số `2.12.1` liền báo "dính lỗi" dù thực tế mã bên trong đã được vá xong.

### Vì vậy, đề tài giải 2 bài toán nối tiếp nhau

- **Bài toán 1 — Tìm thư viện bị ẩn (*Bên trong file JAR có những thư viện nào?*):** Đọc trực tiếp mã đã biên dịch (*bytecode* trong các file `.class`) để phát hiện thư viện bên thứ ba ngay cả khi nó bị gộp chung, đổi tên package, cắt bớt class hoặc biên dịch lại; khi không phân biệt duy nhất được một phiên bản thì giữ nguyên tập phiên bản ứng viên (tương tự ý tưởng phiên bản thích ứng trong [11]).
- **Bài toán 2 — Kiểm tra mã thực tế (*Lỗ hổng còn thật hay đã được vá?*):** Với mỗi CVE liên quan đến thư viện vừa tìm thấy, kiểm tra thẳng các hàm (*method*) liên quan đến bản vá [7, 8, 9] để kết luận 1 trong 3 trạng thái: **còn lỗi**, **đã vá / không bị ảnh hưởng**, hoặc **chưa đủ bằng chứng** (chuyển người dùng tự kiểm tra thay vì đoán bừa).

> **Hai bài toán liên quan thế nào?**
> - **Bài toán 1 mở đường cho bài toán 2:** Phải tìm ra được thư viện bị ẩn (như Netty trong Flink) thì mới biết có CVE nào cần kiểm tra.
> - **Bài toán 2 kiểm chứng lại bài toán 1:** Biết phiên bản gốc (như Jackson `2.12.1` của Debian) là chưa đủ vì *số phiên bản ≠ trạng thái vá*. Phải kiểm tra mã thực tế mới hết báo nhầm và bỏ sót.

---

## 2. Quá trình nghiên cứu từ đầu đến nay (3 chặng chính)

Mỗi chặng xuất phát từ một câu hỏi thực tế, làm thí nghiệm để kiểm chứng, thấy nút thắt ở đâu thì thiết kế chặng tiếp theo để gỡ đúng nút thắt đó.

### Chặng 1 — Thử nghiệm ban đầu: Công cụ sẵn có hỏng ở đâu?
- **Việc đã làm:**
  - Đọc mã nguồn và chạy thử **Unshade** [1] (công cụ mới năm 2026 dùng hash bytecode để tìm thư viện bị ẩn) trên **135 biến thể** tự tạo từ 5 thư viện Java phổ biến (gồm gộp JAR, đổi package, cắt bớt class, biên dịch lại bằng `javac`/`ECJ`, nén/rối mã bằng ProGuard, và giả lập vá backport). Danh sách commit sửa lỗi được trích tự động từ các nguồn công khai như **SAP Project KB** [12] và **Vul4J** [13] để tránh thiên lệch chọn tay.
  - Khảo sát thực tế **523 thư viện Java phổ biến** trên Maven Central xem có bị làm rối mã (*obfuscate*) hay không.
  - Thử mở rộng kho thư viện tham chiếu từ **20 JAR lên 855 JAR**, thử thêm **270 thư viện nhiễu** và thử kiểm tra CVE ở mức từng hàm (*method*).
- **Kết quả rút ra:**
  1. **Unshade [1] quá khắt khe:** Nó yêu cầu khớp đủ **100% file `.class`** và khớp từng byte thô. Chỉ cần thiếu 1 class, biên dịch lại khác bản JDK, hay vá 1 hàm là Unshade trượt sạch (trên tập 107 biến thể không tranh chấp chỉ bắt được **11%** lỗ hổng).
  2. **Không cần học sâu (deep learning) ngay từ đầu:** Chỉ cần hạ điều kiện sang **khớp từng phần** (chỉ cần thấy một tỉ lệ class khớp) kết hợp chuẩn hóa bytecode (như ý tưởng của **jNorm** [5]) là đã giải quyết được phần lớn các ca cắt bớt class và biên dịch lại.
  3. **Làm rối mã (obfuscation) rất hiếm ở thư viện Java:** Trong 523 thư viện Java phổ biến trên Maven Central, có **0/523** bị làm rối tên (làm rối mã chủ yếu nằm ở SDK Android thương mại — vốn là bài toán của nhóm công cụ Android như **LibScout** [14], **LibID** [15], **ATVHunter** [16]). Nên trọng tâm đúng của Java JAR là **thư viện bị gộp/đổi package và lệch phiên bản/bản vá**, không phải chống rối mã.
  4. **Phát hiện 2 lỗi quan trọng khi kho tham chiếu lớn lên:**
     - *Lỗi gói bọc che thư viện gốc:* Một số gói (như `servicemix`, `jcasbin`) đóng gói lại y nguyên thư viện gốc bên trong. Nếu chỉ đếm số class khớp, công cụ dễ nhận nhầm sang gói bọc, thậm chí gắn nhầm CVE của thư viện khác nằm cùng trong gói bọc đó (**29 cảnh báo giả** ở thí nghiệm mẫu âm).
     - *Kiểm tra ở mức hàm (method) giải quyết triệt để:* So sánh trực tiếp bytecode của các hàm bị bản vá chỉnh sửa giúp giảm toàn bộ **29 → 0 cảnh báo giả**, đồng thời phát hiện cả trường hợp hiếm gặp là **ProGuard xóa nhầm hàm vá `readObject`** khiến bản "đã vá" bị lỗi trở lại (**3/3 ca**).
- **Nút thắt cuối Chặng 1:** Công cụ chuẩn hóa bytecode cũ (**jNorm** [5]) phải chạy qua **Docker/JVM**, rất chậm (~45 giây/JAR) và hay lỗi không ổn định; còn kiểm chứng trên 30 JAR thật đầu tiên vẫn ở quy mô nhỏ và mới chỉ đánh giá bằng script nội bộ, chưa chạy qua các công cụ quét thật ngoài đời.

---

### Chặng 2 — Nâng cấp lên phiên bản v3: Thuần Python, không cần Docker, chạy qua scanner thật
Để tháo toàn bộ nút thắt của Chặng 1, hệ thống được viết lại lõi hoàn toàn bằng **Python thuần** (`sbom_recovery` v3):

1. **Bỏ hoàn toàn Docker và Java (nhanh hơn ~100 lần):** Tự viết bộ đọc file `.class` bằng Python, tự chuẩn hóa các khác biệt do biên dịch (như đổi tên package, khác phiên bản Java, khác kiểu nối chuỗi `StringBuilder` của Java 8 với `StringConcatFactory` của Java 9+). Kho tham chiếu lưu gọn vào 1 file **SQLite** (~8,7 MB), nạp chỉ mất **~0,45 giây**.
2. **Chống gói bọc che thư viện gốc:** Thay vì để 1 gói bọc "ăn hết" mọi class khớp, hệ thống chấm điểm độc lập cho từng thư viện gốc và đối chiếu tên package với tên thư viện. Nhờ đó không bị mất dấu thư viện gốc (trên tập 30 JAR thật, cứu thêm được **8/20** thư viện bị gói bọc che khuất).
3. **Kiểm tra xem hàm lỗi có bị chương trình gọi tới không (*Reachability*):** Tương tự hướng phân tích dựa trên mức sử dụng mã của **Eclipse Steady** [7] và **Jaralyzer** [6], hệ thống đọc đồ thị gọi hàm ngay trong bytecode để biết lỗ hổng ở mức độ nào (có đường gọi trực tiếp từ `main`, lộ qua API thư viện, hay không có đường gọi tĩnh tới).
4. **Tự động hóa cho CVE mới (*On-Demand*):** Thay vì phải nhập tay danh sách hàm lỗi cho từng CVE, hệ thống có thể tự động: tra lỗ hổng trong OSV → tải bản vá (`.patch`) trên GitHub/GitLab → xem bản vá sửa hàm nào → tải 2 bản JAR ngay trước/sau vá trên Maven Central → tự tạo chữ ký so khớp và lưu vào SQLite cho lần sau.
5. **Nói cùng "ngôn ngữ" với các công cụ quét ngoài đời:** Nghiên cứu gần đây của Rasheed et al. [2] chỉ ra rằng các công cụ quét phổ biến đều bỏ qua trường `pedigree` của CycloneDX và xử lý VEX không nhất quán. Thử nghiệm thực tế của đề tài cũng xác nhận cả **OSV-Scanner**, **Trivy** và **Grype** đều **bỏ qua** thông tin bản vá ghi bên trong file SBOM (`pedigree`). Do đó hệ thống tự xuất kèm đúng các file miễn trừ (**VEX**) mà từng công cụ đọc được (CycloneDX VEX cho Trivy, OpenVEX cho Grype, `osv-scanner.toml` cho OSV-Scanner) cộng thêm **SARIF 2.1.0** cho GitHub Code Scanning.

---

### Chặng 3 — Kiểm chứng chặt chẽ & Đóng gói sản phẩm hoàn chỉnh
- **Mở rộng dữ liệu thật lên 79 JAR** (bảo đảm **0 file trùng** giữa tập kiểm thử và kho tham chiếu) và đánh giá theo quy tắc chặt: nếu thư viện lỗi bị thiếu trong SBOM khiến scanner im lặng thì **tính thẳng là bỏ sót**, không được che giấu.
- **Thử nghiệm tự động hóa trên 120 CVE Maven thật** chọn ngẫu nhiên trên 111 thư viện (0 cấu hình tay).
- **Hoàn thiện 2 cách sử dụng thực tế:**
  - **SBOM Studio v3:** Ứng dụng web chạy cục bộ (`http://127.0.0.1:8765`), nạp file JAR/WAR, chọn chạy offline với OSV-Scanner / Trivy / Grype, xem bằng chứng, duyệt ứng viên, tải báo cáo CycloneDX/VEX/SARIF, và xem trực tiếp 4 bộ thí nghiệm trong mục **Research Lab**.
  - **Công cụ dòng lệnh `sbom-proof`:** Chạy trực tiếp trên terminal hoặc gắn vào GitHub Actions (`sbom-proof hunt` để săn thư viện ẩn, `sbom-proof verify` để xác minh CVE).
  - Có **33 bài kiểm thử tự động** (`unittest`) đều chạy **PASS**.

---

## 3. Hệ thống hiện tại hoạt động như thế nào? (4 bước ngắn gọn)

```text
File JAR/WAR đầu vào (kể cả JAR lồng trong Spring Boot)
   │
   ▼  Bước 1: Giải mã & chuẩn hóa bytecode (Python thuần, 0 Docker)
      → Đọc mọi file .class, bỏ khác biệt do đổi tên package & khác phiên bản JDK
   │
   ▼  Bước 2: Săn thư viện ẩn (khớp với kho SQLite ~0,45 giây)
      → Tìm ra thư viện gốc dù bị gộp / đổi tên package, chống gói bọc che khuất
   │
   ▼  Bước 3: Xác minh từng CVE ở mức hàm (method) + kiểm tra đường gọi (Reachability)
      → Đối chiếu bytecode hàm bị sửa trong bản vá: Kết luận Còn lỗi / Đã vá / Cần rà soát
   │
   ▼  Bước 4: Xuất SBOM + file VEX + SARIF cho scanner công nghiệp
      → CycloneDX 1.6 + VEX (Trivy/Grype/OSV-Scanner) + SARIF 2.1.0 (GitHub)
```

**Minh họa chạy thật bằng 2 ví dụ ở Mục 1:**
- Nạp `q07.jar` (`flink-shaded-netty`): Hệ thống nạp SQLite trong **0,45 giây** → phát hiện `io.netty:netty-codec-http2` bản `4.1.100.Final` đang bị giấu (`277/278` class khớp, đánh dấu **HIDDEN**) → xác nhận `CVE-2025-55163 = còn lỗi`.
- Nạp cặp Debian `q27.jar` (trước vá) và `q28.jar` (đã vá backport): Cả hai đều ghi `jackson-databind 2.12.1`, nhưng hệ thống kiểm tra mức hàm và kết luận chính xác `q27.jar = còn lỗi`, `q28.jar = đã vá (không bị ảnh hưởng)` và tự sinh file VEX để scanner không báo nhầm.

---

## 4. Các con số kết quả chính cần nhớ

| Thí nghiệm | Mục đích kiểm tra | Kết quả của công cụ cũ / đối chứng | Kết quả của hệ thống (v3) | Ý nghĩa thực tế |
|---|---|---|---|---|
| **1. So với Unshade [1]** *(107 biến thể)* | Độ bền khi đổi build, cắt class, biên dịch lại | Unshade [1]: **F1 0,20** *(chỉ đúng 1,00 trên ca đóng gói nguyên vẹn)*; jNorm [5] (Docker): **F1 0,84** | Lõi Python (0 Docker): **F1 0,86**; ghép kiểm tra hàm: **F1 0,99** *(binary)* / **0,96** *(source)* | Không cần Docker, nhanh ~100×, chính xác hơn rõ rệt. |
| **2. Kiểm chứng 30 JAR thật** *(held-out)* | Tìm thư viện ẩn & chạy thật qua OSV / Trivy / Grype | Syft: tìm **5/20** thư viện, bỏ lọt 7 lỗi (**F1 0,50**) | Tìm đủ **20/20** thư viện; cả 3 scanner đạt **11 đúng / 0 báo nhầm / 0 bỏ sót (F1 1,00)** | Rút 16 bản đúng khỏi kho tham chiếu thì OSV & Grype vẫn đạt **F1 1,00**. |
| **3. Mở rộng 79 JAR thật** *(0 file trùng kho)* | Kiểm tra trên quy mô lớn hơn (gồm 35 JAR hoàn toàn mới & 5 cặp Debian backport) | Syft: tìm **24/52** thư viện, bỏ lọt 18 lỗi (**F1 0,62**; riêng 35 JAR mới: **F1 0,55**) | Tìm đủ **52/52** thư viện, đúng **5/5 cặp Debian backport**; OSV & Grype đạt **37 đúng / 0 báo nhầm / 0 bỏ sót (F1 1,00)** *(Trivy: 34/37 do lỗi cờ `--vex` của Trivy)* | Xuất kèm file VEX xóa sạch **6 → 0 báo nhầm** backport trên mọi scanner (khớp nhận định [2]). |
| **4. Tự động hóa 120 CVE thật** *(111 thư viện, 0 cấu hình tay)* | Xem quy trình tự tải patch có mở rộng được không | *(Trước đây phải cấu hình tay từng CVE)* | Tự tạo chữ ký thành công **43/120 (35,8%)**; thử trên các phiên bản cũ/mới **chưa từng thấy**: **Recall 1,00** (40/40, 0 bỏ sót), **Precision 0,91** (35/39) | Chứng minh có thể tự động mở rộng cho nhiều thư viện Maven ngoài tập mẫu. |

---

## 5. Hạn chế còn tồn tại và việc sẽ làm tiếp

### 4 hạn chế nhìn thấy rõ
1. **Nhận diện tên gói bên ngoài còn thấp** (đúng **25/69** JAR trên tập 79 JAR thật): nhiều JAR trên Maven Central không giữ file `pom.properties` của gói ngoài, và hệ thống chủ động không đoán bừa để tránh bịa sai thông tin.
2. **Vẫn còn nhận dư một số thư viện phụ** trên fat JAR rất lớn (còn **22** thành phần dư nằm rải rác ở 12/79 JAR, ví dụ trong `tika-app`).
3. **Tỉ lệ tự động hóa On-Demand mới đạt 35,8%:** gặp khó khi bản vá chỉ sửa file cấu hình/XML (không sửa hàm Java), khi phiên bản không có file JAR chuẩn trên Maven Central, hoặc khi một dự án duy trì nhiều nhánh phiên bản song song (gây ra 4 ca báo nhầm ở thí nghiệm 120 CVE).
4. **Phạm vi đối chứng & kỹ thuật:** Chưa so trực tiếp với các công cụ học thuật chuyên kiểm tra bản vá Java (**BScout** [8], **PPT4J** [9], **PScan** [10]) hay **Jaralyzer** [6]; chưa chạy thử nghiệm khai thác thật (PoV trong **Vul4J** [13]) cho 3 ca ProGuard xóa hàm vá; và chưa xử lý trường hợp bị làm rối đổi toàn bộ tên hàm/class nặng (hướng giải quyết của [10, 14, 15, 16]).

### 3 việc làm tiếp
1. **Mở rộng tập dữ liệu thật:** Khai thác danh sách bản vá của Debian (Debian Security Tracker/DSA) và thêm các file Spring Boot / shaded JAR lên quy mô lớn hơn (≥ 200–300 JAR) để kiểm định chắc hơn.
2. **Cải thiện độ chính xác còn thiếu:** Hỗ trợ nhiều nhánh phiên bản song song trong bộ tự động On-Demand và lọc bớt các thành phần dư trên fat JAR cỡ lớn.
3. **Bổ sung đối chứng học thuật & hoàn thiện báo cáo:** So sánh thêm với một công cụ kiểm tra bản vá Java ([8, 9]) hoặc kiểm chứng PoV từ **Vul4J** [13], rồi chốt bản thảo cuối.

---

## 6. Bảng theo dõi tiến độ theo đầu ra cụ thể

| Hạng mục | Trạng thái | Minh chứng cụ thể | Việc còn lại |
|---|---|---|---|
| Khảo sát related work | **Hoàn thành** | Bảng so sánh 16 bài báo ([`docs/related_papers.xlsx`](related_papers.xlsx)) | Đọc sâu thêm phần đối chứng PPT4J / PScan |
| Xác định research gap | **Hoàn thành** | Kiểm chứng thực nghiệm Unshade [1], jNorm [5] và Scanner Consumption Gap [2] | Chốt định vị đóng góp cuối cho luận văn |
| Xây dựng dataset | **Hoàn thành (vòng 1–2)** | 135 biến thể pilot + 30 JAR held-out + 79 JAR `real` + 120 CVE On-Demand | Mở rộng Debian DSA & Spring Boot lên ≥ 200–300 JAR |
| Thuật toán nhận dạng | **Hoàn thành (v3)** | Lõi Python thuần (`bytecode.py`, `matcher.py`, `outer_identity.py`) + SQLite (~450ms) | Giảm thành phần dư trên fat JAR cỡ lớn |
| Xác minh CVE | **Hoàn thành (v3)** | `method_evidence.py`, `reachability.py`, `ondemand.py`, `emitter.py` + 33 test PASS | Hỗ trợ nhiều nhánh song song trong On-Demand |
| Đánh giá phương pháp | **Hoàn thành (v3)** | 4 báo cáo: Ablation 2×2, Held-out 30 JAR, Real 79 JAR (OSV/Trivy/Grype), 120 CVE | Bổ sung baseline *patch-presence* Java hoặc PoV Vul4J |
| Ứng dụng & Công cụ | **Hoàn thành (v3)** | Web **SBOM Studio v3** (có Research Lab) + CLI **`sbom-proof`** + SARIF | Đóng gói bản phát hành & video demo dự phòng |
| Báo cáo & Slide | **Đang hoàn thiện** | Báo cáo tiến độ, 10 slide ([`progress_slides_2026-12-03.pptx`](progress_slides_2026-12-03.pptx)), tài liệu phản biện ([`defense_prep_2026-12-03.md`](defense_prep_2026-12-03.md)) | Hoàn thiện bản thảo luận văn theo góp ý giảng viên |

---

## Phụ lục — Chi tiết số liệu & đường dẫn tra cứu trong repo

- **Bảng Excel tổng hợp 16 bài báo liên quan:** [`docs/related_papers.xlsx`](related_papers.xlsx)
- **Báo cáo thí nghiệm chi tiết trong repo:**
  - Pilot ban đầu (135 biến thể, khảo sát 523 JAR obfuscation, Exp 1–3): [`docs/pilot_report.md`](pilot_report.md)
  - Ablation 2×2 công bằng với Unshade (107 biến thể, 2 ground truth `binary` & `source`): [`pilot/results/ablation_unshade.md`](../pilot/results/ablation_unshade.md)
  - Đánh giá End-to-End tập `heldout` (30 JAR + rút 16 bản upstream): [`docs/e2e_heldout_report.md`](e2e_heldout_report.md)
  - Đánh giá End-to-End tập `real` (79 JAR, tách 3 split độc lập `real_new=35`, `synthetic_shade=14`, `heldout_overlap=30`, đo Scanner Consumption Gap `pedigree` vs `VEX`): [`docs/e2e_real_report.md`](e2e_real_report.md)
  - Tự động hóa On-Demand trên 120 CVE Maven thật: [`docs/ondemand_scale_report.md`](ondemand_scale_report.md)
  - Phân tích hạn chế & định hướng: [`docs/limitations_and_next_directions.md`](limitations_and_next_directions.md)
- **Mã nguồn & Sản phẩm:**
  - Lõi phân tích v3 (8 module thuần Python: `bytecode`, `matcher`, `outer_identity`, `method_evidence`, `reachability`, `ondemand`, `emitter`, `cli`): [`README.md`](../README.md)
  - Ứng dụng web SBOM Studio v3 (FastAPI + SQLite + Multi-Scanner OSV 2.7.1 / Trivy 0.76.2 / Grype 0.122.1 + Research Lab): [`studio/README.md`](../studio/README.md)
  - Tái lập toàn bộ 33 kiểm thử: `.studio-venv/bin/python -m unittest discover -s studio/tests -v`

---

## Tài liệu tham khảo

Bảng tổng hợp, phân nhóm và so sánh chi tiết 16 bài báo liên quan được lưu tại [`docs/related_papers.xlsx`](related_papers.xlsx).

1. **[1] Unshade:** Stefan Schott, Wolfram Fischer, Serena Elisa Ponta, Eric Bodden. *Uncovering Hidden Inclusions of Vulnerable Dependencies in Real-World Java Projects*. arXiv preprint, 2026. Link: https://arxiv.org/abs/2601.23020
2. **[2] Hidden Dependencies & Component Variants:** Shawn Rasheed, Max McPhee, Lisa Patterson, Stephen MacDonell, Jens Dietrich. *Hidden Dependencies and Component Variants in SBOM-Based Software Composition Analysis*. arXiv preprint, 2026. Link: https://arxiv.org/abs/2604.21278
3. **[3] JBomAudit:** Yue Xiao, Dhilung Kirat, Douglas Lee Schales, Jiyong Jang, Luyi Xing, Xiaojing Liao. *JBomAudit: Assessing the Landscape, Compliance, and Security Implications of Java SBOMs*. NDSS, 2025. Link: https://www.ndss-symposium.org/wp-content/uploads/2025-322-paper.pdf
4. **[4] Implicit, Yet Impactful:** Lyuye Zhang, Chengwei Liu, Fangyuan Zhang, Yiran Zhang, Yuan Zhou, Yang Liu. *Implicit, Yet Impactful: Understanding Hidden Dependencies in Java Projects*. arXiv preprint, 2026. Link: https://arxiv.org/abs/2608.16262
5. **[5] jNorm:** Stefan Schott, Serena Elisa Ponta, Wolfram Fischer, Jonas Klauke, Eric Bodden. *Java Bytecode Normalization for Code Similarity Analysis*. ECOOP 2024 (LIPIcs Vol. 313). Link: https://doi.org/10.4230/LIPIcs.ECOOP.2024.37
6. **[6] Jaralyzer:** Stefan Schott, Serena Elisa Ponta, Wolfram Fischer, Jonas Klauke, Eric Bodden. *Bytecode-centric Detection of Known-to-be-vulnerable Dependencies in Java Projects*. ICSE, 2026. Link: https://doi.org/10.1145/3744916.3773151
7. **[7] Eclipse Steady:** Serena Elisa Ponta, Henrik Plate, Antonino Sabetta. *Detection, Assessment and Mitigation of Vulnerabilities in Open Source Dependencies*. Empirical Software Engineering (EMSE), 2020. Link: https://doi.org/10.1007/s10664-020-09830-x
8. **[8] BScout:** Jiarun Dai, Yuan Zhang, Zheyue Jiang, Yingtian Zhou, Junyan Chen, Xinyu Xing, Xiaohan Zhang, Xin Tan, Min Yang, Zhemin Yang. *BScout: Direct Whole Patch Presence Test for Java Executables*. USENIX Security, 2020. Link: https://www.usenix.org/conference/usenixsecurity20/presentation/dai
9. **[9] PPT4J:** Zhiyuan Pan, Xing Hu, Xin Xia, Xian Zhan, David Lo, Xiaohu Yang. *Ppt4J: Patch Presence Test for Java Binaries*. ICSE, 2024. Link: https://arxiv.org/abs/2312.11013
10. **[10] PScan:** Lige Zhan, Jiang Ming, Chenke Luo, Letian Sha, Guojun Peng, Jianming Fu. *Beyond Fuzzy Matching: Constraint-Guided Patch Presence Testing for Obfuscated Java Binaries*. ICSE, 2026. Link: https://conf.researchr.org/details/icse-2026/icse-2026-research-track/274/Beyond-Fuzzy-Matching-Constraint-Guided-Patch-Presence-Testing-for-Obfuscated-Java-B
11. **[11] TIVER:** Youngjae Choi, Seunghoon Woo. *TIVER: Identifying Adaptive Versions of C/C++ Third-Party Open-Source Components Using a Code Clustering Technique*. ICSE, 2025. Link: https://doi.org/10.1109/ICSE55347.2025.00188
12. **[12] SAP Project KB:** Serena Elisa Ponta, Henrik Plate, Antonino Sabetta, Michele Bezzi, Cédric Dangremont. *A Manually-Curated Dataset of Fixes to Vulnerabilities of Open-Source Software*. MSR, 2019. Link: https://doi.org/10.1109/MSR.2019.00064
13. **[13] Vul4J:** Quang-Cuong Bui, Riccardo Scandariato, Nicolás E. Díaz Ferreyra. *Vul4J: A Dataset of Reproducible Java Vulnerabilities Geared Towards the Study of Program Repair Techniques*. MSR, 2022. Link: https://doi.org/10.1145/3524842.3528482
14. **[14] LibScout:** Michael Backes, Sven Bugiel, Erik Derr, Christian Hammer. *Reliable Third-Party Library Detection in Android and its Security Applications*. ACM CCS, 2016. Link: https://doi.org/10.1145/2976749.2978333
15. **[15] LibID:** Jiexin Zhang, Alastair R. Beresford, Stephan A. Kollmann. *LibID: Reliable Identification of Obfuscated Third-Party Android Libraries*. ACM ISSTA, 2019. Link: https://doi.org/10.1145/3293882.3330563
16. **[16] ATVHunter:** Xian Zhan, Lingling Fan, Sen Chen, Feng Wu, Tianming Liu, Xiapu Luo, Yang Liu. *ATVHunter: Reliable Version Detection of Third-Party Libraries for Vulnerability Identification in Android Applications*. ICSE, 2021. Link: https://doi.org/10.1109/ICSE43902.2021.00150
