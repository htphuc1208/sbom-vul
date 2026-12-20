# Tổng quan Dự án: Khôi phục SBOM từ Java Bytecode và Xác minh Lỗ hổng CVE

- **Sinh viên thực hiện:** Hoàng Tấn Phúc (MSSV: 20235189)
- **Giảng viên hướng dẫn:** TS. Vũ Thị Hương Giang
- **Trạng thái hiện tại:** Hoàn thiện bản chạy thử nghiệm và khảo sát thực địa sau bảo vệ Project 3 (IT3940)
- **Mục đích tài liệu:** Tóm tắt ngắn gọn, dễ theo dõi toàn bộ dự án, kết quả đã kiểm chứng, các điểm còn yếu và những hướng mở để xin ý kiến cô định hướng cho giai đoạn tiếp theo.

---

## 1. Tóm tắt nhanh trong 1 phút

Các công cụ quét bảo mật Java phổ biến hiện nay (Syft, OSV-Scanner, Trivy, Grype) nhận diện thư viện chủ yếu bằng cách đọc tệp khai báo metadata trong file JAR. Cách làm này dẫn tới hai lỗi phổ biến ngoài thực tế: **bỏ sót lỗ hổng** khi thư viện bị đóng gói gộp và đổi tên gói, và **báo nhầm** khi bản vá được ghép ngược vào phiên bản cũ (backport) mà không đổi số phiên bản.

Dự án xây dựng một công cụ thuần Python (không cần cài Docker hay JDK) đọc trực tiếp **bytecode Java** (các tệp `.class`) để giải nối tiếp hai việc:

1. **Khôi phục thư viện bị ẩn** trong JAR, WAR hoặc ảnh Docker, kể cả khi bị xóa metadata, đổi tên package hoặc cắt bớt lớp.
2. **Xác minh lỗ hổng CVE ở mức từng hàm**, rồi xuất SBOM chuẩn CycloneDX 1.6 đi kèm tệp miễn trừ VEX đúng định dạng để OSV-Scanner, Trivy và Grype đọc trực tiếp.

Hệ thống hiện chạy hoàn chỉnh ở cả dòng lệnh (`sbom-proof`) lẫn giao diện web cục bộ (**SBOM Studio**). Các kết quả đã được kiểm chứng trên tập kiểm thử mù, đối đầu trực tiếp trên bộ chuẩn Vul4J, và khảo sát thực địa trên 246 uber-JAR, 34 cặp gói Debian và 21 ảnh Docker Java chính thức.

---

## 2. Bài toán thực tế (Hiểu nhanh qua 2 ví dụ thật)

Khi kiểm tra an ninh cho một ứng dụng Java, quy trình thông thường gồm hai bước: tạo danh sách thành phần phần mềm (**SBOM**) bằng cách đọc metadata (`pom.properties`, `MANIFEST.MF`), sau đó tra tên và số phiên bản thư viện trong cơ sở dữ liệu lỗ hổng (như OSV, NVD).

Quy trình này hỏng ở hai tình huống rất hay gặp:

1. **Bỏ lọt lỗ hổng vì thư viện bị ẩn (False Negative):**
   Nhiều gói phân phối lớn dùng kỹ thuật đóng gói gộp (*shaded / fat JAR*), chép toàn bộ mã của thư viện bên thứ ba vào chung một file JAR và đổi tên thư mục gói (*relocation*) để tránh đụng tên. Ví dụ, gói `flink-shaded-netty` nhúng `netty-codec-http2` bản `4.1.100.Final` (dính `CVE-2025-55163`) nhưng đổi package sang `org/apache/flink/shaded/netty4/...` và xóa `pom.properties` của Netty. Khi quét tệp JAR này, Syft, OSV-Scanner, Trivy và Grype đều không nhìn thấy Netty và báo 0 lỗ hổng.
2. **Báo nhầm vì số phiên bản khác với trạng thái vá (False Positive):**
   Các bản phân phối Linux như Debian thường tự vá lỗi bảo mật ngược vào phiên bản thư viện cũ (*backport*) để giữ ổn định API, nhưng vẫn giữ nguyên số phiên bản cũ trong metadata. Ví dụ, hai tệp `jackson-databind` của Debian trước vá (`q27.jar`) và sau vá (`q28.jar`) đều ghi `version=2.12.1`. Công cụ quét chỉ tra bảng phiên bản nên báo dính `CVE-2022-42003` trên cả hai tệp, dù bản sau vá đã an toàn.

### Giải thích nhanh 6 thuật ngữ dùng trong tài liệu

| Thuật ngữ | Nghĩa ngắn gọn |
|---|---|
| **SBOM** | Danh sách các thư viện và phiên bản nằm trong phần mềm (chuẩn dùng ở đây là CycloneDX 1.6). |
| **Bytecode (`.class`)** | Mã Java sau khi biên dịch nằm bên trong file JAR; máy ảo JVM chạy trực tiếp mã này. |
| **Shaded / Relocated** | Gộp mã thư viện con vào JAR chính và đổi tên package (ví dụ `io.netty` thành `org.apache.flink.shaded.netty4.io.netty`). |
| **Backport** | Ghép bản vá bảo mật vào bản cũ mà giữ nguyên số phiên bản cũ. |
| **VEX** | Tệp khai báo trạng thái từng lỗ hổng đi kèm SBOM, giúp công cụ quét tự tắt các cảnh báo giả đã được xác minh là đã vá. |
| **Reachability** | Phân tích xem ứng dụng có đường gọi hàm tới đoạn mã chứa lỗ hổng hay không. |

---

## 3. Cách hệ thống giải quyết (Luồng 4 bước)

Thay vì dừng ở nhận diện thư viện như nhiều công cụ trước, hệ thống tách bạch **danh tính thư viện** (Bước 2) khỏi **trạng thái vá thực tế** (Bước 3), rồi nối thẳng đầu ra vào các công cụ quét công nghiệp (Bước 4).

```text
Đầu vào: File JAR / WAR / Spring Boot JAR / Ảnh Docker (có thể có hoặc không có SBOM sẵn)
   │
   ▼  Bước 1: Giải mã và chuẩn hóa bytecode (thuần Python, không cần Docker/JDK)
      • Đọc toàn bộ .class (kể cả JAR lồng trong BOOT-INF/lib và các lớp ảnh Docker).
      • Xóa tiền tố package để dấu vân tay không đổi khi thư viện bị relocate.
      • Đồng nhất các khác biệt phổ biến giữa các phiên bản JDK (như cách nối chuỗi
        Java 8 vs Java 11+, biến cục bộ, cấu trúc rẽ nhánh và try-catch) nhưng giữ
        nguyên các lệnh liên quan đến bản vá bảo mật.
      • Tự kiểm tra xem tệp có bị làm rối đổi tên (obfuscate) hay không.
   │
   ▼  Bước 2: Săn thư viện ẩn trên kho SQLite
      • So khớp từng phần (ngưỡng tối thiểu 3 class và 10% độ phủ có trọng số) nên
        chịu được trường hợp JAR bị cắt bớt lớp không dùng (minimizeJar).
      • Tách sẵn "mã gốc" với "mã nhúng lại" trong kho tham chiếu (dựa trên cây phụ
        thuộc POM, quy tắc đổi tên package và thời điểm phát hành) để gói bọc không
        che mất thư viện gốc bên trong.
      • Nếu nhiều phiên bản của cùng một thư viện hòa điểm, giữ đủ tập phiên bản ứng
        viên thay vì đoán đại một phiên bản.
   │
   ▼  Bước 3: Xác minh từng CVE ở mức hàm + Kiểm tra đường gọi (Reachability)
      • Từ bản tin OSV, tự động tìm commit vá lỗi, trích danh sách hàm Java bị sửa và
        tải cặp JAR ngay trước/sau vá trên Maven Central để tạo dấu vân tay hàm (hoặc
        lấy từ bộ nhớ đệm cục bộ).
      • Đối chiếu trực tiếp bytecode các hàm bị sửa trong tệp đầu vào (kết hợp kiểm tra
        trường hợp hàm bảo vệ như readObject bị công cụ nén xóa nhầm) để ra đúng 3 trạng thái:
          - Còn lỗi (affected)
          - Đã vá / không chứa mã lỗi (resolved_with_pedigree / not_affected)
          - Cần rà soát (in_triage) — từ chối đoán khi thiếu bằng chứng hoặc mã bị làm rối
      • Dựng đồ thị gọi hàm tĩnh để phân loại mức tiếp cận (có đường gọi trực tiếp,
        lộ qua API thư viện, qua Reflection, hay không có đường gọi tĩnh).
   │
   ▼  Bước 4: Xuất SBOM chuẩn và tệp VEX rời cho từng công cụ quét
      • Xuất CycloneDX 1.6 (bom.cdx.json) đã chèn đủ thư viện ẩn vừa khôi phục.
      • Vì thực nghiệm cho thấy OSV-Scanner, Trivy và Grype đều bỏ qua thông tin bản vá
        ghi bên trong trường pedigree của SBOM, hệ thống xuất kèm tệp VEX rời đúng chuẩn
        cho từng công cụ:
          - bom.vex.cdx.json (CycloneDX VEX cho Trivy)
          - bom.openvex.json (OpenVEX cho Grype)
          - osv-scanner.toml (cho OSV-Scanner, có chốt an toàn khi nhiều bản cùng tồn tại)
          - results.sarif (SARIF 2.1.0 cho GitHub Code Scanning)
```

### Điểm khác biệt chính so với các công trình hiện có

- **So với công cụ quét metadata (Syft, Trivy, Grype, OSV-Scanner):** nhìn thấy được thư viện bị gộp và đổi tên gói, đồng thời tự lọc cảnh báo giả do backport.
- **So với Unshade (2026):** Unshade đòi hỏi khớp đủ 100% lớp theo byte thô và mặc định chỉ nạp phiên bản lỗi nên trượt khi JAR bị cắt lớp, biên dịch lại hay ghép bản vá. Hệ thống của em nạp cả bản lỗi lẫn bản sạch, khớp từng phần theo bytecode chuẩn hóa và có thêm bước xác minh mức hàm.
- **So với jNorm (ECOOP 2024), PPT4J (ICSE 2024) và Jaralyzer (ICSE 2026):** các công cụ này cần máy ảo Java, SootUp hoặc bảng số dòng gỡ lỗi (`LineNumberTable`) và không xuất SBOM/VEX cho quy trình quét thực tế. Lõi của em chạy thuần Python, không phụ thuộc thông tin debug, nhanh hơn hàng chục đến hàng trăm lần và khép kín đến đầu ra SBOM/VEX.

---

## 4. Sản phẩm hiện có gì chạy thật được?

Toàn bộ mã nguồn lõi (`sbom_recovery/`) và bộ kiểm thử tự động đã chạy ổn định và có thể dùng theo hai cách:

1. **Giao diện web cục bộ: SBOM Studio (`http://127.0.0.1:8765`):**
   - Nạp file JAR/WAR (có thể kèm hoặc không kèm SBOM), xem thẳng cấu trúc cây bên trong JAR (đếm `pom.properties`, `.class`, nhánh bị đổi package) mà không cần giải nén tay.
   - Chạy so sánh **Trước và Sau khi khôi phục** đồng thời trên cả ba scanner cục bộ chạy offline (**OSV-Scanner, Trivy, Grype**), cho phép người dùng duyệt hoặc từ chối từng đề xuất và tải bộ tệp CycloneDX/VEX/SARIF.
   - Tích hợp mục **Research Lab** hiển thị các bộ số liệu thực nghiệm đã đóng băng.
2. **Công cụ dòng lệnh: `sbom-proof` (gắn được vào CI/CD và GitHub Actions):**
   - `sbom-proof hunt`: săn thư viện bị ẩn trong fat/shaded JAR bằng kho SQLite.
   - `sbom-proof verify`: xác minh lại các cảnh báo CVE từ OSV-Scanner, Trivy, Grype hoặc cho một CVE cụ thể, rồi xuất đủ 6 tệp đầu ra (`bom.cdx.json`, `bom.vex.cdx.json`, `bom.openvex.json`, `osv-scanner.toml`, `results.sarif`, `proof-report.json`).
   - `sbom-proof scan-image`: giải nén trực tiếp các lớp ảnh Docker/OCI (tuân thủ tệp xóa trắng whiteout), tìm thư viện ẩn và xác minh CVE trên toàn bộ ảnh.

---

## 5. Kết quả thực nghiệm chính đã kiểm chứng

Tất cả các phép đo dưới đây đều giữ nguyên tắc không trùng tệp giữa tập thử và kho tham chiếu. Nếu một thư viện lỗi vắng mặt trong SBOM khiến scanner im lặng thì tính thẳng là bỏ sót (Silent FN). Toàn bộ mã nguồn thuật toán được đóng băng trước khi chạy các tập kiểm thử mù và khảo sát thực địa.

| Mức kiểm chứng | Dữ liệu thử nghiệm | Kết quả chính của hệ thống | So sánh với đối chứng |
|---|---|---|---|
| **1. Thí nghiệm có kiểm soát** | 107 biến thể (4 CVE: rebundle, relocate, cắt lớp, biên dịch lại, backport, ProGuard) | Lõi Python thuần đạt **F1 = 0,86**; ghép kiểm tra mức hàm đạt **Precision 1,00 / Recall 0,97 (F1 = 0,99)**. | Unshade đạt F1 = 1,00 trong 12 ca thuộc phạm vi thiết kế, nhưng chỉ đạt **F1 = 0,20** trên cả 107 biến thể. Lõi Python bám sát jNorm (F1 = 0,84) nhưng nhanh hơn **56–65 lần** và tốn RAM ít hơn **~63 lần** (28 MB vs 1,8 GB). |
| **2. Chạy thật qua 3 scanner (tập phát triển & tập mù)** | **79 JAR thật** (tập phát triển) và **17 JAR mù** hoàn toàn chưa từng thấy | Tập 79 JAR: tìm đủ **52/52** thư viện ẩn; **37 TP, 0 FP, 0 FN (F1 = 1,000)** trên cả OSV, Trivy, Grype.<br>Tập 17 JAR mù: **10 TP, 1 FP, 0 FN (F1 = 0,952)** trên cả 3 scanner. | Trên tập mù, vượt rõ Syft (**F1 = 0,286**, `p = 0,0039`) và Unshade (**F1 = 0,400**, `p = 0,0078`). Thực nghiệm cũng cho thấy nếu chỉ ghi `pedigree` mà bỏ tệp VEX rời thì còn 6 cảnh báo giả trên tập 79 JAR. |
| **3. Đối đầu SOTA trên Vul4J** | **42 CVE chưa thấy × 4 điều kiện** (chuẩn, xóa debug, đổi tên gói, tối ưu ProGuard = 311 nhị phân) | Đứng đầu cả 4 điều kiện: độ chính xác tổng thể **88,8%**, trên các ca kết luận **95,8%**, **F1 = 0,935**, tốc độ trung vị **8,3 ms/file**. | Vượt Jaralyzer-CPG (**80,7%**, `p = 4,17e-7`), jNorm (**70,4%**, tụt còn 57,6% khi gặp ProGuard) và PPT4J (**55,0%**, tụt còn 11,9% khi bị xóa thông tin debug). Nhanh hơn các công cụ dùng JVM khoảng 325 lần. |
| **4. Khảo sát bản vá backport Debian** | **34 cặp gói Debian thật** (68 JAR từ 20 gói nguồn Bookworm/Trixie, thu tự động) | Tự động tạo chữ ký cho **12/34 cặp**, đúng **100%** ở các ca kết luận (**0 FP, 0 FN**), gỡ được **9/10** cảnh báo giả trong nhóm tự giải. | Cả OSV-Scanner, Trivy và Grype đều báo nhầm **27/34** bản đã vá. Kiểm định McNemar: thắng 9, thua 0 (`p = 0,0039`). |
| **5. Khảo sát thực địa quy mô lớn** | Kho SQLite **4.985 JAR** (2.212 thư viện, 199,8 MB; mở 15,2 ms, RAM đỉnh 64,7 MB)<br>• **246 uber-JAR** Maven Central<br>• **21 ảnh Docker** Java chính thức (4.289 JAR)<br>• **1.000 CVE Maven** chưa thấy | • **Uber-JAR:** 82/246 (33,3%) có thư viện ẩn; tìm ra **22 CVE còn lỗi** bị cả 3 scanner bỏ sót (kiểm toán độc lập 50 mẫu đúng **50/50**).<br>• **Ảnh Docker:** 20/21 ảnh có thư viện ẩn; tìm ra **20 CVE ẩn thật** (12 ca đổi tên gói + 8 ca thiếu metadata) bị cả 3 scanner bỏ sót, và gỡ **14/204 (6,9%)** cảnh báo giả.<br>• **1.000 CVE tự động:** giải được **165/1.000 (16,5%)** (28,0% trong nhóm có link commit; 47,6% ở nhóm 2025–2026); kiểm tra trên 306 bản lân cận chưa thấy đạt **Precision 94,6%, Recall 97,9%**. | Quét trực tiếp song song với OSV-Scanner, Trivy và Grype trên cùng digest ảnh Docker và cùng tệp JAR phát hành. |

Một khảo sát riêng trên **523 thư viện Java phổ biến** ở Maven Central cũng cho thấy **0/523** bị làm rối đổi tên định danh (obfuscate). Kết quả này xác nhận trọng tâm trên Java JAR nên là xử lý đóng gói gộp, đổi tên package và bản vá backport.

---

## 6. Hạn chế nhìn thấy rõ hiện tại

Để đánh giá trung thực và có cơ sở phát triển tiếp, em tổng hợp 4 giới hạn lớn nhất đã đo được:

1. **Độ phủ tự động tạo chữ ký bản vá còn thấp:** Trên 1.000 CVE Maven ngẫu nhiên, hệ thống mới tự sinh được chữ ký cho **16,5%** (và **12/34** cặp Debian). Nguyên nhân chính là 41,1% bản tin thiếu liên kết tới commit vá, 18,1% bản vá chỉ sửa tệp cấu hình/XML/hằng số thay vì thân hàm Java, và 16,2% không tải được tệp JAR chuẩn trên Maven Central. Hiện tại mọi ca thiếu bằng chứng đều chuyển sang **Cần rà soát (`in_triage`)** để bảo đảm không tắt nhầm lỗ hổng thật.
2. **Chưa khôi phục được mã bị làm rối đổi toàn bộ tên định danh:** Khi ProGuard/R8 đổi tên mọi class và hàm sang `a`, `b`, `c`, độ khớp theo tên ngắn giảm về 0%. Hệ thống hiện có bộ kiểm định thống kê phát hiện tệp bị làm rối (0/523 báo nhầm trên thư viện sạch) và tự động chuyển sang **Cần rà soát**.
3. **Vẫn còn một số thành phần dư trên fat JAR rất lớn:** Tập thật 79 JAR còn 9 thành phần dư và tập mù 17 JAR còn 7 thành phần dư. Khi một thư viện sạch phổ biến chưa có trong kho SQLite nhưng lại bị nhúng vào một fat JAR dính CVE nằm trong kho, có thể xảy ra lỗi "che ngược" (~2,4% trên phép thử 500 JAR sạch).
4. **Phân tích đường gọi hàm còn giới hạn ở phạm vi từng JAR:** Đường gọi tĩnh chạy chính xác bên trong fat JAR hoặc Spring Boot JAR. Tuy nhiên trên ảnh Docker có nhiều tệp `/lib/*.jar` rời nhau, hệ thống chưa nối đồ thị gọi hàm xuyên toàn bộ classpath nên giữ trạng thái bảo thủ (`LIBRARY_API_EXPOSED`), và chưa giải được các lời gọi động qua Reflection hay mã native.

---

## 7. Mong cô góp ý định hướng cho bước tiếp theo

Sau khi đã chứng minh được tính khả thi ở Project 3 (IT3940), em rất mong cô xem qua và cho em lời khuyên ở 4 điểm dưới đây để chuẩn bị tốt nhất cho giai đoạn tiếp theo (Đồ án tốt nghiệp hoặc viết bài báo):

1. **Chọn 1 đến 2 vấn đề kỹ thuật làm mũi nhọn cho giai đoạn sau:** Trong 3 hướng dưới đây, cô thấy hướng nào có giá trị nghiên cứu cao và phù hợp nhất với quỹ thời gian?
   - *Hướng A (nâng độ phủ tự động tạo chữ ký bản vá):* khai thác thêm nguồn commit từ NVD, Debian Security Tracker, mã nguồn nhiều nhánh và mở rộng nhận diện các bản vá dạng thay đổi hằng số hoặc cấu hình.
   - *Hướng B (xử lý mã bị làm rối tên):* nghiên cứu đặc trưng cấu trúc không phụ thuộc tên định danh (đồ thị gọi nội hàm, phân cấp kiểu lớp) để khôi phục ngay cả khi ProGuard/R8 đổi hết tên.
   - *Hướng C (phân tích xuyên nhiều JAR trên cả container Docker):* nối đồ thị gọi hàm giữa các tệp JAR rời trong ảnh Docker để lọc thêm cảnh báo không thể tiếp cận (unreachable) ở quy mô hệ thống thật.
2. **Định vị đóng góp chính khi viết báo cáo tốt nghiệp hoặc bài báo:** Dự án hiện có hai mảng đều có số liệu rõ. Mảng thứ nhất là phương pháp thuần Python nối từ khôi phục thành phần ẩn đến xác minh mức hàm và xuất VEX chạy thật trên 3 scanner; mảng thứ hai là bộ khảo sát thực địa (21 ảnh Docker, 246 uber-JAR, 34 cặp Debian). Em nên đặt trọng tâm vào **phương pháp kỹ thuật** hay kết hợp cân bằng với **nghiên cứu thực nghiệm thực địa**?
3. **Mức độ chặt chẽ của ground truth cho chặng tới:** Ở giai đoạn này, các nhãn thực địa được kiểm tra tự động kết hợp một người đối chiếu thủ công (kiểm toán mẫu 50/50). Giai đoạn tới em có cần bổ sung kiểm chứng động bằng test khai thác thật (PoV trong Vul4J) hoặc nhờ thêm người gán nhãn chéo độc lập không?
4. **Phân bổ thời gian giữa nghiên cứu lõi và sản phẩm:** Giao diện SBOM Studio và CLI `sbom-proof` hiện đã chạy đủ luồng. Sắp tới em nên dồn phần lớn thời gian cho nghiên cứu thuật toán và viết báo cáo, chỉ giữ công cụ ở mức đủ demo sạch sẽ, có hợp lý không ạ?

---

## 8. Bản đồ tài liệu trong thư mục `docs/` (đã dọn gọn)

Các bản nháp và báo cáo phiên bản cũ đã được xóa để tránh đọc nhầm số liệu. Hiện thư mục `docs/` chỉ giữ các tệp chính sau:

| Tệp | Nội dung chính | Khi nào cần mở |
|---|---|---|
| [`docs/TONG_QUAN_DU_AN.md`](TONG_QUAN_DU_AN.md) | Bản tổng quan dễ hiểu (tệp này) | Đọc đầu tiên để nắm toàn cảnh |
| [`docs/KICH_BAN_VIDEO.md`](KICH_BAN_VIDEO.md) | Kịch bản quay video giới thiệu & demo trực tiếp (~6–7 phút) | Dùng khi quay video gửi cô |
| [`docs/slide_bao_ve_IT3940_HUST.pdf`](slide_bao_ve_IT3940_HUST.pdf) | Slide bảo vệ chính thức IT3940 (12 trang) | Xem nhanh theo dạng trình chiếu |
| [`docs/v5_methodology_and_eval.md`](v5_methodology_and_eval.md) | Báo cáo kỹ thuật đầy đủ (tham số đóng băng, tập mù, Vul4J SOTA) | Tra cứu chi tiết thuật toán và bảng số |
| [`docs/wild_census_report.md`](wild_census_report.md) | Báo cáo khảo sát thực địa (Watchlist 4.985 JAR, 1.000 CVE, Debian, Uber-JAR, 21 Docker) | Xem số liệu thực địa kèm 4 biểu đồ SVG trong `docs/figures/` |
| [`docs/wild_hidden_cves_dossier.md`](wild_hidden_cves_dossier.md) | Hồ sơ bằng chứng từng CVE ẩn phát hiện trên Docker và Maven Central | Kiểm tra bằng chứng từng ca cụ thể |
| [`docs/e2e_blind_v5_report.md`](e2e_blind_v5_report.md), [`e2e_real_report.md`](e2e_real_report.md), [`e2e_heldout_report.md`](e2e_heldout_report.md) | Bảng chi tiết E2E trên OSV-Scanner, Trivy, Grype và 4 chính sách xuất SBOM/VEX | Kiểm tra từng chính sách P1–P4 và kiểm định McNemar |
| [`docs/survey_5_core_papers.md`](survey_5_core_papers.md) | Tóm tắt đọc toàn văn 5 bài báo lõi (Unshade, jNorm, Jaralyzer, PPT4J, Rasheed) | Đối chiếu nghiên cứu liên quan (20 PDF gốc nằm tại `Tài liệu/`) |
| [`docs/related_papers.xlsx`](related_papers.xlsx), [`So sanh giai phap (Java Bytecode).xlsx`](So%20sanh%20giai%20phap%20%28Java%20Bytecode%29.xlsx), [`Checklist giải trình 11.12.xlsx`](Checklist%20gi%E1%BA%A3i%20tr%C3%ACnh%2011.12.xlsx) | Bảng tổng hợp tài liệu liên quan, so sánh giải pháp và lịch sử định hướng | Xem đối chiếu tổng hợp dạng bảng Excel |
