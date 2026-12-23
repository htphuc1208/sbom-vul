# Tổng quan Dự án: Khôi phục SBOM từ Java Bytecode và Xác minh Lỗ hổng CVE

- **Sinh viên thực hiện:** Hoàng Tấn Phúc (MSSV: 20235189)
- **Giảng viên hướng dẫn:** TS. Vũ Thị Hương Giang
- **Trạng thái hiện tại:** Hoàn thiện bản chạy thử nghiệm và khảo sát thực địa sau bảo vệ Project 3 (IT3940)
- **Mục đích tài liệu:** Tóm tắt ngắn gọn, dễ theo dõi toàn bộ dự án, kết quả đã kiểm chứng, các điểm còn yếu và những hướng mở để xin ý kiến cô định hướng cho giai đoạn tiếp theo.

---

## 1. Tóm tắt nhanh trong 1 phút

Các công cụ quét bảo mật Java phổ biến hiện nay (Syft, OSV-Scanner, Trivy, Grype) nhận diện thư viện chủ yếu bằng cách đọc tệp khai báo metadata trong file JAR. Cách làm này dẫn tới hai lỗi: **bỏ sót lỗ hổng** khi thư viện bị đóng gói gộp và đổi tên gói, và **báo nhầm** khi nhà cung cấp ghép ngược bản vá vào phiên bản cũ (backport) mà JAR không còn thông tin nào cho scanner biết điều đó.

Dự án xây dựng một công cụ thuần Python (không cần cài Docker hay JDK) đọc trực tiếp **bytecode Java** (các tệp `.class`) để giải nối tiếp hai việc:

1. **Khôi phục thư viện bị ẩn** trong JAR, WAR hoặc ảnh Docker, kể cả khi bị xóa metadata, đổi tên package hoặc cắt bớt lớp.
2. **Xác minh lỗ hổng CVE ở mức từng hàm**, rồi xuất SBOM chuẩn CycloneDX 1.6 đi kèm tệp miễn trừ VEX đúng định dạng để OSV-Scanner, Trivy và Grype đọc trực tiếp.

Hệ thống hiện chạy hoàn chỉnh ở cả dòng lệnh (`sbom-proof`) lẫn giao diện web cục bộ (**SBOM Studio**). Công cụ đã được đo trên một tập 17 JAR mù, bộ chuẩn Vul4J, 246 uber-JAR, 34 cặp gói Debian, 21 ảnh Docker Java chính thức và các bản build Maven của Red Hat.

> **Cách đọc số liệu.** Ngày 22/12/2026, em sửa năm lỗi trong lõi và trong script đánh giá, rồi chạy lại các khảo sát bị ảnh hưởng ([báo cáo chạy lại](RERUN_AFTER_FIX_2026-12-22.md)). Tài liệu này dùng số sau khi sửa. Vì lỗi được tìm ra khi đã xem các tập đó, chúng nay là **tập phát triển**. Riêng **kiểm thử chính** (mức 6 trong bảng ở Mục 5) chạy một lần trên 102 CVE mới, sau khi đóng băng mã nguồn. Em còn sửa thêm 11 lỗi sau năm lỗi trên, bảy lỗi cuối chủ yếu ở khâu tìm bản vá ([chi tiết](RND_GUIDE_THESIS.md#11-defects-in-the-method)); với bản mới nhất, em chỉ mới chạy lại tập phát triển có nhãn từ test khai thác và phần Red Hat.

---

## 2. Bài toán thực tế (Hiểu nhanh qua 2 ví dụ thật)

Khi kiểm tra an ninh cho một ứng dụng Java, quy trình thông thường gồm hai bước: tạo danh sách thành phần phần mềm (**SBOM**) bằng cách đọc metadata (`pom.properties`, `MANIFEST.MF`), sau đó tra tên và số phiên bản thư viện trong cơ sở dữ liệu lỗ hổng (như OSV, NVD).

Quy trình này hỏng ở hai tình huống rất hay gặp:

1. **Bỏ lọt lỗ hổng vì thư viện bị ẩn (False Negative):**
   Nhiều gói phân phối lớn dùng kỹ thuật đóng gói gộp (*shaded / fat JAR*), chép toàn bộ mã của thư viện bên thứ ba vào chung một file JAR và đổi tên thư mục gói (*relocation*) để tránh đụng tên. Ví dụ, gói `flink-shaded-netty` nhúng `netty-codec-http2` bản `4.1.100.Final` (dính `CVE-2025-55163`) nhưng đổi package sang `org/apache/flink/shaded/netty4/...` và xóa `pom.properties` của Netty. Khi quét tệp JAR này, Syft, OSV-Scanner, Trivy và Grype đều không nhìn thấy Netty và báo 0 lỗ hổng.
2. **Báo nhầm vì số phiên bản khác với trạng thái vá (False Positive):**
   Nhà cung cấp thường tự vá lỗi bảo mật ngược vào phiên bản thư viện cũ (*backport*) để giữ ổn định API. Ví dụ, Red Hat phát hành `vertx-grpc-server 4.5.7.redhat-00003` trên kho Maven riêng. Bản này đã vá `CVE-2024-8391`: công cụ thấy 14 phương thức khớp bản đã vá, 0 phương thức khớp bản lỗi. Scanner vẫn so số `4.5.7` với bảng phiên bản lỗi nên báo còn lỗi. Trong 28 bản build Red Hat đã xác minh là có vá ngược, Trivy, Grype và OSV-Scanner **báo nhầm cả 28**.

   **Phạm vi của lỗi này:** nó chỉ xảy ra khi JAR không đi kèm dữ liệu gói. Trên hệ thống Debian còn đủ dữ liệu `dpkg`, Trivy và Grype báo đúng cả **34/34** cặp. Khi JAR Debian bị chép ra ngoài thì lỗi xuất hiện lại. Phần demo dùng trường hợp này: `q27.jar` (trước vá) và `q28.jar` (sau vá) đều ghi `version=2.12.1`. Ngoài ra, phần lớn cảnh báo trên bản build Red Hat là đúng (57/58 ca xác định được trong mẫu ngẫu nhiên), nên mục tiêu là tách ra số ít cảnh báo sai chứ không tắt hàng loạt. Chi tiết: [kiểm chứng scanner](kiem_chung_scanner_2026-12-20.md), [kết quả Red Hat](KET_QUA_RED_HAT_3_BUOC.md).

### Giải thích nhanh 6 thuật ngữ dùng trong tài liệu

| Thuật ngữ | Nghĩa ngắn gọn |
|---|---|
| **SBOM** | Danh sách các thư viện và phiên bản nằm trong phần mềm (chuẩn dùng ở đây là CycloneDX 1.6). |
| **Bytecode (`.class`)** | Mã Java sau khi biên dịch nằm bên trong file JAR; máy ảo JVM chạy trực tiếp mã này. |
| **Shaded / Relocated** | Gộp mã thư viện con vào JAR chính và đổi tên package (ví dụ `io.netty` thành `org.apache.flink.shaded.netty4.io.netty`). |
| **Backport** | Ghép bản vá bảo mật vào bản cũ thay vì nâng lên phiên bản mới, nên số phiên bản không cho biết lỗi đã được vá. |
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
          - Đã vá (resolved_with_pedigree) — chỉ khi mọi lớp và mọi hàm mà bản vá
            thay đổi đều có mặt và khớp bản đã vá
          - Cần rà soát (in_triage) — từ chối đoán khi thiếu bằng chứng, thiếu lớp,
            mới có một phần bản vá, có phần không đọc được, hoặc mã bị làm rối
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

- **So với công cụ quét metadata (Syft, Trivy, Grype, OSV-Scanner):** nhìn thấy được thư viện bị gộp và đổi tên gói khi JAR không còn metadata Maven, đồng thời nhận ra bản vá backport trong JAR tách khỏi dữ liệu gói.
- **So với Unshade (2026):** Unshade đòi hỏi khớp đủ 100% lớp theo byte thô và mặc định chỉ nạp phiên bản lỗi nên trượt khi JAR bị cắt lớp, biên dịch lại hay ghép bản vá. Hệ thống của em nạp cả bản lỗi lẫn bản sạch, khớp từng phần theo bytecode chuẩn hóa và có thêm bước xác minh mức hàm.
- **So với jNorm (ECOOP 2024), PPT4J (ICSE 2024) và Jaralyzer (ICSE 2026):** các công cụ này cần máy ảo Java, SootUp hoặc bảng số dòng gỡ lỗi (`LineNumberTable`) và không xuất SBOM/VEX cho quy trình quét thực tế. Lõi của em chạy thuần Python, không phụ thuộc thông tin debug và khép kín đến đầu ra SBOM/VEX. Trên Vul4J (được cho sẵn bản vá), hệ thống **đưa ra kết luận cho nhiều ca hơn các bản tự cài lại, với độ chính xác tương đương**. Khi phải tự tìm bản vá, hệ thống kết luận được **ít ca hơn Jaralyzer gốc** (xem Mục 5).

---

## 4. Sản phẩm hiện có gì chạy thật được?

Mã nguồn lõi (`sbom_recovery/`) có khoảng 200 kiểm thử tự động, hiện đều chạy qua. Có thể dùng công cụ theo hai cách:

1. **Giao diện web cục bộ: SBOM Studio (`http://127.0.0.1:8765`):**
   - Trang **Kiểm tra JAR**: thả một tệp JAR/WAR (có thể kèm SBOM sẵn có) rồi bấm **Kiểm tra**.
   - Trang **Kết quả**: một câu tóm tắt và ba thẻ. **Cảnh báo** chia thành *Cần sửa*, *Cần xem lại*, *Có thể bỏ qua* và *Đã bỏ qua*. **Thư viện** để người dùng xác nhận hoặc loại từng thư viện tìm được. **Bằng chứng kỹ thuật** truy ngược từ kết luận về dữ liệu gốc qua bốn bước, gồm cả thay đổi trên từng scanner (**OSV-Scanner, Trivy, Grype**, chạy offline).
   - Trang **Lịch sử**: mở lại các lần kiểm tra trước. Từ trang Kết quả có thể tải bộ tệp CycloneDX/VEX/SARIF.
2. **Công cụ dòng lệnh: `sbom-proof` (gắn được vào CI/CD và GitHub Actions):**
   - `sbom-proof hunt`: săn thư viện bị ẩn trong fat/shaded JAR bằng kho SQLite.
   - `sbom-proof verify`: xác minh lại các cảnh báo CVE từ OSV-Scanner, Trivy, Grype hoặc cho một CVE cụ thể, rồi xuất 7 tệp (`bom.cdx.json`, `bom.vex.cdx.json`, `bom.openvex.json`, `osv-scanner.toml`, `results.sarif`, `proof-report.json`, `proof-trace.json`).
   - `sbom-proof scan-image`: giải nén trực tiếp các lớp ảnh Docker/OCI (tuân thủ tệp xóa trắng whiteout), tìm thư viện ẩn và xác minh CVE trên toàn bộ ảnh.

---

## 5. Kết quả thực nghiệm chính

Các phép đo dưới đây không dùng chung tệp giữa tập thử và kho tham chiếu. Nếu một thư viện lỗi vắng mặt trong SBOM khiến scanner im lặng thì tính thẳng là bỏ sót (Silent FN).

Ba điểm cần nói rõ khi trích dẫn:

- **Đóng băng mã nguồn:** chỉ kiểm thử chính (mức 6) có bản đóng băng kiểm chứng được, ở commit `2c49b09`. Các đợt đo trước có ghi mã băm, nhưng bản mã tương ứng không được lưu đủ trong git. Mã hiện tại đã sửa thêm nhiều lỗi sau kiểm thử chính ([D9–D16](RND_GUIDE_THESIS.md#11-defects-in-the-method) và các phát hiện F-01 đến F-06, F-14, F-15 và F-20 của đợt [kiểm định pipeline](PIPELINE_CORRECTNESS_AUDIT.md)) và chưa được đóng băng.
- **Số nào thuộc mã nào:** mức 2, mức 4, bước kiểm tra hàm ở mức 1, phần uber-JAR và ảnh Docker ở mức 5 là số của mã hiện tại, chạy lại ngày 23/12/2026. Riêng F-06 (cách `scan-image` và Studio tìm CVE) được sửa sau đợt chạy này; nó không đổi các kết luận ở đây. Mức 3 và phần 1.000 CVE là số của các bản trước. Ở mức 2, CVE cần kiểm tra được cho trước, nên phép đo này không nói gì về khâu tìm CVE.
- **Nguồn của nhãn:** nhãn của kiểm thử chính đến từ test khai thác do nhóm tác giả khác chạy ([bộ dữ liệu ASE 2026](https://doi.org/10.5281/zenodo.21702313)). Nhãn thực địa do quy tắc tự động gán, riêng nhãn Red Hat do AI đọc mã và đối chiếu tuyên bố của Red Hat. Hai loại sau chưa có người kiểm tra độc lập.

| Mức kiểm chứng | Dữ liệu thử nghiệm | Kết quả chính của hệ thống | So sánh với đối chứng |
|---|---|---|---|
| **1. Thí nghiệm có kiểm soát** | 107 biến thể (4 CVE: rebundle, relocate, cắt lớp, biên dịch lại, backport, ProGuard) | Lõi Python thuần đạt **F1 = 0,86**; ghép kiểm tra mức hàm với chuẩn hóa jNorm đạt **Precision 1,00 / Recall 0,97 (F1 = 0,99)**. Chạy lại bước kiểm tra hàm của lõi Python: 72 TP, 16 TN, 0 FP, 0 FN, 19 ca cần rà soát. | Unshade đạt F1 = 1,00 trong 12 ca thuộc phạm vi thiết kế, nhưng chỉ đạt **F1 = 0,20** trên cả 107 biến thể. Lõi Python bám sát jNorm (F1 = 0,84) và riêng bước chuẩn hóa nhanh hơn **56–65 lần**, tốn RAM ít hơn **~63 lần** (28 MB so với 1,8 GB, đo trên cùng 15 JAR). |
| **2. Chạy thật qua 3 scanner** | **Tập phát triển 79 JAR** (65 JAR phát hành thật, trong đó 30 là tập held-out cũ, và 14 JAR dựng tổng hợp)<br>**Tập mù 17 JAR**, không trùng tệp | Tập phát triển: tìm đủ **52/52** thư viện ẩn; **37 TP, 0 FP, 0 FN**; trong 42 JAR sạch, 34 ca đúng và 8 ca cần rà soát.<br>Tập mù: **10 TP, 1 FP, 0 FN (F1 = 0,952)** trên cả 3 scanner; trong 6 JAR sạch còn lại, 5 đúng và 1 cần rà soát. | Trên tập mù, vượt Syft (**F1 = 0,286**, `p = 0,0078`) và Unshade (**F1 = 0,400**, `p = 0,016`), nhưng **không khác** cách làm kiểu CENTRIS (`p = 1,0`). Trên tập phát triển, nếu chỉ ghi `pedigree` mà bỏ tệp VEX rời thì còn 6 cảnh báo giả. Có VEX, 3 cảnh báo được tắt và 3 được giữ lại với nhãn cần rà soát. |
| **3. So sánh trên Vul4J** | **42 CVE × 4 điều kiện** (chuẩn, xóa debug, đổi tên gói, tối ưu ProGuard) = 311 nhị phân. **30 CVE đã được đánh giá trước đó, 12 CVE mới.** | Đưa ra kết luận cho **92,6%** số ca; đúng **95,8%** (276/288) khi kết luận.<br>30 CVE cũ: kết luận 96,0%, đúng 94,4%.<br>12 CVE mới: kết luận 84,1%, đúng 74/74. | *Kiểu Jaralyzer* (em tự cài lại): kết luận 83,3%, đúng 96,9%. jNorm: 71,7%, đúng 98,2%. PPT4J: 79,4%, đúng 69,2%.<br>Tính theo từng CVE, so với bản kiểu Jaralyzer: 7 thắng, 1 thua, 34 hòa (`p = 0,07`), **chưa có ý nghĩa thống kê**.<br>*Jaralyzer gốc của tác giả*: hệ thống **không hơn**. Chạy một lần trên 22 CVE của kiểm thử chính mà cả hai cùng hỗ trợ: Jaralyzer kết luận 82,7% số ca (báo nhầm 5/62), hệ thống 29,3% (đúng 22/22). Tính theo CVE: 0 thắng, 10 thua, 12 hòa (`p = 0,002`). [Chi tiết](JARALYZER_COMPARISON.md). |
| **4. Bản vá backport** | **28 bản build Red Hat** đã xác minh có vá ngược<br>**34 cặp gói Debian** (68 JAR từ 20 gói nguồn Bookworm/Trixie) | Red Hat: nhận đúng **17/28** ca đã vá, 2 ca báo còn lỗi (sai), 9 ca cần rà soát. Trên 57 ca còn lỗi thật: 49 xác nhận, 8 cần rà soát, **không ca nào bị gỡ nhầm**.<br>Debian: tạo được chữ ký cho **25/34** cặp; 20 bản lỗi và 13 bản đã vá được kết luận đúng, 1 bản đã vá bị báo nhầm, **không bản lỗi nào bị gọi là an toàn**, còn lại cần rà soát. | Red Hat: cả ba scanner báo nhầm **28/28**.<br>Debian, JAR rời khỏi gói: sau vá vẫn báo Trivy **24/34**, OSV-Scanner **24/34**, Grype **27/34**. Quét SBOM do công cụ dựng (P1): cả ba **27/34**.<br>Debian, còn đủ dữ liệu `dpkg`: Trivy và Grype đúng **34/34**, nên ở đây không cần công cụ của em. |
| **5. Khảo sát thực địa** | Kho SQLite **4.985 JAR** (2.212 thư viện, 199,8 MB; mở 15,2 ms, RAM đỉnh 64,7 MB)<br>• **246 uber-JAR** Maven Central<br>• **21 ảnh Docker** Java chính thức (4.289 JAR)<br>• **1.000 CVE Maven** lấy mẫu | • **Uber-JAR:** 82/246 (33,3%) có thư viện ẩn; **34 phát hiện còn lỗi** (19 CVE khác nhau, 15 JAR) mà cả 3 scanner bỏ sót.<br>• **Ảnh Docker:** 20/21 ảnh có thư viện ẩn; **31 phát hiện còn lỗi** (27 CVE khác nhau, 8 ảnh) bị cả 3 scanner bỏ sót. Với 332 cảnh báo scanner đã có: xác nhận **234 (70%)**, 98 cần rà soát, **không gỡ được cảnh báo nào**.<br>• **1.000 CVE:** tự tạo chữ ký dùng được cho **211 (21,1%)**, hay 35,8% trong nhóm có link commit. Kiểm tra trên các bản lân cận: đúng **354/364 (97,3%)** khi kết luận, Precision 96,4%, Recall 98,4%, 26 ca cần rà soát. | Quét trực tiếp song song với OSV-Scanner, Trivy và Grype trên cùng digest ảnh Docker và cùng tệp JAR phát hành.<br>Phép đo riêng trên 514 JAR: 162 thư viện nhúng không có metadata Maven, Syft, Trivy và OSV-Scanner **nhận đúng 0/162**. Tập này ưu tiên shaded JAR nên không phải tỉ lệ của toàn Maven Central. |
| **6. Kiểm thử chính** (đóng băng trước, chấm một lần) | **102 CVE** (73 nhóm thư viện) công cụ chưa từng chấm, nhãn từ test khai thác thật | Có kết luận cho **55/102 CVE (53,9%)**, dưới mục tiêu 60.<br>Trên các bản không dùng để tạo chữ ký: **0/37** bản còn lỗi bị gọi nhầm là an toàn, **1/52** bản sạch bị báo nhầm. | **Có một ca sai thật** nằm trong nhóm nhãn còn tranh chấp: `spring-web 3.2.6` / CVE-2018-11039 còn lỗi nhưng bị gọi là an toàn. Tính cả ca này: **1/38 (2,6%; khoảng tin cậy 95%: 0,5–13,5%)**. Lỗi đã được sửa sau đó, nên số này chỉ thuộc về bản đóng băng. 23 ca nhãn tranh chấp chờ hai người đọc. |

Một khảo sát riêng trên **523 thư viện Java phổ biến** ở Maven Central cũng cho thấy **0/523** bị làm rối đổi tên định danh (obfuscate). Kết quả này xác nhận trọng tâm trên Java JAR nên là xử lý đóng gói gộp, đổi tên package và bản vá backport.

---

## 6. Hạn chế nhìn thấy rõ hiện tại

Để đánh giá trung thực và có cơ sở phát triển tiếp, em tổng hợp 5 giới hạn lớn nhất:

1. **Độ phủ tự động tạo chữ ký bản vá còn thấp:** Trên 1.000 CVE Maven lấy mẫu, hệ thống mới tự sinh được chữ ký cho **21,1%** (trên 34 cặp Debian, mã hiện tại tạo được cho **25**). Nguyên nhân chính: 41,0% bản tin thiếu liên kết tới commit vá, 14,7% không tải được JAR cần thiết trên Maven Central, 13,6% bản vá không sửa thân hàm Java, và 9,5% không có cặp phiên bản hoặc chữ ký đủ phân biệt. Ca thiếu bằng chứng chuyển sang **Cần rà soát (`in_triage`)** thay vì đoán. Sau khảo sát này, em đã cải thiện khâu tìm bản vá: trên 82 CVE phát triển, số CVE có chữ ký tăng từ 50 lên 64. Khảo sát 1.000 CVE chưa chạy lại, và mức tăng trên dữ liệu mới chưa được đo.
2. **Chưa khôi phục được mã bị làm rối đổi toàn bộ tên định danh:** Khi ProGuard/R8 đổi tên mọi class và hàm sang `a`, `b`, `c`, độ khớp theo tên ngắn giảm về 0%. Hệ thống hiện có bộ kiểm định thống kê phát hiện tệp bị làm rối (0/523 báo nhầm trên thư viện sạch) và tự động chuyển sang **Cần rà soát**.
3. **Vẫn còn một số thành phần dư trên fat JAR rất lớn:** Tập phát triển 79 JAR còn 9 thành phần dư và tập mù 17 JAR còn 7 thành phần dư. Khi một thư viện sạch phổ biến chưa có trong kho SQLite nhưng lại bị nhúng vào một fat JAR dính CVE nằm trong kho, có thể xảy ra lỗi "che ngược" (~2,4% trên phép thử 500 JAR sạch).
4. **Phân tích đường gọi hàm còn giới hạn ở phạm vi từng JAR:** Đường gọi tĩnh chạy chính xác bên trong fat JAR hoặc Spring Boot JAR. Tuy nhiên trên ảnh Docker có nhiều tệp `/lib/*.jar` rời nhau, hệ thống chưa nối đồ thị gọi hàm xuyên toàn bộ classpath nên giữ trạng thái bảo thủ (`LIBRARY_API_EXPOSED`), và chưa giải được các lời gọi động qua Reflection hay mã native.
5. **Phiên bản hiện tại chưa qua kiểm thử độc lập:** Kiểm thử chính cho thấy một ca còn lỗi bị gọi nhầm là an toàn. Em đã sửa quy tắc gây ra ca này và siết chặt điều kiện kết luận an toàn, nên cần đóng băng lại và chạy một lần trên dữ liệu mới. Đổi lại, công cụ để nhiều ca cần rà soát hơn trước. Tập dự trữ còn 38 CVE nhưng chỉ thuộc 6 nhóm thư viện, chưa đủ mạnh nếu dùng một mình.

---

## 7. Mong cô góp ý định hướng cho bước tiếp theo

Sau khi đã chứng minh được tính khả thi ở Project 3 (IT3940), em rất mong cô xem qua và cho em lời khuyên ở 4 điểm dưới đây để chuẩn bị tốt nhất cho giai đoạn tiếp theo (Đồ án tốt nghiệp hoặc viết bài báo):

1. **Chọn 1 đến 2 vấn đề kỹ thuật làm mũi nhọn cho giai đoạn sau:** Trong 3 hướng dưới đây, cô thấy hướng nào có giá trị nghiên cứu cao và phù hợp nhất với quỹ thời gian?
   - *Hướng A (nâng độ phủ tự động tạo chữ ký bản vá):* khai thác thêm nguồn commit (NVD, SAP Project KB và Debian Security Tracker nay đã được dùng), mã nguồn nhiều nhánh và mở rộng nhận diện các bản vá dạng thay đổi hằng số hoặc cấu hình.
   - *Hướng B (xử lý mã bị làm rối tên):* nghiên cứu đặc trưng cấu trúc không phụ thuộc tên định danh (đồ thị gọi nội hàm, phân cấp kiểu lớp) để khôi phục ngay cả khi ProGuard/R8 đổi hết tên.
   - *Hướng C (phân tích xuyên nhiều JAR trên cả container Docker):* nối đồ thị gọi hàm giữa các tệp JAR rời trong ảnh Docker để lọc thêm cảnh báo không thể tiếp cận (unreachable) ở quy mô hệ thống thật.
2. **Định vị đóng góp chính khi viết báo cáo tốt nghiệp hoặc bài báo:** Dự án hiện có hai mảng. Mảng thứ nhất là phương pháp thuần Python nối từ khôi phục thành phần ẩn đến xác minh mức hàm và xuất VEX chạy thật trên 3 scanner; mảng thứ hai là bộ khảo sát thực địa (21 ảnh Docker, 246 uber-JAR, 34 cặp Debian và các bản build Red Hat). Em nên đặt trọng tâm vào **phương pháp kỹ thuật** hay kết hợp cân bằng với **nghiên cứu thực nghiệm thực địa**?
3. **Mức độ chặt chẽ của ground truth cho chặng tới:** Kiểm thử chính đã dùng nhãn từ test khai thác thật. Nhãn thực địa vẫn do quy tắc tự động hoặc AI gán, chưa có người kiểm tra độc lập. Em dự định nhờ hai người gán nhãn chéo cho 23 ca tranh chấp và phần nhãn thực địa. Cô thấy mức này đã đủ chặt chẽ chưa ạ?
4. **Phân bổ thời gian giữa nghiên cứu lõi và sản phẩm:** Giao diện SBOM Studio và CLI `sbom-proof` hiện đã chạy đủ luồng. Sắp tới em nên dồn phần lớn thời gian cho nghiên cứu thuật toán và viết báo cáo, chỉ giữ công cụ ở mức đủ demo sạch sẽ, có hợp lý không ạ?

---

## 8. Bản đồ tài liệu trong thư mục `docs/` (đã dọn gọn)

Các tệp có dấu † là kết quả của đợt đo trước ngày 22/12/2026, **vẫn giữ số cũ**. Khi hai nơi khác nhau, dùng số trong tài liệu này và trong báo cáo chạy lại.

| Tệp | Nội dung chính | Khi nào cần mở |
|---|---|---|
| [`docs/TONG_QUAN_DU_AN.md`](TONG_QUAN_DU_AN.md) | Bản tổng quan dễ hiểu (tệp này) | Đọc đầu tiên để nắm toàn cảnh |
| [`docs/KICH_BAN_VIDEO.md`](KICH_BAN_VIDEO.md) | Kịch bản video gửi cô (~5–6 phút) | Dùng khi quay video gửi cô |
| [`docs/RERUN_AFTER_FIX_2026-12-22.md`](RERUN_AFTER_FIX_2026-12-22.md) | Báo cáo chạy lại sau khi sửa lỗi: số công bố, vòng 1, vòng 2 và mã hiện tại (23/12/2026) | Tra nguồn của các số mới |
| [`docs/PIPELINE_CORRECTNESS_AUDIT.md`](PIPELINE_CORRECTNESS_AUDIT.md) | Kiểm định pipeline: 20 phát hiện, phần đã sửa và phần còn lại | Xem các điểm yếu còn mở |
| [`docs/kiem_chung_scanner_2026-12-20.md`](kiem_chung_scanner_2026-12-20.md) | Kiểm chứng Syft, Trivy, Grype, OSV-Scanner trên JAR phát hành thật | Xem bằng chứng cho hai lỗi ở Mục 2 |
| [`docs/KET_QUA_RED_HAT_3_BUOC.md`](KET_QUA_RED_HAT_3_BUOC.md) | Chốt nhãn các bản build Red Hat và chấm công cụ | Xem kết quả backport của Red Hat |
| [`docs/RND_GUIDE_THESIS.md`](RND_GUIDE_THESIS.md) | Kế hoạch phát triển thành đồ án tốt nghiệp | Xem việc cần làm tiếp |
| [`docs/khao_sat_pipeline_tai_su_dung.md`](khao_sat_pipeline_tai_su_dung.md) | Phần nào dùng lại công nghệ/bài báo có sẵn, phần nào của đồ án | Trả lời câu hỏi về đóng góp |
| [`docs/slide_bao_ve_IT3940_HUST.pdf`](slide_bao_ve_IT3940_HUST.pdf) | Slide bảo vệ chính thức IT3940 (12 trang), đã cập nhật số ngày 23/12/2026 | Xem nhanh theo dạng trình chiếu |
| [`docs/v5_methodology_and_eval.md`](v5_methodology_and_eval.md) † | Báo cáo kỹ thuật đầy đủ (tham số đóng băng, tập mù, Vul4J SOTA) | Tra cứu chi tiết thuật toán và bảng số |
| [`docs/wild_census_report.md`](wild_census_report.md) † | Báo cáo khảo sát thực địa (Watchlist 4.985 JAR, 1.000 CVE, Debian, Uber-JAR, 21 Docker) | Xem số liệu thực địa kèm 4 biểu đồ SVG trong `docs/figures/` |
| [`docs/e2e_blind_v5_report.md`](e2e_blind_v5_report.md), [`e2e_real_report.md`](e2e_real_report.md), [`e2e_heldout_report.md`](e2e_heldout_report.md) † | Bảng chi tiết E2E trên OSV-Scanner, Trivy, Grype và 4 chính sách xuất SBOM/VEX | Kiểm tra từng chính sách P1–P4 và kiểm định McNemar |
| [`docs/survey_5_core_papers.md`](survey_5_core_papers.md) | Tóm tắt đọc toàn văn 5 bài báo lõi (Unshade, jNorm, Jaralyzer, PPT4J, Rasheed) | Đối chiếu nghiên cứu liên quan (20 PDF gốc nằm tại `Tài liệu/`) |
| [`docs/related_papers.xlsx`](related_papers.xlsx), [`So sanh giai phap (Java Bytecode).xlsx`](So%20sanh%20giai%20phap%20%28Java%20Bytecode%29.xlsx), [`Checklist giải trình 11.12.xlsx`](Checklist%20gi%E1%BA%A3i%20tr%C3%ACnh%2011.12.xlsx) | Bảng tổng hợp tài liệu liên quan, so sánh giải pháp và lịch sử định hướng | Xem đối chiếu tổng hợp dạng bảng Excel |
