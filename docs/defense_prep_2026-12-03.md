# Cẩm nang làm chủ đồ án & Phản biện (Bản dễ hiểu) — 03/12/2026

Tài liệu này viết bằng **tiếng Việt bình thường**, bỏ hết thuật ngữ rườm rà để bạn đọc 1 lượt là **hiểu bản chất**, nhớ ngay luồng thuật toán, và tự trả lời được 17 câu hỏi của giảng viên bằng lời của chính mình.

---

## 0. Từ điển giải thích nhanh 8 từ tiếng Anh hay gặp (đọc 1 phút)

| Từ tiếng Anh | Nghĩa dễ hiểu bằng tiếng Việt |
|---|---|
| **Bytecode (`.class`)** | Mã Java sau khi biên dịch, nằm bên trong file `.jar`. |
| **Shade / Relocate** | Gộp thư viện vào file JAR của ứng dụng rồi đổi tên thư mục gói (vd: `io.netty` → `org.apache.flink.shaded.io.netty`) để tránh đụng tên. |
| **Shrink / Minimize** | Cắt bỏ các class hoặc hàm không dùng tới cho nhẹ file JAR (Maven Shade, ProGuard). |
| **Obfuscate** | Làm rối mã bằng cách đổi tên class, tên hàm thành `a`, `b`, `c` cho khó đọc ngược. |
| **Backport** | Tự vá lỗ hổng vào phiên bản cũ (như Debian hay làm) nhưng **không tăng số phiên bản**. |
| **Wrapper (gói bọc)** | Một file JAR đóng gói lại trọn vẹn thư viện gốc bên trong (vd: `servicemix` bọc `commons-io`). |
| **VEX** | File "giấy xác nhận trạng thái lỗ hổng" đi kèm SBOM, báo cho công cụ quét biết CVE nào đã vá / không ảnh hưởng để tắt cảnh báo giả. |
| **Reachability** | Kiểm tra xem chương trình có đường gọi tới hàm chứa lỗ hổng hay không. |

---

## 1. Hai thuật toán cốt lõi (viết dễ hiểu để bạn tự giải thích)

### Thuật toán 1 — Tìm thư viện bị ẩn trong file JAR

*Ý tưởng chính:* Không tin vào file khai báo tên thư viện, mà mở từng file `.class` ra tạo **"dấu vân tay" (hash)** cho mã đã chuẩn hóa, rồi tra trong kho thư viện mẫu (file SQLite).

```text
ĐẦU VÀO: File JAR/WAR cần kiểm tra + Kho thư viện mẫu (SQLite)
ĐẦU RA:  Danh sách các thư viện tìm thấy kèm tập phiên bản có thể tương ứng

Bước 1 — Đọc và "làm sạch" mã bytecode (bằng Python thuần, không cần Docker/Java):
  • Mở file JAR (mở luôn cả các file JAR lồng bên trong như Spring Boot BOOT-INF/lib/).
  • Với mỗi file .class:
      - Xóa tên đường dẫn package (chỉ giữ tên ngắn của class/kiểu dữ liệu)
        → dù thư viện bị đổi tên package (relocate) thì dấu vân tay vẫn y nguyên.
      - Quy đổi các cách viết bytecode khác nhau giữa các phiên bản JDK về cùng 1 dạng
        (ví dụ cách nối chuỗi của Java 8 và Java 9+) → biên dịch lại vẫn khớp.
      - Tính dấu vân tay (hash) cho từng hàm và cho cả class.
  • Đồng thời kiểm tra xem file JAR có bị đổi tên class/hàm thành 1–2 chữ cái (làm rối mã) không.

Bước 2 — So khớp độc lập cho TỪNG thư viện gốc trong kho mẫu:
  • Thay vì chỉ lấy 1 thư viện thắng điểm cao nhất, hệ thống chấm điểm riêng cho từng thư viện
    (nhờ vậy một gói bọc lớn không thể "nuốt" mất bằng chứng của thư viện gốc nằm bên trong).
  • Một phiên bản được giữ lại nếu khớp tối thiểu 3 class VÀ khớp tối thiểu 10% số class của nó.
  • Lọc bỏ khớp nhầm bằng 2 bộ kiểm tra:
      1) Các class khớp phải cùng tuân theo 1 quy tắc đổi tên package nhất quán.
      2) Nếu một gói bọc chỉ khớp phần thư viện bên thứ ba nó nhúng mà không khớp mã lõi của chính nó → loại bỏ.
  • Nếu nhiều phiên bản của cùng 1 thư viện hòa điểm → giữ nguyên cả tập phiên bản (không đoán bừa).

Bước 3 — Xử lý khi 2 thư viện khác nhau khớp giống hệt nhau (ví dụ thư viện gốc vs gói bọc):
  • Nếu 2 bên có số class khớp gần bằng nhau (chênh không quá 5%):
      → Ưu tiên thư viện có tên trùng với tên package gốc của các class đó, rồi mới xét tỉ lệ khớp.
  • Gộp thêm thông tin khai báo có thật trong JAR (nếu có) → TRẢ VỀ kết quả.
```

---

### Thuật toán 2 — Kiểm tra lỗ hổng CVE ở mức từng hàm & xuất file VEX

*Ý tưởng chính:* Không đoán có lỗi hay không dựa vào số phiên bản, mà **nhìn thẳng vào dấu vân tay của các hàm mà bản vá đã sửa đổi**.

```text
ĐẦU VÀO: File JAR cần kiểm tra + cặp (Thư viện, CVE)
ĐẦU RA:  Kết luận 1 trong 3 trạng thái: CÒN LỖI / ĐÃ VÁ (an toàn) / CẦN RÀ SOÁT

Bước 1 — Lấy dấu vân tay mẫu của bản lỗi và bản vá:
  • Nếu CVE đã có sẵn trong kho chữ ký (cache SQLite) → lấy ra ngay (dưới 5 mili-giây).
  • Nếu là CVE mới (chế độ tự động):
      - Tra OSV lấy link bản vá (.patch) trên GitHub/GitLab → xem bản vá sửa những hàm Java nào.
      - Tải 2 file JAR ngay trước vá và ngay sau vá từ Maven Central.
      - Giữ lại các dấu vân tay hàm CHỈ xuất hiện ở bản lỗi và CHỈ xuất hiện ở bản vá.

Bước 2 — Kiểm tra từng bản sao của class bị sửa trong file JAR:
  • Quét từng bản sao độc lập (đề phòng fat JAR nhúng cùng lúc 2 bản cũ và mới: nếu có 1 bản lỗi
    thì phải báo lỗi, không để bản mới che mất bản cũ).
  • Với mỗi bản sao class:
      - Đếm số hàm khớp dấu vân tay bản lỗi (phiếu lỗi).
      - Đếm số hàm khớp dấu vân tay bản vá (phiếu vá).
      - Kiểm tra đặc biệt cho lỗi deserialize: nếu bản vá thêm hàm bảo vệ readObject, mà class vẫn
        cho phép deserialize nhưng hàm readObject bị xóa mất (như ProGuard hay làm) → tính 1 phiếu lỗi.
  • Quy tắc ra kết luận:
      - Có bản sao nào cho phiếu lỗi > 0 và phiếu vá = 0 → CÒN LỖI.
      - Mọi bản sao đều cho phiếu vá > 0 và phiếu lỗi = 0 → ĐÃ VÁ (an toàn).
      - Không có class lỗi trong JAR VÀ file JAR không bị làm rối mã → AN TOÀN (không chứa mã lỗi).
      - Còn lại (hòa phiếu, bị làm rối mã, hoặc không khớp bên nào) → CẦN RÀ SOÁT (không đoán bừa).

Bước 3 — Kiểm tra đường gọi hàm & xuất báo cáo cho công cụ quét:
  • Dò xem hàm lỗi có đường gọi tới từ hàm main() hay API công khai không (Reachability).
  • Xuất SBOM CycloneDX 1.6 + file VEX đúng định dạng cho từng công cụ (Trivy, Grype, OSV-Scanner)
    + file SARIF cho GitHub Code Scanning.
```

---

## 2. Ví dụ chạy xuyên suốt: Thành công & Thất bại thật

### Ca thành công 1 — Tìm thư viện bị giấu (`q07.jar` = `flink-shaded-netty`)
- **Chuyện xảy ra:** File JAR của Flink gộp thư viện `netty-codec-http2` bản `4.1.100.Final` (đang có lỗi `CVE-2025-55163`) vào trong và đổi tên package thành `org.apache.flink.shaded.netty4...`, bỏ luôn metadata của Netty.
- **Công cụ cũ (Syft):** Không thấy Netty → báo **0 lỗi** (bỏ lọt hoàn toàn).
- **Hệ thống của mình:** Nạp kho SQLite mất **0,45 giây** → xóa tiền tố package nên khớp ngay **277/278 class** với Netty `4.1.100.Final` (đánh dấu bị ẩn) → kiểm tra hàm bị sửa của `CVE-2025-55163` thấy khớp bản lỗi → báo **CÒN LỖI** → cả OSV-Scanner, Trivy, Grype đều báo đúng.

### Ca thành công 2 — Phân biệt bản vá ngầm của Debian (`q27.jar` vs `q28.jar`)
- **Chuyện xảy ra:** Cả hai file đều ghi cùng số phiên bản là `jackson-databind 2.12.1`, nhưng `q27.jar` là bản trước khi vá lỗi `CVE-2022-42003`, còn `q28.jar` đã được Debian ghép bản vá vào.
- **Công cụ cũ (OSV/Trivy/Grype):** Thấy số `2.12.1` nên báo lỗi cả hai (báo nhầm ở `q28.jar`).
- **Hệ thống của mình:** Kiểm tra thẳng hàm bị sửa → `q27.jar` báo **CÒN LỖI**, `q28.jar` báo **ĐÃ VÁ** và tự xuất file VEX kèm theo → cả 3 công cụ quét đều tắt cảnh báo giả cho `q28.jar`.

### 3 ca thất bại / hạn chế thật (để trình bày trung thực khi giảng viên hỏi)
1. **File bị làm rối đổi toàn bộ tên (`proguard_obf`):**
   - *Chuyện xảy ra:* ProGuard đổi toàn bộ tên class và tên hàm thành `a`, `b`, `c` → độ khớp rớt về **0% (0/5 thư viện)**.
   - *Lý do:* Dấu vân tay hiện tại vẫn giữ tên ngắn của class/hàm.
   - *Cách xử lý an toàn:* Bộ phát hiện làm rối mã bắt đúng **13/13** file bị đổi tên và tự động chuyển sang **CẦN RÀ SOÁT** để không báo nhầm là "an toàn".
2. **Nhận dư thư viện phụ trên file JAR khổng lồ (`tika-app`):**
   - *Chuyện xảy ra:* Trên `tika-app` có nhận dư thư viện `jaxb-jxc` (tổng 22 thành phần dư trên 12/79 JAR tập thật).
   - *Lý do:* `tika-app` nhúng hàng nghìn class từ rất nhiều thư viện nên dễ trùng một số class nhỏ vượt ngưỡng 3 class & 10%.
3. **Báo nhầm do dự án có nhiều nhánh phiên bản song song (`activemq 5.17.0`):**
   - *Chuyện xảy ra:* Khi chạy tự động trên 120 CVE, hệ thống chỉ lấy 1 cặp biên đầu tiên (`5.16.7 → 5.16.8`) để tạo chữ ký. Khi thử bản `5.17.0` (nhánh song song, thực tế chưa vá ở `5.17.0`), hệ thống báo còn lỗi nhưng nhãn tự động tính là báo nhầm (4 ca tương tự).
   - *Hướng sửa:* Lấy đủ tất cả các cặp biên theo từng nhánh phiên bản trong bản tin lỗ hổng.

---

## 3. Cách trả lời gọn 17 câu hỏi phản biện từ giảng viên

*(Mỗi câu có **1 câu chốt in đậm** để bạn nhớ ngay, kèm 2–3 ý ngắn giải thích.)*

### Nhóm A — Về bài toán

**1. Tại sao SBOM lại bỏ sót thành phần?**
- **Chốt:** Vì công cụ tạo SBOM (như Syft) chỉ đọc file khai báo metadata, mà quá trình đóng gói fat JAR lại xóa hoặc gộp mất các file này.
- Khi dùng Maven Shade / Gradle Shadow để gộp thư viện và đổi tên package, metadata của thư viện gốc không còn nữa → SBOM bỏ sót hoàn toàn (các nghiên cứu gần đây cho thấy SBOM Java thiếu trung bình ~6 thư viện/file và gần 50% dự án Maven có thư viện lỗi bị giấu).

**2. Tại sao không quét trực tiếp JAR mà cần bổ sung SBOM?**
- **Chốt:** Vì doanh nghiệp cần file SBOM chuẩn (CycloneDX) để quản lý, kiểm toán và chạy chung với các công cụ bảo mật họ đang dùng sẵn.
- Nếu công cụ chỉ in kết quả riêng thì khó ghép vào quy trình thực tế. Bổ sung vào SBOM kèm file VEX giúp OSV-Scanner, Trivy, Grype hay GitHub Code Scanning đọc và dùng lại được ngay.

**3. Tại sao cần xác minh CVE ở cấp hàm (method) thay vì cấp thư viện?**
- **Chốt:** Vì ngoài thực tế **số phiên bản thư viện không còn phản ánh đúng trạng thái vá**.
- Có 3 tình huống cấp thư viện bị sai: (1) Debian vá ngầm vào bản cũ không đổi số phiên bản → báo nhầm; (2) đóng gói cắt mất đoạn mã lỗi hoặc xóa nhầm hàm vá như `readObject`; (3) một gói bọc chứa nhiều thư viện dễ gây báo oan CVE của thư viện khác nằm cùng gói (thí nghiệm của em từng giảm 29 → 0 báo nhầm nhờ kiểm tra mức hàm).

**4. Hai bài toán trong đề tài có liên hệ với nhau như thế nào?**
- **Chốt:** **Bước 1 mở đường cho bước 2, còn bước 2 kiểm chứng lại bước 1.**
- Phải tìm ra thư viện bị ẩn ở bước 1 thì mới biết có những CVE nào cần kiểm tra (tránh bỏ lọt). Sau đó bước 2 kiểm tra thẳng mã ở mức hàm để xác nhận còn lỗi hay đã vá (tránh bị số phiên bản đánh lừa).

---

### Nhóm B — Về phương pháp

**5. Phương pháp của em khác Unshade ở đâu?**
- **Chốt:** Khác ở 4 điểm: **khớp từng phần có chuẩn hóa, chống gói bọc che thư viện gốc, kiểm tra CVE mức hàm + xuất VEX, và chạy Python thuần không cần Docker.**
- Unshade yêu cầu khớp đủ **100% class** và hash từng byte thô nên trượt sạch khi cắt class, biên dịch lại hay vá cục bộ; kho mặc định chỉ chứa bản lỗi và cần Docker + PostgreSQL + JVM. Hệ thống của em gọn hơn, nhanh hơn và xử lý được tất cả các ca đó.

**6. Cơ sở nào để thiết kế thuật toán như vậy?**
- **Chốt:** Mỗi cơ chế đều sinh ra để giải một lỗi cụ thể mà em tự đo thấy trong thực nghiệm, không thiết kế cảm tính.
- Pilot cho thấy Unshade trượt vì khớp 100% byte thô → đổi sang khớp từng phần + chuẩn hóa. Quét 523 thư viện Maven thấy 0/523 bị làm rối tên → ưu tiên chống đổi package & biên dịch lại. Thí nghiệm kho 855 JAR thấy gói bọc gây nhiễu → thêm chấm điểm riêng theo từng thư viện gốc. Thí nghiệm 3 scanner thấy tất cả bỏ qua trường `pedigree` → thêm xuất file VEX rời.

**7. Nếu kho dữ liệu tham chiếu không chứa thư viện cần tìm thì sao?**
- **Chốt:** Em tách rõ 2 trường hợp: **thiếu đúng phiên bản** và **thiếu cả thư viện**.
- *Thiếu đúng phiên bản:* Em đã thử rút 16 phiên bản đúng khỏi kho trên 30 JAR thật — hệ thống vẫn tìm đúng thư viện nhờ các phiên bản lân cận và nhờ kiểm tra mức hàm vẫn đạt **F1 1,00** trên OSV & Grype.
- *Thiếu cả thư viện:* Bộ săn thư viện ẩn sẽ không báo nhầm sang thư viện khác (đã thử 270 thư viện mới ngoài kho → 0 báo nhầm). Nếu người dùng đã có SBOM ban đầu, chế độ tự động (`verify`) vẫn tự tải bản vá và JAR biên trên Maven Central về kiểm tra CVE được.

**8. Nếu nhiều phiên bản thư viện có bytecode giống nhau thì sao?**
- **Chốt:** Hệ thống **không chọn bừa 1 phiên bản**, mà giữ lại cả **tập phiên bản ứng viên**.
- Nếu mọi phiên bản trong tập đều cùng lỗi hoặc cùng sạch theo OSV thì kết quả vẫn rõ ràng. Nếu tập ứng viên có lẫn cả bản lỗi lẫn bản vá, bước kiểm tra mức hàm sẽ phân xử trực tiếp trên hàm bị sửa; nếu vẫn không chắc chắn thì chuyển **CẦN RÀ SOÁT**.

**9. Nếu bytecode đã bị đổi package (relocation), cắt bớt (minimization) hoặc làm rối mã (obfuscation) thì sao?**
- **Đổi package:** Xử lý tốt vì bước chuẩn hóa xóa sạch tên đường dẫn package trước khi tính hash.
- **Cắt bớt class/hàm:** Xử lý tốt miễn còn tối thiểu 3 class và 10% thư viện (bắt 45/45 tập con trong pilot); nếu bị cắt mất hàm vá `readObject` vẫn phát hiện được.
- **Làm rối đổi toàn bộ tên:** Đây là **giới hạn rõ ràng** của phương pháp hiện tại (độ khớp về 0%), nhưng bộ phát hiện 3 tín hiệu nhận ra file bị làm rối (13/13 ca) và chuyển sang **CẦN RÀ SOÁT** để tránh báo an toàn sai.

---

### Nhóm C — Về thực nghiệm

**10. Ground truth (đáp án chuẩn) lấy từ đâu?**
- **Chốt:** Không tự gán tay theo cảm tính mà lấy từ nguồn công khai độc lập.
- Trên 135 biến thể tự dựng: biết chắc thư viện/phiên bản khi build, còn danh sách hàm lỗi trích tự động từ commit vá công khai (Vul4J, SAP Project KB, OSV).
- Trên 30 JAR & 79 JAR phát hành thật: đối chiếu từ `pom.xml`/`build.gradle` gốc trên Maven Central, bản tin lỗ hổng chính thức, Debian DSA/changelog, và kiểm tra **0 file trùng SHA-256** với kho tham chiếu.

**11. Tại sao chọn các baseline này?**
- **Chốt:** Để so công bằng với cả công cụ ngoài đời thực, công trình học thuật mới nhất và từng phần của chính mình.
- **Syft / Metadata:** đại diện công cụ tạo SBOM phổ biến nhất hiện nay.
- **Unshade (2026) & jNorm (2024):** 2 công trình học thuật sát đề tài nhất.
- **Khớp tham lam (không tách theo thư viện gốc) & chỉ ghi `pedigree` (không xuất VEX rời):** dùng để chứng minh rõ tác dụng của từng cơ chế em thêm vào.

**12. Làm sao biết kết quả khôi phục là chính xác?**
- **Chốt:** Em kiểm tra ở cả 3 tầng và cấm mọi cách "làm đẹp số liệu".
- (1) So từng thư viện tìm được với đáp án độc lập và đếm luôn số thư viện nhận dư; (2) đưa SBOM + VEX xuất ra chạy thật trên 3 công cụ **OSV-Scanner, Trivy, Grype** — nếu thiếu thư viện lỗi khiến scanner im lặng thì tính thẳng là bỏ sót; (3) thử rút 16 bản đúng khỏi kho và thử trên 83 bản phát hành chưa từng thấy ở thí nghiệm 120 CVE.

**13. Đóng góp của từng cơ chế trong thuật toán được kiểm chứng như thế nào?**
- **Chốt:** Em tách thử từng bước để thấy rõ con số tăng lên nhờ đâu:
  - Đổi từ khớp 100% (Unshade) sang khớp từng phần: F1 từ **0,20 → 0,74**.
  - Thêm chuẩn hóa bytecode Python thuần: F1 từ **0,74 → 0,86** (vượt jNorm Docker `0,84` và nhanh ~100×).
  - Thêm chấm điểm độc lập từng thư viện gốc: trên 30 JAR thật tìm thêm được **+8/20** thư viện bị gói bọc che mất.
  - Thêm kiểm tra mức hàm + file VEX rời: trên 79 JAR thật xóa sạch **6 → 0 báo nhầm** Debian backport trên cả 3 scanner.

**14. Có trường hợp nào baseline làm tốt hơn phương pháp của em không?**
- **Chốt:** **Có — ở 3 điểm cụ thể mà em ghi nhận thẳng:**
  1. *Độ sạch tuyệt đối:* Syft/Unshade có **0 thành phần nhận dư**, còn của em có 22 thành phần dư trên 12/79 JAR (chủ yếu ở fat JAR khổng lồ như `tika-app`).
  2. *Tốc độ trên JAR sạch có đủ metadata:* Đọc metadata chỉ mất ~0,12 giây/JAR, nhanh hơn phân tích bytecode (~1,25 giây/JAR).
  3. *Lỗi tương thích riêng của Trivy v0.76.2:* Khi bật cờ `--vex` của Trivy trên tập 79 JAR, Trivy tự phát sinh 3 ca bỏ sót không ổn định (trong khi OSV và Grype đều 0 bỏ sót).

---

### Nhóm D — Về đóng góp cá nhân & Vai trò của AI

**15. Em đã tự thiết kế những phần nào?**
- **Chốt:** Em nắm vai trò định hướng bài toán, thiết kế thí nghiệm và ra mọi quyết định kỹ thuật cốt lõi.
- Cụ thể: tách bài toán 2 tầng, tự đọc mã nguồn Unshade để tìm đúng nguyên nhân hỏng, chạy khảo sát 523 thư viện để chọn đúng trọng tâm, chủ động bỏ hướng học sâu/Docker khi thực nghiệm chứng minh cách nhẹ đã giải tốt, và thiết lập các quy tắc chấm chặt (0 trùng file kho, không che bỏ sót, chạy 3 scanner thật).

**16. Tại sao chọn phương pháp này thay vì học sâu (deep learning)?**
- **Chốt:** Vì thực nghiệm cho thấy phương pháp phân tích bytecode nhẹ đã đạt độ chính xác rất cao (**F1 0,99** trên pilot, **1,00** trên tập thật) mà còn có 3 ưu điểm học sâu khó có được:
  1. **Giải thích được rõ ràng:** chỉ ra đúng tên class, tên hàm nào khớp bản lỗi/bản vá.
  2. **Không cần huấn luyện lại khi có CVE mới:** chỉ cần tải patch về tạo chữ ký trong vài giây.
  3. **Nhẹ và nhanh:** chạy Python thuần trên laptop thường, không cần GPU hay Docker.

**17. AI đã hỗ trợ em ở những phần nào?**
- **Chốt:** Em dùng AI làm **trợ lý tăng tốc lập trình và soạn tài liệu**, còn việc kiểm chứng khoa học và làm chủ phương pháp là do em kiểm soát.
- AI hỗ trợ viết nhanh các phần code lặp/kỹ thuật chi tiết (đọc cấu trúc nhị phân file `.class`, khung web FastAPI/HTML của SBOM Studio, script tự động gọi 3 scanner, định dạng slide/Excel).
- Mọi bước kiểm tra tính đúng đắn đều do em kiểm soát: tự rà soát các lỗi phương pháp luận (bỏ vòng lặp chọn tay, tách CVE tranh chấp, sửa cách chấm bỏ sót), chạy lại 33 bài test và tự nắm luồng hoạt động của từng bước thuật toán.

---

## 4. Năm câu tự kiểm tra trước khi báo cáo (đóng màn hình, tự nói lại)

1. **Tôi đang giải quyết vấn đề gì?**
   → Công cụ quét SBOM Java bỏ sót thư viện bị gộp/đổi package và báo nhầm khi có bản vá backport không đổi số phiên bản → em đọc trực tiếp bytecode để vừa tìm thư viện ẩn vừa kiểm tra lỗ hổng ở mức hàm.
2. **Tại sao cách cũ chưa đủ?**
   → Syft chỉ đọc metadata nên bỏ sót; Unshade bắt khớp 100% byte thô nên trượt khi cắt class/biên dịch lại; jNorm chạy Docker quá chậm; các scanner công nghiệp bỏ qua thông tin bản vá trong SBOM nên cần file VEX rời.
3. **Tại sao tôi thiết kế hệ thống như vậy?**
   → Dùng Python thuần chuẩn hóa bytecode cho nhẹ và nhanh (~0,45s nạp kho SQLite), chấm điểm độc lập từng thư viện để không bị gói bọc che khuất, kiểm tra dấu vân tay từng hàm để biết còn lỗi hay đã vá, và xuất kèm file VEX cho từng scanner.
4. **Tôi có bằng chứng gì?**
   → 4 thí nghiệm chặt (0 trùng kho, chạy 3 scanner thật): Ablation 107 biến thể (**F1 0,99**), 30 JAR thật (**F1 1,00**, rút 16 bản đúng vẫn **1,00**), 79 JAR thật (tìm đủ **52/52** thư viện, đúng **5/5** Debian backport, OSV & Grype **F1 1,00** vs Syft `0,62`), tự động 120 CVE thật (**43/120** tự sinh chữ ký, **Recall 1,00** trên bản chưa thấy) + demo chạy thật & 33 test PASS.
5. **Tôi sẽ làm gì tiếp theo?**
   → Mở rộng thêm dữ liệu thật (Debian DSA & Spring Boot lên 200–300 JAR), xử lý nhiều nhánh phiên bản song song trong tự động hóa, giảm thành phần dư trên fat JAR lớn, và so sánh thêm với một công cụ kiểm tra bản vá Java (PPT4J/BScout) hoặc test khai thác PoV từ Vul4J.
