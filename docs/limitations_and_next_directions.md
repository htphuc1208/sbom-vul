# Hạn chế của đồ án và hướng nghiên cứu tiếp theo cho khôi phục SBOM

Ngày: 01/12/2026. Căn cứ: README, `docs/pilot_report.md`, `docs/progress_report_2026-11-30.md`, `docs/heldout_report.md`, và các bài liên quan đã đọc (liệt kê ở cuối). Phần "Hạn chế" là phân tích của người đánh giá từ tài liệu và số liệu có sẵn trong repo, chưa chạy lại thí nghiệm nào.

## 1. Đồ án đã chứng minh được gì (để biết phần nào chắc)

| Kết quả | Mức chắc chắn |
|---|---|
| Unshade (hash byte + khớp 100%) hỏng khi mất class, recompile, ProGuard. Hash byte + partial và jNorm + partial cứu được phần lớn trên biến thể tổng hợp. | Chắc trên 5 thư viện, 135 biến thể. Không suy rộng. |
| Kho tham chiếu lớn lên 855 JAR không làm tăng báo nhầm, trừ khi có bản sao giống hệt từng byte; luật `origin5` gỡ gần hết. | Chắc ở quy mô 855. Chưa thử 5.000–10.000. |
| Quyết định CVE theo mã lỗi ở mức method loại 29 FP do "thừa hưởng CVE qua container" và bắt được ProGuard xóa `readObject`. | Chắc nhưng chỉ trên 4 CVE, 40 method. |
| Trên 30 JAR thật: nhận dạng upstream 20/20, quyết định đúng 22/30, 0 FP, 0 FN, phân biệt được backport Debian. | Gợi ý tốt, chưa đủ để kết luận (xem 2.1). |

## 2. Hạn chế

Xếp theo mức ảnh hưởng tới kết luận của luận văn.

### 2.1. Công suất thống kê và độ tin cậy của kết quả held-out (nghiêm trọng)

- 11 ca dương, 11 ca đã vá, 8 đối chứng, 4 họ upstream, 5 cặp thành phần–CVE, một người gán nhãn. "0 FN" trên 11 ca dương chỉ cho cận trên 95% khoảng 27% (rule of three); recall 11/11 có cận dưới Wilson khoảng 0,74.
- **Cả 8 đối chứng bị chuyển rà soát** (không quyết định) do quy tắc code an toàn (`upstream not retrieved -> UNKNOWN`). Hệ thống không báo nhầm upstream nào (`0/8 spurious`), nhưng chưa định nghĩa điều kiện đủ để tự tin khẳng định `code_not_present` (sạch) mà không sợ sót mã biến đổi; 11 "âm" còn lại đều là bản đã vá.
- Độ phủ quyết định 22/30 (73%). So sánh với baseline chỉ có ý nghĩa ở cùng độ phủ; báo cáo đã làm (18/30) nhưng chênh lệch là **1 ca** (một FP Debian).
- Kho tham chiếu held-out (153 JAR) được chọn có chủ đích gồm các bản upstream lân cận. Thử bỏ 16 bản đúng thì quyết định vẫn đúng, nhưng tập ứng viên chỉ chứa phiên bản thật ở 5/20 và chốt đúng duy nhất ở 0/20. Tức là **nhận dạng phiên bản gần như không làm được khi kho thiếu bản**, còn quyết định CVE đúng nhờ bằng chứng method.

### 2.2. Kết quả chính "nhận dạng quan hệ" còn yếu

- Quan hệ đủ cả GAV của gói phân phối và upstream chỉ đúng **3/20**. 16/28 JAR Maven thiếu `pom.properties` của gói ngoài.
- Báo cáo held-out tự kết luận *dừng* hướng matcher tổng quát theo tiêu chí đã chốt. Vậy phần "khôi phục SBOM" (tạo ra danh sách thành phần có danh tính đầy đủ) hiện là phần yếu nhất, trong khi phần "quyết định CVE" mạnh hơn. Cần quyết định rõ luận văn bảo vệ điều nào.
- Còn một cải thiện rẻ chưa đưa vào bản chốt: dùng `Implementation-Title` + POM nhúng lấy thêm 5 ca.

### 2.3. Dữ liệu ground truth: nhỏ, thủ công và có nguy cơ vòng lặp

- Pilot: 5 thư viện, 4 CVE không tranh chấp, biến thể do chính pipeline dựng. 40 method của Experiment 3 được trích tự động từ `git diff` bằng bộ phân tích đếm ngoặc (`pilot/vulnevidence.py`), còn danh sách method ở tập held-out được đối chiếu thủ công (`pilot/heldout_cases.json`). Dù trích tách độc lập ở Exp 3, số lượng 4 CVE vẫn quá nhỏ và parser đếm ngoặc chưa đủ chắc để mở rộng.
- Danh sách fix commit/method là **điểm nghẽn mở rộng**: với mỗi CVE phải có fix commit, xác định method bị chạm, dựng dạng trước/sau vá. Chưa có bằng chứng quy trình này tự động hóa được cho phần lớn advisory Maven của OSV.
- Ca snakeyaml (CVE bị upstream và Debian coi là false positive) cho thấy ground truth "có mã lỗi" phụ thuộc định nghĩa.
- Bộ `Vul4J` (có PoV) chưa được dùng để làm nhãn độc lập.

### 2.4. Công bằng khi so với Unshade và các baseline

- Recall `0,13` của Unshade tính trên mọi biến thể, kể cả các biến thể nó **không được thiết kế để xử lý** (tập con, recompile, ProGuard). Bài Unshade tự nêu nó chỉ xử lý 3 kiểu (rebundle không relocate, bare uber-JAR, relocated uber-JAR) và không xử lý patched/recompiled, obfuscation, minimization tùy chỉnh. Cần báo kết quả riêng trên phạm vi thiết kế để không bị đọc là "bắt bẻ".
- Kho mặc định của Unshade chỉ gồm bản bị ảnh hưởng theo OSV; pilot dùng kho có cả bản lân cận và bản vá, nên so sánh là "hệ thống mới có kho giàu hơn" chứ không thuần là "thuật toán tốt hơn". Cần ablation tách hai yếu tố.
- jNorm chạy qua driver riêng (có 2 bước hậu xử lý) nên là "jNorm như một fingerprint", không phải tái lập bài jNorm.
- **Chưa có baseline về patch presence test cho Java** (BScout, PPT4J, PScan; lưu ý PS3 ở ICSE 2024 là cho C/C++, không phải Java). Experiment 3 và held-out thực chất gần với bài toán patch presence, nên cần tách rõ vai trò nguồn sinh VEX cắm rời (pluggable) hoặc so với baseline Java phù hợp.
- Chưa so với Jaralyzer, bài cùng hướng bytecode-centric, và chưa so end-to-end với OSV-Scanner/Trivy/Grype trên cùng dữ liệu.

### 2.5. Phạm vi biến đổi và khung mẫu

- Chỉ có Maven Shade và ProGuard 7.10 (một cấu hình xấu nhất: chỉ giữ `App.main`). Chưa có Gradle Shadow, jarjar, Spring Boot nested JAR (dạng phổ biến nhất ngoài đời), R8, GraalVM, multi-release JAR.
- **Đo obfuscation 0/523 lấy mẫu từ thư viện phổ biến**, nhưng bài toán hidden dependency nằm chủ yếu ở *ứng dụng* và fat JAR (Unshade lấy 1.808 dự án GitHub ≥ 500 sao). Khung mẫu lệch khỏi quần thể cần suy luận; bộ phát hiện chỉ bắt đổi tên (bỏ sót shrink/optimize giữ tên). Kết luận "obfuscation không đáng làm" mới chỉ vững cho thư viện, chưa cho ứng dụng.
- Chỉ Java JAR; ngoài phạm vi: Android (AAR/DEX), Kotlin/Scala đặc thù, native, hệ sinh thái khác.

### 2.6. Định vị đóng góp và RQ

- Pilot tự loại 3 đóng góp ban đầu (nhận dạng khi mất mã, bền với recompile, chọn phiên bản theo bản vá) vì baseline rẻ đã đủ. Điều kiện đổi hướng đã ghi ("IDF đã giải được thì RQ2 không còn chỗ") **gần như đã xảy ra** ở Experiment 1: `origin5` đạt 113/113 không có thành phần lạ. Do đó RQ2 (neural reranking) hiện không có bằng chứng ủng hộ; giữ nó là rủi ro.
- Phần còn lại là: đo mức tác động của wrapper trong kho, đo bất đồng giữa metadata phiên bản và trạng thái vá, và biểu diễn bất định/bằng chứng trong SBOM. Hai bài gần đây (Rasheed et al. về hidden dependency và component variant; Unshade) đã chiếm một phần định vị, nên cần nêu một điểm khác biệt đo được.

### 2.7. Khoảng cách giữa mã nghiên cứu và sản phẩm

- SBOM Studio chỉ nối kho S1 (20 JAR) và tra OSV theo tọa độ; chưa có quyết định method, chưa xuất CycloneDX `pedigree`/`evidence`/VEX. Năng lực thực của app thấp hơn nhiều so với thí nghiệm (S3: 855 JAR).
- Chưa có đánh giá người dùng, chưa có kiểm tra "SBOM đã làm giàu" có làm các scanner xử lý khác đi hay không.
- Hạng mục kỹ thuật: nhiều thư mục (`studio/`, `ui/`, `docs/heldout_report.md`, `pilot/heldout.py`, kết quả held-out) đang untracked và chưa commit; `.gitignore` bỏ `pilot/work/` nên dữ liệu held-out chỉ tái lập được qua lệnh tải lại; phụ thuộc image Docker có ID cố định, commit SootUp `4a53a8b182`, Unshade `b39cc3a`.

## 3. Hướng nghiên cứu tiếp theo cho khôi phục SBOM

### Bối cảnh tài liệu (đã đọc abstract hoặc trang tóm tắt, chưa đọc toàn văn)

- **Unshade** ([arXiv 2601.23020](https://arxiv.org/abs/2601.23020)): 1.808 dự án, 49,7% chứa dependency lỗ hổng bị sửa đổi, 7.712 CVE mà quét metadata bỏ sót. Không xử lý bản vá/recompile, obfuscation, minimization tùy chỉnh; phụ thuộc OSV.
- **Hidden Dependencies and Component Variants** ([arXiv 2604.21278](https://arxiv.org/html/2604.21278)): Grype, Trivy, CVE-Bin-Tool, OSV-Scanner xử lý VEX không nhất quán; **tất cả đều không dùng `pedigree.variants` của CycloneDX**. Làm giàu bytecode giải được ca tĩnh, còn reflection/dynamic dispatch cần phân tích sâu hơn.
- **Jaralyzer** ([doi 10.1145/3744916.3773151](https://doi.org/10.1145/3744916.3773151)): phát hiện dependency lỗ hổng ở mức bytecode, 35 TP duy nhất / 4 FP so với Eclipse Steady 7 / 33.
- **PScan** ([ICSE 2026](https://conf.researchr.org/details/icse-2026/icse-2026-research-track/274/Beyond-Fuzzy-Matching-Constraint-Guided-Patch-Presence-Testing-for-Obfuscated-Java-B)) và **PPT4J** ([ICSE 2024](https://arxiv.org/pdf/2312.11013.pdf)): patch presence test cho Java (PScan chịu được obfuscator thương mại, accuracy 97,1%). *(Đính chính: **PS3** ở ICSE 2024, `10.1145/3597503.3639134`, là cho binary **C/C++** bằng symbolic emulation, chỉ liên quan ở ý tưởng chữ ký ngữ nghĩa.)*
- **TIVER** ([ICSE 2025](https://dl.acm.org/doi/10.1109/ICSE55347.2025.00188)): "adaptive version" ở mức function cho C/C++; 67% thành phần có nhiều phiên bản. Là mẫu phương pháp cho việc trả về *tập* phiên bản.
- **JBomAudit** ([NDSS 2025](https://www.ndss-symposium.org/wp-content/uploads/2025-322-paper.pdf)): 25.882 SBOM Java, trung bình 6,18 dependency bị thiếu mỗi SBOM.
- **Implicit, Yet Impactful** ([arXiv 2608.16262](https://arxiv.org/abs/2608.16262)): 34,12% mẫu có implicit dependency; khác với shaded hidden dependency, nhưng liên quan đến SBOM thiếu.
- **Backport của distro** (nghiên cứu SBOM/VEX của nhóm QCRI — *lưu ý: URL blog cụ thể `seven-installs-one-cve` chưa xác minh được trên web, cần kiểm tra lại trước khi trích*): hash trong SBOM không giúp vì advisory chỉ có dải phiên bản; đặc biệt khi JAR của distro rời khỏi ngữ cảnh `dpkg`, các scanner Maven bị đánh lừa bởi tọa độ upstream trong `pom.properties`. Đây là khoảng trống.
- Hopper "Fifty Shades of JAR" (báo cáo của hãng, không bình duyệt): >231K gói chứa shaded dependency. Chỉ dùng làm động lực.

### Đề xuất, xếp theo (giá trị / công sức)

**H1. Luận điểm trung tâm đề xuất: "Khôi phục SBOM có bằng chứng và biết từ chối"**

Giữ phần mạnh nhất đã đo được (quan hệ nguồn gốc theo GA, bằng chứng method, 3 trạng thái) và đo nó bằng **đường cong risk–coverage** thay cho một con số recall. Đây là cách trình bày chính thức hóa trạng thái "không xác định" và làm cho so sánh với Unshade/baseline công bằng (cùng độ phủ). Bỏ RQ neural reranking khỏi lõi, chỉ để lại như phần mở rộng có điều kiện.

RQ gợi ý (viết lại):
- RQ1: Nhận dạng quan hệ gói phân phối ↔ upstream suy giảm thế nào theo thành phần kho tham chiếu (wrapper, bản sao, thiếu phiên bản) và theo công cụ build?
- RQ2: Metadata phiên bản và trạng thái vá bất đồng bao nhiêu trong artifact thật (nhà phân phối, shaded), và bằng chứng method giảm sai lệch bao nhiêu ở cùng độ phủ?
- RQ3: Một SBOM làm giàu (CycloneDX 1.6 `evidence`/`pedigree`/VEX) có thay đổi kết quả của scanner phổ biến không?

**H2. Cải thiện danh tính gói phân phối bằng tín hiệu rẻ (1–2 tuần)**

Vấn đề: chỉ 3/20. Hướng:
- Tra SHA-1/SHA-256 của chính JAR trong Maven Central (nhận đúng GAV khi artifact chưa bị sửa).
- Đọc dấu vết build: `META-INF/maven/*/dependency-reduced-pom.xml`, `META-INF/DEPENDENCIES`, `NOTICE/LICENSE` gộp của Shade, `Bundle-SymbolicName`, `Implementation-Title`/`Automatic-Module-Name`, Spring Boot `BOOT-INF/lib`, Gradle module metadata.
- Học **quy tắc relocate** (tiền tố package → GA) từ cấu hình `<relocations>` của POM trên Maven Central để dùng làm tiên nghiệm cho kho tham chiếu.
- Chốt bằng đo: số ca đúng GAV tăng bao nhiêu, và sai ở đâu. Không dùng học sâu; đây là phần thực chứng dễ có kết quả nhất.

**H3. Đo quy mô lớn trên artifact thật, ground truth lấy từ nguồn độc lập (đóng góp thực nghiệm chính)**

- **Debian Java packages**: Debian Security Tracker/DSA cho biết bản đã vá theo từng gói, nên có nhãn trạng thái vá **ở quy mô lớn mà không cần gán tay** (thay cho 2 JAR Debian hiện nay). Đo: bao nhiêu gói có tọa độ Maven trong JAR trùng bản upstream bị ảnh hưởng nhưng thực ra đã vá, và bằng chứng method phân biệt được bao nhiêu. Chưa có khảo sát quy mô lớn có bình duyệt, nên có thể có đóng góp riêng.
- **Shaded/fat JAR thật**: Maven Central (JAR có `dependency-reduced-pom.xml`), Spring Boot jar từ GitHub Releases, cho nhãn từ POM/Gradle build. Mục tiêu tối thiểu: ≥ 300 JAR, ≥ 10 họ upstream, 2 người gán nhãn độc lập và báo Cohen's κ.
- Đo hiện tượng "wrapper che upstream" (đã thấy 8/20 ở 2 họ) trên nhiều kho khác nhau và nhiều họ hơn.

**H4. Tự động hóa kho bằng chứng "fix → method" và so với patch-presence baseline**

- Đo: bao nhiêu advisory Maven trong OSV/GHSA có fix commit phân giải được, chạm method Java, và dựng được dạng trước/sau vá (Project KB, Vul4J để có PoV).
- Chạy PPT4J/BScout (và PScan nếu chạy được) làm baseline trên cùng tập, báo độ phủ và độ chính xác ở cùng điều kiện. Nếu hệ thống không hơn, vẫn là kết quả trung thực: đóng góp là tích hợp với nhận dạng thành phần.
- Nâng "không xác định": jNorm theo từng method, hoặc chữ ký ngữ nghĩa kiểu PS3, cho ECJ/ProGuard optimize.

**H5. Đánh giá end-to-end qua scanner và xuất SBOM**

- Xuất CycloneDX 1.6 với `evidence.identity`, `pedigree.patches`, VEX; đưa vào Grype, Trivy, OSV-Scanner, Dependency-Track và đo: số cảnh báo đúng/sai trước và sau làm giàu.
- Bài 2604.21278 cho thấy các scanner bỏ qua `pedigree.variants`; câu hỏi mở là **biểu diễn nào scanner thật sự dùng** (ví dụ khai báo thành phần riêng với PURL của upstream cộng VEX thay vì `pedigree`). Có thể ra kết quả thực dụng.

**H6. Làm tiếp khi còn thời gian (ưu tiên thấp)**

- Đo lại obfuscation/shrink trên *ứng dụng* (fat JAR, Spring Boot), vì khung mẫu hiện tại là thư viện. Chỉ làm nếu H3 cho thấy shrink/optimize xuất hiện nhiều.
- Reachability (Jaralyzer, ViperScan) để xếp hạng mức ưu tiên cảnh báo; lệch khỏi "khôi phục SBOM" nên chỉ để như hướng mở.
- Học sâu: chỉ giữ nếu error analysis của H3/H4 chỉ ra phần dư mà fingerprint + bằng chứng method không giải được (ví dụ ECJ/R8 làm đổi thân method). Cần baseline IDF/jNorm-theo-method trước khi train bất kỳ mô hình nào.

### Lộ trình gợi ý

| Giai đoạn | Việc | Sản phẩm | Điều kiện dừng/đổi hướng (chốt trước) |
|---|---|---|---|
| 1 | Commit mã hiện có; H2 (danh tính gói ngoài) | Số ca đúng GAV trên held-out cũ, báo cáo hậu nghiệm nêu rõ | Nếu không vượt 3/20 rõ rệt (≥ 10/20) thì ghi là hạn chế, không tiếp |
| 2 | H3: dựng bộ dữ liệu ≥ 300 JAR, nhãn độc lập (Debian + shaded) | Dataset + hướng dẫn gán nhãn + κ | κ < 0,6 thì làm lại quy trình nhãn |
| 3 | Chạy hệ thống + baseline (Unshade, patch-presence) ở cùng độ phủ, risk–coverage | Báo cáo kết quả chính | Chốt trước ngưỡng "hơn baseline" |
| 4 | H4 (tự động hóa kho) và H5 (xuất SBOM, đánh giá scanner) | Công cụ hoàn chỉnh + kết quả end-to-end | — |

### Rủi ro cần nói thẳng

- Nếu H3 cho thấy hệ thống không hơn baseline rẻ ở cùng độ phủ trên dữ liệu thật, luận văn nên định vị thành **nghiên cứu thực nghiệm và công bố bộ dữ liệu** (hướng E trong pilot), không phải đề xuất phương pháp mới.
- Công trình cạnh tranh ra rất nhanh (Unshade 01/2026, Rasheed 04/2026, Implicit 08/2026); nên kiểm tra lại trước khi chốt định vị.
- Nhiều tài liệu ở trên chỉ mới đọc phần tóm tắt; con số trích cần kiểm lại với bản đầy đủ trước khi đưa vào luận văn.
