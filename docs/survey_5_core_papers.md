# Tổng quan & Phân tích Chuyên sâu 5 Bài báo Khoa học Lõi (Đọc Toàn văn)

- **Sinh viên:** Hoàng Tấn Phúc (MSSV: `20235189` – KHMT 02 – K68)
- **Học phần:** IT3940 – Project 3 · **GVHD:** TS. Vũ Thị Hương Giang
- **Ngày hoàn thành:** 08/12/2026
- **Nguồn văn bản gốc:** Toàn bộ 5 tệp PDF toàn văn lưu tại thư mục [`Tài liệu/`](../Tài%20liệu/) (xem [`Tài liệu/DANH_MUC.md`](../Tài%20liệu/DANH_MUC.md)).

> **Mục đích tài liệu này:** Giúp nắm chắc 100% **cách làm thật sự** (kiến trúc, thuật toán, biểu diễn trung gian, công thức, thực nghiệm gốc) và **điểm gãy / hạn chế cụ thể** của 5 công trình trụ cột trong lĩnh vực khôi phục SBOM & xác minh lỗ hổng Java Bytecode, từ đó định vị chính xác phần kế thừa và phần cải tiến của đồ án `recovery_sbom2` (`sbom-proof`).

---

## Bức tranh toàn cảnh: 5 bài báo ghép lại thành chuỗi bài toán thế nào?

Hệ sinh thái nghiên cứu Java Supply Chain Security (2024–2026) xoay quanh **3 tuyến chính** mà 5 bài báo lõi đại diện đầy đủ:

1. **Bộ ba công trình của nhóm Paderborn University + SAP Security Research** (cùng 5 tác giả: *Stefan Schott, Serena Elisa Ponta, Wolfram Fischer, Jonas Klauke, Eric Bodden*):
   - **jNorm (ECOOP 2024):** Chuẩn hóa bytecode Java qua Jimple để triệt tiêu nhiễu do khác phiên bản `javac` / target level.
   - **Jaralyzer (ICSE 2026):** Dùng jNorm + Code Property Graph (CPG triplets) để quét lỗ hổng trực tiếp trên bytecode cho cả 4 kiểu biến đổi (Type 1–4 của Dann et al.).
   - **Unshade (arXiv 01/2026):** Bỏ qua CPG nặng nề, dùng XXHash3 class-level siêu nhanh để phát hiện thư viện bị gộp (re-bundle) và đổi package (re-package) trong 1.808 dự án GitHub, rồi bổ sung vào SBOM để OSV-Scanner quét lại.
2. **Tuyến kiểm tra bản vá mức hàm cho Java (ZJU / PolyU / SMU):**
   - **PPT4J (ICSE 2024):** Kiểm tra chính xác một bản vá bảo mật (fix commit) đã được áp vào binary Java hay chưa bằng cách lọc thay đổi ngữ nghĩa trên AST (Spoon) rồi gióng hàng đặc trưng với bytecode (ASM + LCS + bầu chọn có trọng số).
3. **Tuyến khoảng trống tiêu thụ SBOM/VEX ở các công cụ SCA thực tế (Victoria Univ. of Wellington):**
   - **Rasheed et al. (arXiv 04/2026):** Chứng minh bằng thực nghiệm đối chứng rằng các scanner hàng đầu (Trivy, Grype, OSV-Scanner, CVE-Bin-Tool) **bỏ qua `pedigree.variants` của CycloneDX** và **xử lý OpenVEX sai lệch** (không tắt cảnh báo hoặc tắt quá tay).

> **Lưu ý đính chính quan trọng sau khi đọc toàn văn** (so với các bảng tóm tắt sơ lược trước đây trong `docs/related_papers.xlsx`):
> 1. **Unshade** có đủ **5 tác giả** (gồm cả *Jonas Klauke*, cùng nhóm với jNorm và Jaralyzer).
> 2. **jNorm (bài ECOOP 2024)** chỉ nghiên cứu trình biên dịch `javac` (Oracle JDK, Amazon Corretto, Eclipse Adoptium — JDK 5–8, 11, 17), **không** đánh giá hay chuẩn hóa trình biên dịch ECJ (Eclipse JDT), và bản báo cáo ECOOP 2024 cài đặt trên **Soot** (sau này bản repo GitHub `jnorm-tool` dùng trong Jaralyzer mới chuyển sang **SootUp**).
> 3. **Rasheed et al. (arXiv 2604.21278)** thiết kế Study I và Study II là **micro-benchmark có kiểm soát** nhằm kiểm định tính nhất quán (consistency) khi scanner đọc SBOM/VEX, không phải thí nghiệm đo accuracy quy mô lớn.
> 4. **LibScout (CCS 2016)** có đúng **3 tác giả** (*Michael Backes, Sven Bugiel, Erik Derr* — bảng cũ ghi dư *Christian Hammer*). **Dann et al. (IEEE TSE 2021)** có DOI chính xác là `10.1109/TSE.2021.3101739`.

---

## Bài 1: Unshade (arXiv:2601.23020 — 01/2026)

- **Tệp PDF:** [`arXiv2026_Unshade.pdf`](../Tài%20liệu/arXiv2026_Unshade.pdf) (9 trang)
- **Tựa đề:** *Uncovering Hidden Inclusions of Vulnerable Dependencies in Real-World Java Projects*
- **Tác giả:** Stefan Schott, Serena Elisa Ponta, Wolfram Fischer, Jonas Klauke, Eric Bodden (Paderborn Univ., SAP Labs/SE, Fraunhofer IEM)
- **Mã nguồn công khai:** https://github.com/stschott/unshade *(đã có sẵn trong `third_party/unshade/`)*

### 1.1. Bài toán & Phân loại biến đổi (Taxonomy của Dann et al., TSE 2021)
Các công cụ SCA theo metadata (OSV-Scanner, Dependabot, OWASP DC) mù trước các thư viện bị nhúng ẩn trong một JAR khác. Unshade kế thừa phân loại 4 kiểu sửa đổi dependency của Dann et al. (2021):
- **Type 1 (Patched / Recompiled):** Fork mã nguồn, tự vá và biên dịch lại.
- **Type 2 (Uber-JAR / Re-bundled):** Gộp nhiều thư viện vào 1 JAR, giữ nguyên metadata và bytecode gốc.
- **Type 3 (Bare Uber-JAR):** Gộp nhiều thư viện vào 1 JAR nhưng **xóa sạch metadata** (`pom.xml`, `META-INF`).
- **Type 4 (Re-packaged Uber-JAR / Shaded):** Gộp nhiều thư viện và **đổi tên package** (ví dụ qua Maven Shade Plugin / ASM), làm thay đổi toàn bộ FQN trong chữ ký lớp, trường, hàm và tham chiếu bytecode.

**Phạm vi Unshade tự khoanh vùng:** Chỉ xử lý **Type 2, Type 3 và Type 4**. Tác giả nêu rõ **không** xử lý Type 1 (biên dịch lại / tự vá), **không** xử lý mã bị làm rối (obfuscated) và **không** xử lý JAR bị cắt tỉa lớp (minimized/shrunk).

### 1.2. Cách họ làm chi tiết (Kiến trúc 2 giai đoạn)
1. **Giai đoạn 1 — Xây dựng cơ sở tri thức (Import stage):**
   - Đọc toàn bộ advisory hệ sinh thái Maven từ cơ sở dữ liệu **OSV** (mốc 12/08/2025: 5.557 advisory → tải về **94.903 tệp JAR** của các phiên bản bị lỗi từ Maven Central, tổng cộng **81.689.087 tệp `.class`**, trung bình 860 class/JAR).
   - Với mỗi tệp `.class`, tính **2 giá trị băm XXHash3 128-bit**:
     - **Qualified hash ($Q$):** Băm trực tiếp byte thô của tệp `.class` (giữ nguyên tên package).
     - **Unqualified hash ($U$):** Dùng thư viện **ASM** để gọt sạch toàn bộ tiền tố package khỏi mọi FQN trong `.class` trước khi băm (giúp bất biến với thao tác đổi tên package của Maven Shade).
   - Mỗi artifact lỗi trong KB được lưu bằng dấu vân tay $F = (A, Q, U)$, trong đó $A$ là tọa độ Maven (GAV).
2. **Giai đoạn 2 — Quét và làm giàu SBOM (Scan stage):**
   - Nhận đầu vào là **một SBOM có sẵn** (CycloneDX hoặc SPDX) của dự án Maven.
   - Tải tệp JAR của từng dependency đã khai báo trong SBOM, trích tập băm $(Q_{\text{scan}}, U_{\text{scan}})$.
   - So khớp bằng phép **chứa tập con chính xác (exact subset inclusion)**:
     - Nếu $Q_{\text{KB}} \subseteq Q_{\text{scan}}$ → kết luận chứa thư viện lỗi kiểu **re-bundled** (Type 2/3).
     - Nếu $U_{\text{KB}} \subseteq U_{\text{scan}}$ → kết luận chứa thư viện lỗi kiểu **re-packaged** (Type 4).
   - Chèn trực tiếp các tọa độ GAV vừa tìm được vào SBOM gốc, sau đó chạy lại **OSV-Scanner v2.2.2** trên SBOM đã bổ sung.

### 1.3. Thực nghiệm & Số liệu gốc từ bài báo
- **Tập dữ liệu:** 1.808 dự án Java Maven phổ biến trên GitHub (>500 sao, bộ SEART).
- **Kết quả chính:**
  - **899 / 1.808 dự án (49,7%)** chứa ít nhất 1 thư viện lỗ hổng bị ẩn bên trong 3.641 artifact đóng gói gộp.
  - Phát hiện 19.052 lượt nhúng thô → sau khi gom nhóm các phiên bản có bytecode giống hệt nhau còn **7.680 lượt nhúng duy nhất**: trong đó **5.847 (76,1%)** là re-bundled và **1.833 (23,9%)** là re-packaged.
  - Top 10 thư viện chiếm 51,1% số ca (đứng đầu là `netty-codec-http` 7,6%, nhóm `tomcat-coyote/catalina/util/websocket`, `netty-codec-haproxy`, `commons-lang3`, `log4j-1.2.17`, `netty-common`, `bcprov-jdk15to18`).
  - OSV-Scanner trên SBOM đã làm giàu phát hiện thêm **102.823 lượt cảnh báo** tương ứng **7.712 CVE duy nhất mới** mà quét metadata thuần bỏ sót.
- **Tốc độ (máy Xeon 4 nhân, cache cục bộ):** Sinh SBOM trung bình 18,2s (trung vị 6,6s); Unshade trung bình **16,4s** (trung vị 13,6s, tối đa 148,6s); chạy OSV-Scanner chỉ tăng từ 3,2s lên 3,6s.

### 1.4. Hạn chế / Điểm gãy cụ thể
1. **Phép chứa tuyệt đối 100% ($Q_{\text{KB}} \subseteq Q_{\text{scan}}$ / $U_{\text{KB}} \subseteq U_{\text{scan}}$) cực kỳ mong manh:** Chỉ cần dự án bật `minimizeJar` (Maven Shade xóa 1 class không dùng), hoặc biên dịch lại bằng JDK khác, hoặc sửa 1 dòng vá bảo mật cục bộ (Type 1 / Debian backport) thì toàn bộ điều kiện tập con bị phá vỡ và Unshade trượt hoàn toàn.
2. **Kho tri thức chỉ chứa bản bị lỗi theo OSV:** Không nạp các phiên bản sạch/đã vá, nên không thể phân biệt thư viện đã vá cục bộ (backport) hay bản lân cận không dính lỗi.
3. **Không quét trực tiếp fat JAR độc lập không có SBOM:** Bắt buộc phải có SBOM Maven đầu vào rồi tải từng dependency về quét; cũng không xử lý bài toán wrapper/container bị che bóng khi kho có nhiều phiên bản.
4. **Không xác minh lỗ hổng ở mức hàm và không sinh VEX / phân tích reachability:** Chính tác giả thừa nhận trong Threats to Validity rằng có thành phần lỗi trong SBOM không có nghĩa là đoạn mã lỗi thực sự tồn tại nguyên trạng hay có thể chạm tới.

### 1.5. Đồ án của ta kế thừa & cải tiến thế nào?
- **Kế thừa:** Dùng trực tiếp mã nguồn `third_party/unshade/` làm baseline công bằng (đánh giá riêng trong phạm vi thiết kế Type 2–4 và ngoài phạm vi như minimize/recompile/backport), và kế thừa ý tưởng băm bỏ package (unqualified).
- **Cải tiến:** Chuyển từ băm byte class khớp 100% sang **băm thân method đã chuẩn hóa thuần Python + khớp từng phần có phạm vi theo GA (Per-GA scoped) + Relocation-Prefix Coherence + Automatic Container Suppression**, vừa chịu được `minimizeJar`, `recompile`, `backport`, vừa quét trực tiếp fat JAR/WAR/Spring Boot không cần SBOM đầu vào hay Docker.

---

## Bài 2: jNorm (ECOOP 2024 — LIPIcs Vol. 313, Art. 37)

- **Tệp PDF:** [`ECOOP2024_jNorm.pdf`](../Tài%20liệu/ECOOP2024_jNorm.pdf) (29 trang)
- **Tựa đề:** *Java Bytecode Normalization for Code Similarity Analysis*
- **Tác giả:** Stefan Schott, Serena Elisa Ponta, Wolfram Fischer, Jonas Klauke, Eric Bodden
- **Mã nguồn công khai:** https://github.com/stschott/jnorm-tool *(đã có sẵn trong `third_party/jnorm-tool/` cùng `third_party/sootup/`)*

### 2.1. Bài toán & Phát hiện cốt lõi
Cùng một mã nguồn Java nhưng biên dịch bằng phiên bản JDK hoặc cờ `--target` khác nhau sẽ sinh ra bytecode khác nhau rất lớn về mặt cú pháp (dù tương đương ngữ nghĩa). Kết quả đo thực tế của jNorm: **chỉ riêng việc đổi target level từ Java 8 sang Java 11 đã làm 46,19% số tệp `.class` khác nhau về byte!** Điều này khiến mọi phương pháp băm trực tiếp bytecode hoặc so khớp tương đồng đơn giản thất bại khi gặp re-compilation (Type 1).

### 2.2. Cách họ làm chi tiết (Pipeline 4 bước + 16 lớp khác biệt trình biên dịch)
Bài báo thực hiện nghiên cứu thủ công trên 5 thư viện phổ biến (`commons-io`, `commons-lang`, `jackson-databind`, `SLF4J`, `Guava`) với `javac` của Oracle JDK, Amazon Corretto và Eclipse Adoptium (JDK 5–8, 11, 17), rút ra **16 lớp khác biệt biên dịch (N1–N16)** rồi xây dựng pipeline 4 bước trên khung phân tích **Soot** *(sau này bản `jnorm-tool` nâng cấp sang **SootUp**)*:

1. **Bước 1 — Chuyển sang biểu diễn trung gian Jimple:** Đưa hơn 200 lệnh Java bytecode về đúng **15 câu lệnh 3 địa chỉ** (three-address IR) có giữ kiểu dữ liệu, đồng thời tự động lược bỏ một phần nhiễu metadata lớp lồng nhau (nested class modifiers/ordering).
2. **Bước 2 — 8 phép tối ưu chuẩn của Soot:** Copy propagation, Constant propagation & folding, Dead assignment elimination, Conditional branch folding, Unconditional branch folding, Unreachable code elimination, Null check elimination, Unused local elimination.
3. **Bước 3 — Biến đổi 16 lớp khác biệt biên dịch (N1–N16):** Nguyên tắc thiết kế là **luôn quy về dạng chứa ít thông tin hơn** (vì không thể tự suy ngược thông tin bị mất khi chỉ có bytecode; mục tiêu là so khớp tương đồng chứ không cần bytecode chạy lại được):
   - **Nhóm đổi phiên bản JDK (N1–N10):** `N1` xóa synthetic/bridge methods; `N2` đổi phép cộng số âm thành phép trừ; `N3` quy `CharSequence.toString()` về `Object.toString()`; `N4` xóa khối catch rỗng dư trước JDK8; `N5` gộp các `StringBuilder.append` hằng liên tiếp; `N6` quy `Objects.requireNonNull` trong method reference (`::`) về `Object.getClass()`; `N7` chuẩn hóa kiểu trả về của lớp con `java.nio.Buffer`; `N8` xóa exception handler dư trong `try-with-resources`; `N9` xóa `checkcast` trùng lặp (bug JDK cũ); `N10` chuẩn hóa khởi tạo `enum` trong `<clinit>`.
   - **Nhóm đổi target level (N11–N16):** `N11` kiểm tra null khi khởi tạo lớp lồng nhau; `N12` **quy chuỗi `StringBuilder.append` (target 8) sang mẫu `invokedynamic makeConcatWithConstants` (target 11+)**; `N13` bỏ bridge method để quy về Nest-based access control (Java 11+); `N14` đổi `invokespecial` gọi hàm private sang `invokevirtual`; `N15` xóa lớp ẩn danh rỗng khi khởi tạo inner class; **`N16` (Chế độ Aggressive — mặc định TẮT):** xóa toàn bộ lệnh `checkcast` vì trình biên dịch tự thêm/bớt kiểm tra kiểu không theo quy luật cố định giữa các JDK.
4. **Bước 4 — Chuẩn hóa tên biến cục bộ (Standardization):** Xóa biến cục bộ không dùng, sắp xếp lại khai báo theo thứ tự sử dụng (usage order) và đặt tên lại đồng nhất theo `<type><index>`.

### 2.3. Thực nghiệm & Số liệu gốc từ bài báo
- **Tập dữ liệu:** 320 dự án Java Maven phổ biến trên GitHub (lọc từ top 1.000 sao tháng 08/2023, bỏ non-Maven và build không tất định).
- **RQ1 (Ảnh hưởng hãng JDK — Oracle vs Amazon Corretto vs Eclipse Adoptium):** **0% khác biệt** khi cùng phiên bản JDK và target level.
- **RQ2 (Đổi phiên bản JDK — trên Oracle JDK):**
  - `JDK 7 → 8` (29 dự án): Bytecode thô lệch **13,13%** file (1.058/8.060) → Normalized còn **0,30%** (24/8.069).
  - `JDK 8 → 11` (98 dự án): Bytecode thô lệch **17,68%** file (8.068/45.625), 2,45% method → Normalized còn **1,65%** file / 0,32% method → Aggressive còn **0,65%** file / **0,10%** method.
  - `JDK 11 → 17` (91 dự án): Bytecode thô lệch **23,77%** file (13.936/58.623) → Normalized còn **0,15%** → Aggressive còn **0,10%**.
  - Kết luận: Giảm tới **99%** khác biệt mức file và **97%** mức method.
- **RQ3 (Đổi Java target level trên JDK 11):**
  - `Target 8 → 11` (80 dự án): Bytecode thô lệch tới **46,19%** file (13.260/28.709), **8,61%** method (25.301/293.804), 3.677 method rời rạc (disjunct) → Normalized còn **0,26%** file (110/42.690), 0 method rời rạc → Aggressive giảm hơn **99,3%** khác biệt mức file và **99,6%** mức method (từ 25.301 xuống 115 method).
- **RQ4 (Hỗ trợ công cụ tìm clone NiCad 6.2):**
  - Trên cặp `J11–J17` (2.858 cặp method): NiCad `Plag-1` nhảy từ **6,4%** lên **96,7%** (Norm) / **98,0%** (Agg); `Default` từ **26,1%** lên **99,7%** / **99,9%**.
  - Trên cặp `T8–T11` (24.095 cặp method): `Plag-1` nhảy từ **24,7%** lên **99,7%** / **99,8%**; `Default` từ **70,8%** lên **100%**.
- **RQ5 (Tần suất các phép biến đổi):** Trung bình 888 phép biến đổi/dự án (default) và 4.134/dự án (aggressive). Chỉ **4 luật (`N16`, `N1`, `N12`, `N14`) chiếm tới 97,2%** toàn bộ số lần áp dụng!

### 2.4. Hạn chế / Điểm gãy cụ thể
1. **Chỉ là bước tiền xử lý**, bản thân jNorm không thực hiện khôi phục SBOM, không định danh thư viện, không kiểm tra bản vá hay xuất VEX.
2. **Phạm vi trình biên dịch hẹp:** Chỉ khảo sát và viết luật cho `javac` JDK 5–8, 11, 17. **Không** bao phủ Eclipse JDT (`ECJ`), Kotlin/Scala, JDK 21+, mã bị đổi tên package (shade) hay làm rối mã (ProGuard).
3. **Rủi ro mất ngữ nghĩa bảo mật ở chế độ Aggressive (`N16`):** Chính tác giả cảnh báo xóa hết `checkcast` có thể làm 2 đoạn mã chỉ khác nhau ở phép kiểm tra kiểu trở nên giống hệt nhau — cực kỳ nguy hiểm trong bài toán xác minh bản vá bảo mật!
4. **Cồng kềnh và còn lỗi biên ở Soot:** Phải nâng toàn bộ bytecode lên JVM/Soot/SootUp + 8 bước tối ưu + 16 phép biến đổi (chậm hàng chục giây/JAR), và các trường hợp còn sót sai lệch chủ yếu do `try-catch` lồng phức tạp (`N4`, `N8`), suy luận kiểu / đổi tên biến lỗi của Soot, hoặc ghép chuỗi kiểu `boolean` (`N12`).

### 2.5. Đồ án của ta kế thừa & cải tiến thế nào?
- **Kế thừa bài học từ RQ5 của jNorm:** Thay vì phải chạy cả stack JVM + SootUp nặng nề, kết quả RQ5 chứng minh phần lớn khác biệt trình biên dịch tập trung ở vài mẫu chính (`StringBuilder` ↔ `StringConcatFactory`, `invokespecial`/`invokevirtual`, `ldc`/`ldc_w`, `goto`/`goto_w`, `major_version`, xóa tên package).
- **Cải tiến:** `sbom_recovery/bytecode.py` cài đặt bộ giải mã và chuẩn hóa `.class` **thuần Python 1 lượt đọc** (không cần JVM/Docker), tích hợp sẵn bất biến relocate; dùng `third_party/jnorm-tool/` làm đối chứng thực nghiệm trực tiếp trong `pilot/ablation_unshade.py` (kết quả sơ bộ: lõi Python thuần đạt F1 0,86/0,88 ngang ngửa thậm chí nhỉnh hơn `jNorm + partial` 0,84/0,86 và nhanh hơn ~100 lần).

---

## Bài 3: PPT4J (ICSE 2024 — arXiv:2312.11013)

- **Tệp PDF:** [`ICSE2024_PPT4J.pdf`](../Tài%20liệu/ICSE2024_PPT4J.pdf) (12 trang)
- **Tựa đề:** *Ppt4J: Patch Presence Test for Java Binaries*
- **Tác giả:** Zhiyuan Pan, Xing Hu, Xin Xia, Xian Zhan, David Lo, Xiaohu Yang (Zhejiang Univ., Huawei, HK PolyU, SMU)
- **Mã nguồn & Dataset công khai:** https://github.com/pan2013e/ppt4j

### 3.1. Bài toán & Động lực
Định nghĩa bài toán **Patch Presence Test:** Cho trước mã nguồn upstream trước vá ($C_1$), sau vá ($C_2$), diff bản vá ($P$) và binary Java đích ($B$), cần trả về $f(C_1, C_2, P, B) \in \{\text{True}, \text{False}\}$ xác định bản vá $P$ đã có mặt trong $B$ hay chưa.
PPT4J giải quyết 2 điểm yếu lớn của công trình tiền nhiệm **BScout (USENIX Security 2020)**:
1. **Không bắt được các bản vá siêu nhỏ (minor changes):** Ví dụ chỉ đổi 1 đối số truyền vào hàm từ biến lớp con sang biến lớp cha (`CVE-2017-18349` trong Fastjson), đổi vòng lặp `while` thành `if` (`CVE-2018-17202`), hoặc đổi khởi tạo trường ngoài thân hàm như `new Random()` → `new SecureRandom()` (`CVE-2018-1272` trong Spring).
2. **Dư thừa ngữ nghĩa trong `git diff` (semantic redundancy):** Khi bản vá chỉ bọc khối code cũ vào `try { ... } catch` làm đổi thụt lề, hoặc đổi tên biến trung gian, `git diff` liệt kê hàng loạt dòng `(-)` và `(+)` thực chất không thay đổi hành vi. BScout lấy toàn bộ diff nên dễ bị nhiễu.

### 3.2. Cách họ làm chi tiết (4 bước: Spoon AST + ASM Bytecode + LCS + Voting)
1. **Bước 1 — Trích xuất đặc trưng (Feature Extraction):**
   - *Tiền xử lý:* Trên mã nguồn, dùng **Spoon** phân tích AST, đệ quy lấy các lớp phụ thuộc từ `import`, gộp các câu lệnh bị xuống dòng thành *logical lines*. Trên binary, dùng **ASM** chia chuỗi lệnh bytecode thành các *logical blocks* dựa vào bảng số dòng **`LineNumberTable`**.
   - *5 loại đặc trưng:* (1) **Literals** (áp dụng lan truyền & gập hằng liên thủ tục/liên lớp trên AST nguồn); (2) **Method Invocations** gồm `(owner, name, arg-list)` (loại bỏ các hàm nhiễu trình biên dịch như `Object.<init>`, `StringBuilder.<init>/append/toString`, `valueOf`, `longValue`, và chạy **phân tích kiểu tĩnh mô phỏng stack + local variable table trên bytecode** để tìm đúng kiểu con chính xác của tham số); (3) **Field Accesses** `(owner, name, type)` kể cả khởi tạo trường ở `<init>`/`<clinit>`; (4) **Array Creations** (diễn giải syntactic sugar `varargs` ở mức nguồn); (5) **Special Instructions** (`shift`, `instanceof`, `++`/`--`, `return`, `throw`, `if`, `synchronized`, `switch`, lambda — riêng **vòng lặp** được phân biệt với `if` bằng cách dựng **CFG nội hàm** trên bytecode và tìm lệnh `GOTO` nhảy ngược).
2. **Bước 2 — Sinh thay đổi ngữ nghĩa (Semantic Change Generation — Thuật toán 1):**
   - Tách hunk của `git diff` thành 3 loại khối: thêm thuần (`A`), xóa thuần (`D`), hỗn hợp (`M`).
   - Với khối `M`, dùng cửa sổ trượt so khớp tập đặc trưng của phía ít dòng hơn lên phía nhiều dòng hơn bằng **độ tương đồng Jaccard**:
     - Nếu $\text{Jaccard} = 1.0$ → chỉ là dư thừa thụt lề/đổi tên biến → đưa vào tập loại trừ $S_X$.
     - Nếu $\text{Jaccard} \ge \sigma_f$ (mặc định $\sigma_f = 0.7$) → ghép thành cặp dòng sửa đổi $S_M = (\text{pre}, \text{post})$.
     - Các dòng dư còn lại đưa vào tập thêm thuần $S_A$ hoặc xóa thuần $S_D$.
3. **Bước 3 — Khớp chuỗi đặc trưng nguồn ↔ nhị phân (Feature Matching, 2 lượt):**
   - *Lượt 1:* Chạy **LCS (Longest Common Subsequence)** giữa chuỗi tập đặc trưng mã nguồn và chuỗi tập đặc trưng binary; hai tập đặc trưng coi là tương đương khi $\text{Jaccard}(S_1, S_2) \ge \sigma_f = 0.7$.
   - *Lượt 2:* Với các khối binary chưa khớp (do lệnh nguồn bị ngắt nhiều dòng), chạy cửa sổ trượt tối đa **5 khối liên tiếp**, lấy hợp các tập đặc trưng để tìm khớp bổ sung.
4. **Bước 4 — Đánh giá bằng bỏ phiếu có trọng số (Patch Presence Evaluation):**
   - Mỗi dòng trong $S_A$ (nếu xuất hiện trong binary → bầu A = đã vá, không → bầu B = chưa vá), $S_D$ (không xuất hiện → bầu A, có → bầu B), $S_M$ (nếu $\text{Jaccard}(\text{post}, \text{bin}) > \text{Jaccard}(\text{pre}, \text{bin})$ → bầu A, ngược lại B); bỏ qua $S_X$.
   - **Trọng số phiếu bầu** của mỗi dòng bằng đúng **số lượng đặc trưng** mà dòng đó chứa.
   - Tính tỷ lệ ủng hộ (support rate) cho A; nếu $\ge \sigma_p$ (mặc định $\sigma_p = 0.6$) → kết luận **đã vá (Patched)**.

### 3.3. Thực nghiệm & Số liệu gốc từ bài báo
- **Tập dữ liệu:** 110 lỗ hổng gồm `D1` (tập bản vá đơn giản từ bài BScout) và `D2` (các bản vá tinh vi chọn từ **Vul4J** — liệt kê trong Bảng 1). Baseline là bản tái lập BScout (~5.000 dòng Java).
- **RQ1 (Độ chính xác):**
  - Trên `D1`: Cả BScout và PPT4J đều đạt 100%.
  - Trên `D2`: BScout đạt Acc 87,9%, Prec 100%, Rec 75,8%, **F1 86,2%**; **PPT4J đạt Acc 98,5%, Prec 100%, Rec 97,0%, F1 98,5%** (tăng tương đối +14,2% F1, **0% False Positive** — không báo nhầm binary chưa vá thành đã vá).
- **RQ2 (Tốc độ):** Trung bình **0,48 giây/patch** (phân vị 75% là 0,30 giây/patch; chưa tính thời gian khởi động JVM, đặc trưng mã nguồn đã cache trước), so với BScout là 0,34 giây/patch.
- **RQ3 (Ablation Study):** Bỏ phân tích kiểu tĩnh → F1 giảm **4,0%**; bỏ lệnh đặc biệt (loop/branch) → giảm **2,3%**; bỏ gập hằng (constant folding) → giảm **6,8%**.
- **RQ4 (Thử nghiệm thực tế trên 5 phiên bản JetBrains IntelliJ IDEA Ultimate, 2018–2023):** Dùng unit test đi kèm fix commit làm ground truth → PPT4J đạt **độ chính xác 89,7% (0% FP)** (BScout tụt xuống 76,9%), phát hiện **2 CVE chưa được vá** trong một thư viện bên thứ ba mà JetBrains tự fork và quên merge upstream.

### 3.4. Hạn chế / Điểm gãy cụ thể (từ Mục 6.1 & Mục 7 của chính bài báo)
1. **Phụ thuộc cứng vào thông tin debug `LineNumberTable`:** Mục 6.1 thừa nhận thẳng: *"Ppt4J fails without such information."* Dù >90% tệp `.class` trên Maven Central có giữ số dòng, mọi binary bị strip debug info, obfuscate hoặc minify đều làm PPT4J hỏng hoàn toàn.
2. **Đòi hỏi toàn bộ mã nguồn upstream + `git diff` + các lớp import đệ quy** để Spoon dựng AST cho $(C_1, C_2, P)$, không làm việc thuần bytecode-vs-bytecode.
3. **Không tự xử lý được trường hợp nhiều nhánh backport:** Mục 7 nêu rõ một CVE có thể có nhiều commit backport khác nhau cho các nhánh phiên bản cũ, nhưng PPT4J không thể tự chọn commit tương ứng.
4. **Không có bước tìm/khôi phục thư viện bị ẩn hay đổi tên package:** Phải biết trước chính xác tệp `.class` và CVE cần kiểm tra; nếu thư viện bị Maven Shade đổi `owner` của lời gọi hàm hoặc trường thì so khớp đặc trưng sẽ lệch.
5. **Dễ gãy khi mã nguồn bị tái cấu trúc API qua các phiên bản mới:** LCS giả định cấu trúc thứ tự câu lệnh ổn định; trong thực nghiệm IntelliJ IDEA, PPT4J bị **4 ca False Negative** trên `HTTPCLIENT-1803` vì thư viện đời mới đổi API làm cấu trúc mã lệch hẳn bản vá cũ.

### 3.5. Đồ án của ta kế thừa & cải tiến thế nào?
- **Kế thừa:** Dùng repo công khai `pan2013e/ppt4j` + bộ dữ liệu Vul4J làm **baseline học thuật trực tiếp** cho Bài toán 2 (xác minh bản vá mức method), và tiếp thu tinh thần kiểm tra cả `<init>`/`<clinit>` (khởi tạo trường) và giữ **0% FP** (thà đánh `in_triage` chứ không báo nhầm bản lỗi thành sạch).
- **Cải tiến:** Khác với PPT4J, hệ thống của ta **không cần `LineNumberTable`**, **không cần biên dịch hay nạp cả kho mã nguồn bằng Spoon** (chỉ cần tải cặp JAR biên `(vuln, fixed)` từ Maven Central cho đường dẫn on-demand và so khớp trực tiếp bytecode chuẩn hóa bất biến relocate), và nối liền từ khâu **săn thư viện ẩn → xác minh method → reachability → xuất VEX/SARIF**.

---

## Bài 4: Jaralyzer (ICSE 2026 — arXiv:2510.19393)

- **Tệp PDF:** [`ICSE2026_Jaralyzer.pdf`](../Tài%20liệu/ICSE2026_Jaralyzer.pdf) (13 trang)
- **Tựa đề:** *Bytecode-centric Detection of Known-to-be-vulnerable Dependencies in Java Projects*
- **Tác giả:** Stefan Schott, Serena Elisa Ponta, Wolfram Fischer, Jonas Klauke, Eric Bodden (cùng nhóm Paderborn + SAP với jNorm và Unshade)
- **Mã nguồn công khai:** https://github.com/stschott/jaralyzer

### 4.1. Bài toán & Động lực
Eclipse Steady (Ponta et al., EMSE 2020) đi tiên phong về quét lỗ hổng theo mã (code-centric) dựa trên fix commit thay vì metadata, nhưng mắc điểm chết trên Java: **fix commit nằm ở mã nguồn, còn dependency là bytecode**. Khi Maven Central thiếu file `-sources.jar` (hoặc gặp bất kỳ biến đổi nào Type 1–4 của Dann et al.), Eclipse Steady bó tay và đánh nhãn `"unknown"` đòi con người rà thủ công. Jaralyzer đưa hướng code-centric xuống **100% ở mức bytecode** để không phụ thuộc cả metadata lẫn mã nguồn dependency.

### 4.2. Cách họ làm chi tiết (Biên dịch Fix Commit + jNorm + CPG Triplets)
Kiến trúc gồm 2 giai đoạn lớn:

1. **Giai đoạn 1 — Dựng cơ sở tri thức từ Fix-commit DB (SAP Project KB):**
   - **Biên dịch cô lập commit trước/sau vá (`pre-fix` và `post-fix`):** Vì build cả dự án cũ chỉ đạt tỷ lệ thành công ~14,9% (theo Tufano et al.), Jaralyzer chỉ biên dịch **riêng các tệp `.java` bị sửa trong chuỗi fix commits** bằng cách đi ngược tối đa 10 release tag trên Git để tải đúng bản JAR đã biên dịch sẵn cùng dependency từ Maven Central làm classpath bổ trợ rồi gọi `javac`. Nếu heuristic này trượt, fallback sang công cụ **Jess** (biên dịch lát cắt commit độc lập). Kết quả: biên dịch thành công **664 / 733 (90,6%)** mục Java trong Project KB (542 bằng heuristic + 122 bằng Jess; 170 ca phải bổ sung GAV thủ công).
   - **Chuẩn hóa bằng jNorm:** Áp dụng jNorm (trên SootUp) cho cả bytecode `pre-fix` và `post-fix` để loại bỏ khác biệt trình biên dịch.
   - **Dựng Code Property Graph (CPG) & trích bộ ba cạnh (Triplets):** Dùng **SootUp** dựng CPG (kết hợp AST + CFG + PDG) cho từng method thay đổi. Vì so khớp đồ thị con đẳng cấu là NP-complete, Jaralyzer xấp xỉ theo **VGraph (Bowman & Huang, EuroS&P 2020)**: mỗi cạnh $e$ trong CPG được rút thành bộ ba chuỗi $t = (n_s, e_l, n_t)$ (nhãn nút nguồn, nhãn cạnh, nhãn nút đích). Từ hai tập $T_{\text{vul}}$ và $T_{\text{fix}}$, tính 3 tập:
     $$CT = T_{\text{vul}} \cap T_{\text{fix}} \quad (\text{bối cảnh}), \qquad PT = T_{\text{fix}} \setminus T_{\text{vul}} \quad (\text{thêm bởi vá}), \qquad NT = T_{\text{vul}} \setminus T_{\text{fix}} \quad (\text{xóa bởi vá})$$
2. **Giai đoạn 2 — Quét Dependency (2 chế độ song song):**
   - Dùng lệnh công cụ build (ví dụ `maven-dependency-plugin:copy-dependencies`) tải toàn bộ JAR từ `pom.xml`.
   - **Chế độ mặc định (Default mode — xử lý Unmodified & Type 1–3):** Trích FQN mọi class/method trong JAR, tra KB:
     - Construct bị xóa bởi bản vá mà vẫn còn trong JAR → `vulnerable`.
     - Method được thêm bởi bản vá mà thiếu trong JAR (trong khi class khai báo có mặt) → `vulnerable`.
     - Method bị sửa → chạy jNorm + SootUp CPG trích tập $T_m$. Nếu $|NT \cap T_m| \ge |PT \cap T_m|$ → **`vulnerable`** (nếu bản vá chỉ thêm mã khiến $NT = \emptyset$, kiểm tra $|PT \cap T_m| \ge \theta_{PT}$ với $\theta_{PT} = 0.5$).
     - Ở mức CVE: áp dụng **quy tắc đa số** — nếu số construct bị kết luận `vulnerable` $\ge$ số construct `fixed` → báo JAR dính CVE đó.
   - **Chế độ phát hiện đổi package (Re-packaging mode — xử lý Type 4):** Vì đổi package làm đổi toàn bộ FQN, chế độ này bỏ tiền tố package thành chữ ký rút gọn (ví dụ `C: void foo(X)`), rồi lọc trùng tên bằng 2 chốt:
     1. **Ngữ cảnh lớp (Class Context):** Tỷ lệ trùng các hàm/trường cùng lớp vượt ngưỡng $\theta_{CC} = 0.3$.
     2. **Bối cảnh đồ thị (Context Triplets):** Bỏ tiền tố package trong mọi triplet, yêu cầu $|CT \cap T_m| > \theta_{CT}$ ($\theta_{CT} = 0.3$) trước khi so sánh $PT$ và $NT$.

### 4.3. Thực nghiệm & Số liệu gốc từ bài báo
- **Thiết lập:** Dùng bộ sinh **Achilles** (Dann et al.) tạo 5 dự án Maven, mỗi dự án gồm **56 thư viện OSS phổ biến** (Guava, Spring, Jackson-Databind, Jetty, Netty, Tomcat…) ở 5 dạng: Unmodified và Type 1–4. So sánh với 5 scanner khác: **Eclipse Steady v3.2.5**, **OWASP DC v11.1.0**, **GitHub Dependabot**, **OSV-Scanner v1.4.3** và 1 công cụ thương mại (`Com`). Chạy trong Docker Alpine + Temurin JDK 17 (4 nhân Xeon, 32 GB RAM).
- **RQ1 (Hiệu năng trên biến đổi Type 1–4 — so đối đầu các CVE cùng đồng thuận trên bản gốc):**
  - Dependabot, OSV-Scanner và công cụ thương mại **chết hoàn toàn (`0`)** trên Type 2, 3, 4 (OSV-Scanner chết ngay cả trên Type 1).
  - Eclipse Steady giữ được Type 1–3 nhưng **đánh nhãn `"unknown"` cho 100% ca biến đổi** (đòi người rà tay) và **chết hoàn toàn trên Type 4**.
  - OWASP DC là công cụ duy nhất khác bắt được một phần Type 4 (56/78, sót 22 CVE).
  - **Jaralyzer là công cụ duy nhất xử lý trọn cả 4 kiểu:** giữ nguyên 100% ở Type 1–3 (thậm chí tự loại bỏ được 3 FP đa module khi các JAR gộp chung lại) và trên Type 4 chỉ sót tối đa **6%** (ví dụ 74/78 so với OWASP DC, 62/64 so với OSV, 71/72 so với Com), **không phát sinh thêm FP nào** so với bản gốc.
- **RQ2 (Trên bản Unmodified — đối đầu trực tiếp Eclipse Steady trên 664 CVE chung):**
  - Hai công cụ đồng thuận 61 CVE (28 TP, 16 FP, 17 không rõ do 4 advisory NVD/GHSA/Snyk/KB mâu thuẫn).
  - **43 CVE chỉ Jaralyzer báo:** **35 TP**, 4 FP, 4 không rõ (30/35 TP thuộc `jackson-databind`, nơi bản vá chỉ sửa regex hoặc danh sách chặn trong khởi tạo trường tĩnh — Eclipse Steady bỏ sót vì chỉ phân tích thân hàm mã nguồn, còn bytecode tự đưa khởi tạo trường vào `<clinit>`!).
  - **44 CVE chỉ Eclipse Steady báo:** chỉ **7 TP**, tới **33 FP**, 4 không rõ (37/44 ca Steady đánh `"unknown"`).
  - Tổng hợp: Jaralyzer phát hiện nhiều hơn **28 TP** và giảm **29 FP** so với Eclipse Steady!
- **RQ3 (Thời gian chạy trên 56 JAR):**
  - Jaralyzer: **63 giây** (chỉ Default mode) / **131 giây** (Default + Re-packaging mode).
  - Eclipse Steady: **1.387 giây** (Jaralyzer nhanh hơn >10 lần).
  - Metadata scanners: OSV-Scanner **5 giây**, OWASP DC **9 giây**, công cụ thương mại **30 giây**.

### 4.4. Hạn chế / Điểm gãy cụ thể
1. **Không khôi phục hay xuất SBOM và không sinh VEX/SARIF:** Jaralyzer là một máy quét lỗ hổng độc lập đóng kín (trả về danh sách CVE), **không** tích hợp ngược được vào quy trình SBOM chuẩn công nghiệp (CycloneDX/SPDX + Trivy/Grype/OSV-Scanner).
2. **Độ phủ KB bị chặn bởi khâu biên dịch fix commit:** Dù đạt 90,6% trên Project KB (664/733 CVE, vốn đã cũ và thủ công — chỉ ~1.297 mục từ 2005–2023), vẫn cần can thiệp tay 170 ca GAV và thất bại 69 ca; khó mở rộng tự động lên >7.200 advisory OSV Maven hiện tại.
3. **Vẫn phụ thuộc nặng vào hạ tầng Java (JVM + SootUp + jNorm + CPG) và chậm gấp 13–26 lần metadata scanner** (63–131 giây cho 56 JAR).
4. **Nhạy cảm với 3 siêu tham số ngưỡng ($\theta_{PT}=0.5, \theta_{CC}=0.3, \theta_{CT}=0.3$) ở Type 4** (chính tác giả thừa nhận nguy cơ overfit trong Threats to Validity) và **dính lỗi FP đa module** (như `jetty-http` / `jetty-util` khi một fix commit chạm nhiều module của cùng dự án).
5. **Bỏ qua phân tích Reachability** trong bài báo (không kiểm tra ứng dụng có thực sự gọi vào hàm lỗi hay không).

### 4.5. Đồ án của ta kế thừa & cải tiến thế nào?
- **Kế thừa:** Khẳng định lại định hướng **bytecode-centric** (đặc biệt bài học xử lý `<clinit>` cho `jackson-databind` và bỏ qua nguồn `-sources.jar` không đáng tin), đồng thời đối chiếu trực tiếp cách Jaralyzer tránh biên dịch toàn dự án.
- **Cải tiến / Điểm khác biệt đo được:**
  1. Thay vì biên dịch lại fix commit bằng `javac`/Jess (dễ hỏng và phụ thuộc JDK), đường dẫn **On-Demand** của ta tải trực tiếp **cặp JAR biên `(vuln, fixed)` đã biên dịch sẵn từ Maven Central** dựa trên mốc fix của OSV/GHSA + diff `.patch` → mở rộng tự động trực tiếp lên kho 7.268 advisory OSV Maven.
  2. Thay vì dừng ở báo cáo CVE đóng kín như Jaralyzer, đồ án **tách bạch 2 lớp: Khôi phục SBOM chuẩn CycloneDX 1.6 + Xác minh lỗ hổng mức method & Reachability → Xuất VEX đa định dạng + SARIF 2.1.0**, chạy thuần Python không cần JVM/Docker.

---

## Bài 5: Rasheed et al. (arXiv:2604.21278 — 04/2026)

- **Tệp PDF:** [`arXiv2026_Rasheed_HiddenDeps_Variants.pdf`](../Tài%20liệu/arXiv2026_Rasheed_HiddenDeps_Variants.pdf) (20 trang)
- **Tựa đề:** *Hidden Dependencies and Component Variants in SBOM-Based Software Composition Analysis*
- **Tác giả:** Shawn Rasheed, Max McPhee, Lisa Patterson, Stephen MacDonell, Jens Dietrich (Victoria University of Wellington)
- **Mã nguồn Benchmark:** https://github.com/ssc-fort/sbom-vex-benchmarks

### 5.1. Bài toán & Phân loại phụ thuộc (Dependency Taxonomy Type 0–3)
Ngay cả khi đã có SBOM và VEX, các công cụ SCA hiện đại vẫn báo sai lệch nghiêm trọng do 2 "điểm lệch" (mismatches):
1. **Phụ thuộc ẩn mức mã nguồn (Hidden code-level dependencies):** SBOM chỉ ghi nhận quan hệ mức thành phần (**Type-0**: khai báo trong `pom.xml`), nhưng mã ứng dụng có thể gọi trực tiếp vào thư viện bắc cầu (transitive) thông qua:
   - **Type-1:** Tham chiếu tĩnh tường minh (gọi trực tiếp class/method).
   - **Type-2:** Lời gọi đa hình / điều phối động (virtual/interface dispatch).
   - **Type-3:** Reflection (`Class.forName`), giải tuần tự hóa (deserialization), hoặc dynamic proxy.
2. **Biến thể thành phần (Component Variants / Clones):** Một thư viện được nhân bản, đổi tọa độ GAV/package (shaded/forked) hoặc tự vá — khiến PURL không khớp advisory gốc.

### 5.2. Cách họ thiết kế thực nghiệm (2 Micro-Benchmarks đối chứng tính nhất quán)
- **Nghiên cứu I (Hidden code-level dependencies & Phạm vi VEX):**
  - Dựng 4 ứng dụng Java nhỏ: `app-static` (Type-1), `app-dynamic` (Type-2), `app-reflective` (Type-3) và `app-unreachable` (không gọi vào đường lỗi). Cả 4 đều phụ thuộc vào thư viện trung gian `lib1`, và `lib1` phụ thuộc vào `log4j-core:2.8.1` (dính `CVE-2017-5645` — *lưu ý trong văn bản tr.9 có nhắc ví dụ Log4Shell nhưng bảng đánh giá 3–4 chấm trên CVE-2017-5645*).
  - Kèm theo tệp OpenVEX `lib1.vex.json` tuyên bố **`lib1` ở trạng thái `not_affected`** (vì bản thân `lib1` không kích hoạt lỗ hổng).
  - Kiểm thử trên 3 scanner phổ biến: **Grype `0.109.0`**, **Trivy `0.69.3`**, **CVE-Bin-Tool `3.4`**.
- **Nghiên cứu II (Component Variants & Tiêu thụ trường lineage trong SBOM):**
  - Tạo biến thể clone `uk.co.nichesolutions.logging.log4j/log4j-api@2.6.3-CUSTOM` (nhân bản từ `log4j-api@2.10.0`, dính `CVE-2021-44228` / `CVE-2021-45046`).
  - Xuất 4 biến thể SBOM: (1) CycloneDX thường, (2) CycloneDX có trường chuẩn **`components[].pedigree.variants[]`**, (3) SPDX thường, (4) SPDX có quan hệ **`hasVariant`**.
  - Kiểm thử trên 4 scanner: **Trivy `0.69.3`**, **Grype `0.109.0`**, **OSV-Scanner `2.3.3`**, **CVE-Bin-Tool `3.4`**.
- **Thử nghiệm làm giàu bằng Bytecode (PoC):** Viết bộ quét constant-pool đọc tham chiếu lớp tĩnh trong bytecode để bổ sung cạnh phụ thuộc ẩn vào đồ thị SBOM.

### 5.3. Thực nghiệm & Số liệu gốc từ bài báo
- **Kết quả Nghiên cứu I (Xử lý OpenVEX):**
  - *Pha 1 (không có VEX):* Cả 3 scanner đều cảnh báo cả 4 ứng dụng (đều dính FP trên `app-unreachable`).
  - *Pha 2 (kèm `lib1.vex.json`):* **0 / 3 scanner làm đúng!**
    - **Grype & CVE-Bin-Tool:** So khớp PURL sản phẩm (`lib1`) không trùng PURL ứng dụng đích → **bỏ qua VEX hoàn toàn**, vẫn báo cả 4 ứng dụng (còn FP trên `app-unreachable`).
    - **Trivy:** Khớp PURL thành phần con (`log4j-core@2.8.1`) theo phạm vi toàn cục → **tắt sạch cảnh báo trên cả 4 ứng dụng**, kể cả 3 ứng dụng thực sự gọi tới lỗ hổng (**3 False Negative cực kỳ nguy hiểm**!).
- **Kết quả Nghiên cứu II (Tiêu thụ biến thể trong SBOM):**
  - CycloneDX thường: **0 / 4** scanner phát hiện.
  - **CycloneDX + `pedigree.variants[]`: 0 / 4 scanner phát hiện!** Mọi scanner đều phớt lờ hoàn toàn trường `pedigree.variants` của chuẩn CycloneDX.
  - SPDX thường: **0 / 4** scanner phát hiện.
  - **SPDX + `hasVariant`: 3 / 4 scanner phát hiện** (Trivy, Grype, OSV-Scanner bắt được; riêng CVE-Bin-Tool vẫn bỏ sót) → cho thấy sự bất nhất lớn giữa định dạng SBOM và giữa các công cụ.
- **Kết quả PoC làm giàu bằng Bytecode:** Bộ đọc constant-pool khôi phục chính xác cạnh ẩn Type-1 (`app-static → log4j-core`) và không sinh cạnh ảo cho `app-unreachable`, nhưng bỏ sót Type-2 (virtual dispatch) và Type-3 (reflection).

### 5.4. Hạn chế / Điểm gãy cụ thể
1. **Quy mô micro-benchmark rất nhỏ** (chỉ 4 app mẫu + 1–2 CVE Log4j): đủ chứng minh sự tồn tại của lỗi (proof of inconsistency), nhưng chưa đo tỷ lệ ảnh hưởng trên tập dự án/JAR thực tế quy mô lớn.
2. **Không giải quyết bài toán khôi phục thành phần bị ẩn/shaded hay xác minh bản vá backport:** Giả định quan hệ `pedigree.variants` / `hasVariant` hoặc trạng thái VEX đã được biết trước và điền sẵn vào SBOM.
3. **Bộ phân tích PoC ở mức constant-pool quá sơ khai:** Bỏ sót hoàn toàn Type-2 (CHA/đa hình) và Type-3 (reflection).

### 5.5. Đồ án của ta kế thừa & cải tiến thế nào?
Bài báo này là **chìa khóa giải thích toàn bộ thiết kế đầu ra của `sbom_recovery/emitter.py` và `sbom_recovery/reachability.py`**:
1. Vì **0/4 scanner đọc `pedigree.variants` trong CycloneDX**, hệ thống của ta **bắt buộc phải chèn trực tiếp thành phần upstream đã khôi phục vào mảng `components[]` chính thức** (kèm PURL chuẩn Maven và ghi chú bằng chứng bytecode vào `evidence`/`properties`), không chỉ nhét vào `pedigree`.
2. Vì **mỗi scanner đọc một kiểu VEX khác nhau** và Trivy rất dễ tắt quá tay gây FN (giống Study I), ta xuất **đồng bộ bộ tệp VEX riêng theo đúng hành vi từng scanner** (`vex.cdx.json` có BOM-Link cho Trivy, `vex.openvex.json` có `subcomponents` cho Grype, `osv-scanner.toml` có **khóa an toàn chống tắt nhầm khi có 2 phiên bản cùng GA** cho OSV-Scanner, và `SARIF 2.1.0` cho GitHub Code Scanning).
3. Khác với PoC constant-pool của Rasheed, `sbom_recovery/reachability.py` đã mở rộng thêm **BFS + mở rộng lớp con (CHA)** để bắt Type-2 và **phát hiện dấu hiệu reflection** (`REACHABLE_REFLECTION`) để không tắt cảnh báo oan ở ca Type-3.

---

## Bảng Tổng hợp So sánh 5 Công trình Lõi & Hệ thống Đề xuất (`recovery_sbom2`)

| Tiêu chí so sánh | Unshade (arXiv 2026) | jNorm (ECOOP 2024) | PPT4J (ICSE 2024) | Jaralyzer (ICSE 2026) | Rasheed et al. (arXiv 2026) | **`recovery_sbom2` (`sbom-proof`)** |
|---|---|---|---|---|---|---|
| **Bài toán chính** | Tìm thư viện lỗi bị rebundle/repackage, bổ sung SBOM | Chuẩn hóa bytecode triệt tiêu nhiễu `javac` | Kiểm tra bản vá (Patch Presence Test) trên binary Java | Quét lỗ hổng trực tiếp trên bytecode (Type 1–4) | Kiểm định độ nhất quán đọc SBOM/VEX của scanner | **End-to-end: Khôi phục SBOM ẩn + Xác minh CVE mức method + Xuất VEX/SARIF** |
| **Đầu vào bắt buộc** | SBOM có sẵn + tải JAR từ Maven | Tệp `.class` / JAR | Nguồn $(C_1, C_2)$, `git diff`, binary có `LineNumberTable` | Dự án Maven/Gradle + Fix-commit DB (Project KB) | SBOM mẫu + OpenVEX mẫu | **Bất kỳ JAR/WAR/Spring Boot JAR** (kèm SBOM tùy chọn) |
| **Biểu diễn & Thuật toán lõi** | ASM + XXHash3 128-bit ($Q$, $U$); tập con 100% | Soot/SootUp → Jimple + 8 tối ưu + 16 luật N1–N16 | Spoon AST + ASM bytecode + lọc ngữ nghĩa + LCS + Voting | `javac`/Jess + jNorm + SootUp CPG Triplets $(n_s, e_l, n_t)$ | Đọc constant-pool (PoC) + chạy thử 4 scanner | **Giải mã `.class` thuần Python 1 lượt + Hash thân method chuẩn hóa + Per-GA Scoped + Evidence mức method + BFS/CHA Reachability** |
| **Chịu được Minimize / Recompile / Backport?** | **Không** (chỉ Type 2–4 nguyên vẹn) | Chịu được recompile `javac` (không hỗ trợ ECJ/shade) | Chịu được recompile/backport (nhưng trượt nếu thiếu số dòng hoặc nhiều nhánh backport) | **Có** (Type 1–4; sót ≤6% ở Type 4; hỏng ~9,4% lúc build KB) | Không xử lý | **Có** (chịu rebundle, shade, minimize, recompile, Debian backport; giữ fail-safe `in_triage` khi gặp obfuscation/thiếu chứng cứ) |
| **Phân tích Reachability** | Không | Không | Không | Không (để future work) | Chỉ ra nhu cầu (Type 1–3) | **Có** (tĩnh thuần Python: `REACHABLE`, `REACHABLE_REFLECTION`, `LIBRARY_API_EXPOSED`, `UNREACHABLE_STATIC`) |
| **Đầu ra tương thích công cụ SCA** | SBOM đã thêm component (cho OSV-Scanner) | Tệp Jimple | `True / False` | Báo cáo CVE độc lập (không xuất SBOM/VEX) | Bảng đo sai lệch scanner | **5 định dạng chuẩn:** CycloneDX 1.6, CycloneDX VEX, OpenVEX v0.2.0, `osv-scanner.toml` (khóa an toàn), SARIF 2.1.0 |
| **Hạ tầng & Tốc độ** | Java + Docker (~16,4s/dự án; cần KB 94.903 JAR) | Java + Soot/SootUp (nặng, ~chục giây/JAR) | Java + Spoon + ASM (~0,48s/patch sau cache) | Java + Docker + SootUp + jNorm (63–131s / 56 JAR) | Java PoC + Docker scanners | **Thuần Python 3.12 (0 Docker, 0 JVM)**; chỉ mục SQLite ~3–5 MB nạp ~400 ms; nhanh hơn ~100× jNorm |
| **Hạn chế cần lưu ý / Cần khắc phục thêm trong Tuần 12–14** | Hỏng khi cắt lớp, recompile, backport; KB chỉ có bản lỗi | Không hỗ trợ ECJ/shade; Aggressive xóa `checkcast` nguy hiểm | Chết nếu mất `LineNumberTable`; cần mã nguồn đầy đủ | Không xuất SBOM/VEX; KB nhỏ (664 CVE); 3 ngưỡng dễ overfit | Quy mô micro-benchmark nhỏ | **Cần mở rộng thêm ở Tuần 12–14:** (1) Nâng cỡ mẫu tập JAR thật từ 79 lên ≥250–300 JAR và cặp Debian DSA từ 5 lên ≥40–60 cặp; (2) Chạy đối chứng trực tiếp với **PPT4J** trên Vul4J/heldout; (3) Tiếp tục giảm Spurious Components trên full-SBOM. |

---

## Gợi ý trả lời nhanh nếu GVHD hỏi xoáy trong buổi trình bày thứ 6 (11/12)

1. **Hỏi: *"Sao em không dùng luôn Unshade hoặc Jaralyzer mà phải làm hệ thống riêng?"***
   - **Trả lời:** Unshade yêu cầu khớp **100% tập class** ($Q_{\text{KB}} \subseteq Q_{\text{scan}}$) nên hỏng ngay khi gặp `minimizeJar`, biên dịch lại hay bản vá Debian backport, và kho chỉ nạp bản lỗi OSV. Jaralyzer giải được Type 1–4 nhưng là máy quét đóng kín (không xuất SBOM/VEX), phụ thuộc hạ tầng nặng (SootUp + jNorm + biên dịch fix commit, mất 63–131s cho 56 JAR và mới phủ 664 CVE từ Project KB). Đề tài kết hợp ưu điểm của cả hai: **băm chuẩn hóa mức method thuần Python** (nhẹ, không cần JVM/Docker) + **tự động lấy chữ ký từ cặp JAR biên Maven Central theo OSV** + **xuất bộ SBOM & VEX tương thích đa scanner**.
2. **Hỏi: *"jNorm đã xóa 99% khác biệt trình biên dịch rồi, bộ chuẩn hóa Python của em có khác gì không?"***
   - **Trả lời:** Bài ECOOP 2024 của jNorm chứng minh trong RQ5 rằng **97,2% phép biến đổi chỉ rơi vào 4 mẫu chính** (trong đó `N16` xóa `checkcast` lại có nguy cơ xóa mất bản vá bảo mật). Hơn nữa jNorm phải dựng Jimple bằng Soot/SootUp rất chậm và không tự xử lý đổi tên package (shade) hay ECJ. Bộ chuẩn hóa thuần Python của em nhắm trúng các biến đổi cốt lõi (`StringBuilder` ↔ `StringConcatFactory`, `ldc`/`goto` rộng, `major_version`, gọt tên package bất biến shade) trong 1 lượt đọc file `.class`, qua thực nghiệm 2×2 đạt F1 ngang thậm chí nhỉnh hơn `jNorm + partial` mà nhanh hơn ~100 lần.
3. **Hỏi: *"Tại sao phải xuất tới 3 loại VEX riêng cho Trivy, Grype, OSV-Scanner mà không ghi vào `pedigree` của CycloneDX cho chuẩn?"***
   - **Trả lời:** Bài Rasheed et al. (arXiv:2604.21278, 04/2026) đã chứng minh bằng thực nghiệm đối chứng rằng **0/4 scanner phổ biến đọc `pedigree.variants` của CycloneDX**, và **0/3 scanner xử lý OpenVEX nhất quán** (Grype bỏ qua VEX khi khác product PURL, còn Trivy lại tắt luôn cảnh báo toàn cục gây bỏ lọt lỗ hổng). Do đó hệ thống phải vừa khai báo tường minh thành phần khôi phục vào `components[]`, vừa xuất đúng định dạng VEX và đặt khóa an toàn riêng cho từng công cụ.
4. **Hỏi: *"PPT4J đạt F1 tới 98,5% trên 110 CVE, hệ thống của em có so được với PPT4J không?"***
   - **Trả lời:** PPT4J rất mạnh khi **đã biết trước** đúng class, đúng 1 fix commit, có đủ mã nguồn upstream cho Spoon và file `.class` còn nguyên `LineNumberTable` (chính mục 6.1 bài báo thừa nhận PPT4J hỏng hoàn toàn nếu mất số dòng). Trong thực tế của bài toán SBOM recovery, ta không có sẵn mã nguồn hay thông tin thư viện ẩn nằm đâu. Ở Tuần 13, em sẽ chạy **đối chứng trực tiếp (head-to-head) với mã nguồn PPT4J** trên cùng tập Vul4J/heldout để đo rõ độ chính xác, độ phủ và tốc độ giữa hai cách tiếp cận.

---

## Phụ lục: Phân tích Toàn văn 4 Bài báo Bổ trợ Trọng tâm (vừa bổ sung vào `Tài liệu/`)

Ngoài 5 bài lõi ở trên, 4 công trình bổ trợ dưới đây cũng đã được đọc toàn văn để bao phủ trọn vẹn ngữ cảnh học thuật (nguồn gốc phân loại biến đổi Type 1–4, nhánh làm rối mã mới nhất ở ICSE 2026, phiên bản thích ứng ở ICSE 2025, và ranh giới Android TPL).

### A. Dann et al. (IEEE TSE 2021 — Nguồn gốc phân loại Type 1–4 & Bộ test Achilles)
- **Tệp PDF:** [`TSE2021_Dann_Challenges_OSS_Scanners.pdf`](../Tài%20liệu/TSE2021_Dann_Challenges_OSS_Scanners.pdf) (12 trang · DOI: `10.1109/TSE.2021.3101739`)
- **Tác giả:** Andreas Dann, Henrik Plate, Ben Hermann, Serena Elisa Ponta, Eric Bodden (Paderborn, SAP, TU Dortmund, Fraunhofer IEM)
- **Đóng góp & số liệu thật:**
  - Khảo sát **7.024 dự án Java công nghiệp tại SAP**: trung bình **36,34** dependency (theo groupId riêng biệt; 94,78 theo GAV), **79% là phụ thuộc bắc cầu (transitive)**, **86,09% là mã nguồn mở** (95,43% dự án dùng ≥1 OSS).
  - Rà soát bán thủ công **2.505 cảnh báo** (723 GAV thuộc 20 thư viện dùng nhiều nhất, 249 CVE) từ Eclipse Steady, OWASP DC và 1 công cụ thương mại `C3`: chỉ **859/2.505 (34%) là True Positive**, còn lại **1.646 (66%) là False Positive**.
  - Định nghĩa chuẩn phân loại **4 kiểu biến đổi (Type 1–4)** mà cả Unshade và Jaralyzer dùng lại, đồng thời đo tỷ lệ xuất hiện của 254 lớp lỗi trên Maven Central: **87% (222/254)** bị re-bundle (Type 2 — 36.609 GAV / 6.728 GA), **57% (3.882/6.723)** bị xóa sạch `pom.xml`/metadata (Type 3), **56% (143/254)** bị biên dịch lại (Type 1 — 5.919 GAV / 360 GA), và ít nhất 17 lớp / 89 GA bị đổi package (Type 4, đo qua SootDiff + TLSH < 20).
  - Đánh giá 6 scanner (OWASP DC, Eclipse Steady, GitHub Security Alerts, C1, C2, C3) qua bộ test **Achilles**: **0/6 công cụ** xử lý được đủ 4 kiểu biến đổi.
- **Ý nghĩa với đồ án:** Là bằng chứng thực nghiệm cấp công nghiệp giải thích vì sao phải giải đồng thời cả Type 1–4 thay vì chỉ quét metadata.

### B. PScan (ICSE 2026 — SOTA Kiểm tra Bản vá cho Java Binary bị Làm rối mã)
- **Tệp PDF:** [`ICSE2026_PScan.pdf`](../Tài%20liệu/ICSE2026_PScan.pdf) (13 trang · DOI: `10.1145/3744916.3787802` · repo: https://github.com/IMZGforever/PScan)
- **Tác giả:** Lige Zhan, Jiang Ming, Chenke Luo, Letian Sha, Guojun Peng, Jianming Fu (Wuhan Univ., Tulane Univ., NJUPT)
- **Cách họ làm chi tiết (2 sáng kiến chính trên Soot + Gurobi):**
  1. *Tinh chỉnh đặc trưng mờ có dẫn hướng ràng buộc (Constraint-Guided Fuzzy Feature Refinement):* Các công cụ chịu obfuscation cũ (PHunter) thay mọi tên hàm/lớp người dùng bằng ký hiệu `"X"`, dẫn tới bản vá nhỏ như đổi `getExecutable()` → `getLExecutable()` (`CVE-2017-1000487`) bị mờ hóa giống hệt nhau (gây **19,6%** lỗi của PHunter). PScan chọn các hàm được gọi bị sửa trong bản vá (*improvable methods*), dùng hồ sơ hàm thô (signature, field types, callers/callees, Jaccard > $\theta_2 = 0.8$) tìm **ánh xạ 1–1 duy nhất** trong binary thỏa 2 ràng buộc OOP, rồi khôi phục lại tên thật (đạt **100%** độ chính xác tinh chỉnh trên >91,7% bản vá).
  2. *So khớp Patch Digest bằng Quy hoạch Nguyên Nhị phân (BIP — giải bằng Gurobi):* Dùng Soot duyệt DFS trên CFG (mở vòng lặp 1 lần) rút 3 đặc trưng đường thực thi (*path constraints* so bằng fuzzy tree edit-distance + Hungarian, *method calls*, *variable types*), tối đa hóa tổng tương đồng $\text{Pre\_Sim} + \text{Post\_Sim}$ kèm **2 ràng buộc cứng**: **(R1)** các method cùng lớp TPL phải ánh xạ vào cùng 1 lớp binary; **(R2)** cùng 1 method ở bản trước vá và sau vá phải ánh xạ tới cùng 1 method binary. Quyết định `patched` nếu $\text{Post\_Sim} > \text{Pre\_Sim}$.
- **Số liệu thật:** Trên bộ 104 CVE / 31 TPL × 5 tập (gốc + DashO, Obfuscapk, ProGuard, Allatori; ~1.045–1.101 cặp mỗi tập):
  - Không làm rối mã: **PScan 99,2%**, PPT4J 94,6%, BScout 93,1%, PHunter 90,1%.
  - Bị làm rối mã (trung bình 4 obfuscator): **PScan 96,6%** (tổng thể **97,1%**) so với PHunter 82,1% (+15,0 điểm %), trong khi BScout (30,4%) và PPT4J (29,5%) sụp đổ hoàn toàn. Tỷ lệ ghép nhầm hàm giảm từ 18,4% (PHunter) xuống **1,5%**.
  - Thực tế (5 bản IntelliJ IDEA + 14.000 app Google Play, 63 ca): PScan đúng **62/63 (98,4%)** so với PPT4J 88,9% (56/63), BScout & PHunter 87,3%.
- **Hạn chế & liên hệ với đồ án:** Rất nặng và chậm (**51,5 giây/ca** trên máy Xeon Gold 256 GB RAM — chủ yếu do Soot tiền xử lý), cần bộ giải thương mại **Gurobi**, cần có sẵn cả 2 JAR trước/sau vá + diff + công cụ tìm TPL bên ngoài (`LibScan`), không khôi phục SBOM hay sinh VEX, và vẫn trượt khi gặp dead-code removal hoặc app packing. Đồ án của ta định vị rõ: trên hệ sinh thái **Java server Maven** (nơi đo `obfscan.py` cho thấy 0/523 thư viện bị làm rối tên), lõi thuần Python nhanh hơn rất nhiều cho rebundle/shade/backport; khi phát hiện tín hiệu obfuscation 3 mức thì **cảnh báo và chuyển `in_triage`** (hoặc bàn giao công cụ chuyên trị obfuscation như PScan) thay vì kết luận sai.

### C. TIVER (ICSE 2025 — Phiên bản Thích ứng & Phân cụm loại Nhiễu cho C/C++)
- **Tệp PDF:** [`ICSE2025_TIVER.pdf`](../Tài%20liệu/ICSE2025_TIVER.pdf) (12 trang · DOI: `10.1109/ICSE55347.2025.00188` · repo: https://github.com/youngjaechoi7/TIVER-public)
- **Tác giả:** Youngjae Choi, Seunghoon Woo (Korea University)
- **Cách làm & số liệu thật:**
  - Khảo sát **2.025 dự án C/C++ phổ biến trên GitHub** (570 triệu dòng mã, 1.918 thành phần OSS): **67% thành phần pha trộn nhiều phiên bản cùng lúc** (trung bình **3,49 phiên bản/thành phần**; chỉ 33% là đơn phiên bản — ví dụ ReactOS pha 6 bản Libxml2, FreeBSD pha >10 bản OpenSSH do backport từng phần). Ép 1 phiên bản duy nhất gây tới 77% FP (theo V1SCAN).
  - Pipeline 4 bước: (1) Băm mức hàm dựa trên CENTRIS + Ctags (kho 10.417 OSS); (2) Chuẩn hóa chuỗi phiên bản `major.minor.patch`; (3) **Phân cụm cây thư mục bằng Tổ tiên Chung Thấp nhất (LCA)** của các tệp trùng tên (phân biệt bản trùng đã biết/chưa biết) + **tỉa nhiễu ngưỡng $\theta = 0.03$** (loại cụm chiếm <3% số hàm tái sử dụng); (4) Sinh **phiên bản thích ứng** (`v0`, `~v0`, `^v0`, `*v0`) kèm bảng phiên bản từng hàm cho CycloneDX SBOM.
  - Kết quả: Phân biệt thành phần trùng lặp đạt **88,46% Precision / 91,63% Recall** (vượt CNEPS 42% Recall); loại nhiễu **86,00% Precision / 86,84% Recall**; tốc độ trung bình **1,67s/dự án** (chưa tính CENTRIS); kiểm chứng lỗ hổng loại được **1.847/2.267 (81,47%) FP** (1.359 hàm không tái sử dụng + 488 hàm đã vá) và cứu **507 FN**.
- **Hạn chế & liên hệ với đồ án:** Chỉ làm việc trên **mã nguồn C/C++**, phụ thuộc cấu trúc thư mục và tên tệp (gãy nếu bị đổi tên hoặc biên dịch gộp thành fat JAR bytecode), và phụ thuộc độ chính xác bước đầu của CENTRIS (vốn có 38,3% FP). Đóng góp tư tưởng quan trọng cho đồ án của ta: **không ép đoán 1 số phiên bản duy nhất khi mã nguồn/bytecode bị pha trộn hoặc backport**, mà giữ tập phiên bản ứng viên và xác minh lỗ hổng trực tiếp ở mức method.

### D. LibScout (ACM CCS 2016 — Công trình Kinh điển Nhận diện Android TPL)
- **Tệp PDF:** [`CCS2016_LibScout.pdf`](../Tài%20liệu/CCS2016_LibScout.pdf) (12 trang · DOI: `10.1145/2976749.2978333`)
- **Tác giả:** Michael Backes, Sven Bugiel, Erik Derr (CISPA, Saarland University & MPI-SWS) *(đính chính: đúng 3 tác giả)*
- **Cách làm & số liệu thật:**
  - Cài đặt trên khung WALA (3,5 kLOC). Dựng **cây băm Merkle 3 tầng** (Package → Class → Method, băm MD5 128-bit) chỉ từ **phân cấp lớp và fuzzy method descriptor** (bỏ tên hàm, đổi mọi kiểu không thuộc Android SDK thành `"X"`, bỏ synthetic/bridge method) — **hoàn toàn không đọc thân hàm**. So khớp từ trên xuống kết hợp kiểm tra quan hệ cây package (cha/con/anh em) bằng quay lui (ngưỡng partial match 0,6).
  - Đánh giá trên 164 thư viện Android (2.065 phiên bản) và 3.590 ứng dụng top Google Play (96.995 APK): **59,3% (1.225/2.065)** phiên bản có profile duy nhất, ~40% trùng cụm trung bình 2,77 phiên bản liên tiếp; **70,40%** thư viện nhúng trong app bị lỗi thời (trễ trung bình 324 ngày); phát hiện 61 phiên bản SDK quảng cáo dùng sai API mã hóa ảnh hưởng 296 top app (3,7 tỷ lượt cài).
- **Hạn chế & ranh giới với đồ án:** Vì cố tình bỏ qua thân hàm để chống control-flow randomization, LibScout **không thể phát hiện bất kỳ bản vá bảo mật nào giữ nguyên chữ ký API** (chính là lý do 40% phiên bản bị trùng nhau và không thể dùng để xác minh lỗ hổng hay Debian backport), đồng thời hỏng khi bị làm phẳng package hoặc cắt gọn >40% số lớp. Đồ án của ta đọc trực tiếp **thân lệnh bytecode đã chuẩn hóa ở mức method** để phân biệt rành mạch bản lỗi và bản vá ngay cả khi API không đổi.
