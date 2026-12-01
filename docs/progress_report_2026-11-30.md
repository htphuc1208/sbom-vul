# Báo cáo tiến độ — 30/11/2026

Đề tài: Khôi phục thành phần bị ẩn trong SBOM từ Java bytecode và kiểm tra trạng thái CVE.

Ghi chú này tóm tắt lại những gì em đã làm tới 30/11 theo trình tự: khái niệm nền → pilot và cách gán nhãn → 3 thí nghiệm mở rộng → chạy thử trên 30 JAR phát hành thật (held-out) → app SBOM Studio → hạn chế và việc làm tiếp.

---

## 1. Bài toán và một số khái niệm dùng xuyên suốt

Đầu vào là một file **JAR**. Em tách bài toán thành 2 câu hỏi riêng:
1. Bên trong JAR có mã của thư viện nào, bắt nguồn từ phiên bản nào? (`JAR -> {thư viện, tập phiên bản ứng viên}`)
2. Phần mã liên quan đến **CVE** còn lỗi hay đã được vá?

### Artifact, SBOM và các biến đổi khi build

- **Artifact**: sản phẩm build và phân phối, ở đây chủ yếu là file **JAR** (chứa file `.class`, resource và metadata như `pom.properties`, `MANIFEST.MF`).
- **Class / method / bytecode**: code Java biên dịch ra bytecode trong `.class`. Có thể so khớp ở 2 mức: mức class và mức từng method.
- **GAV và GA**: `groupId:artifactId:version` là **GAV** (ví dụ `commons-io:commons-io:2.6`). Bỏ version đi là **GA**, chỉ định danh thư viện.
- **Upstream và distributed artifact**: **upstream** là thư viện gốc; **distributed artifact** là gói phân phối tới người dùng (có thể nhúng mã của nhiều upstream).
- **SBOM và hidden dependency**: **SBOM** là danh sách thành phần của phần mềm. **Hidden dependency** là thư viện có mã nằm trong JAR nhưng không được khai báo trong SBOM.

Các biến đổi làm công cụ so khớp hay trượt:

| Biến đổi | Chuyện gì xảy ra |
|---|---|
| **Rebundle** | Đóng gói mã thư viện chung vào 1 JAR với app hoặc thư viện khác. |
| **Relocate** | Đổi package của class, ví dụ `org.apache.commons.io.*` thành `com.acme.shaded.io.*`. |
| **Minimize / shrink** | Xóa class, method hoặc field được cho là không dùng (Maven Shade hoặc ProGuard). |
| **Recompile** | Biên dịch lại cùng source bằng compiler khác (`javac`, `ECJ`) hoặc target Java khác → bytecode đổi dù source y nguyên. |
| **Optimize** | Tối ưu bytecode làm thân method đổi dù tên class/method vẫn còn. |
| **Obfuscate** | Đổi tên class và member thành `a`, `b`… làm hỏng các fingerprint dựa trên tên. |
| **Backport** | Ghép bản vá vào phiên bản cũ mà không đổi số version trong metadata. |

### Reference DB, fingerprint và cách match

- **Reference DB**: kho các **reference JAR** đã biết GAV để đem so với **input JAR**. Lúc đầu pilot chỉ dùng 20 JAR (5 thư viện × 4 phiên bản).
- **Fingerprint**: hash đại diện cho class hoặc method.
  - **Bytecode hash** (cách của Unshade): hash trực tiếp bytecode class. Bản **unqualified** bỏ tên package khỏi mọi tên kiểu để không bị hỏng khi relocate.
  - **jNorm**: đổi bytecode sang **Jimple** rồi chạy normalization trước khi hash, nhằm giảm lệch do compiler/target.
- **Containment**: tỉ lệ class của reference JAR có mặt trong input JAR (khớp 25/100 class thì containment = 25%).
- **Exact matching vs. Partial matching**: Unshade yêu cầu khớp đủ 100% class (exact). Partial matching trong pilot chỉ cần khớp ≥ 3 class và containment ≥ 10%.
- **Origin attribution (`origin` / `origin5`) và candidate version set**:
  - Giả sử input JAR có 25 class khớp với cả `commons-io` lẫn `jcasbin` (vì `jcasbin` đóng gói trọn `commons-io`). Nếu chỉ đếm số class khớp thì hai bên hòa.
  - `origin` nhìn thêm tên package của các class khớp (`org.apache.commons.io`) so với `groupId`/`artifactId` và tỉ lệ class khớp để ưu tiên thư viện gốc (`commons-io`).
  - `origin5` áp dụng cùng luật đó khi hai bên lệch nhau ≤ 5% (cần cho jNorm vì hash của jNorm hơi dao động theo ngữ cảnh JAR).
  - Nếu nhiều version của cùng 1 thư viện vẫn hòa điểm (ví dụ khớp ngang nhau giữa `2.6` và `2.7`), em giữ cả tập **candidate version set** thay vì chọn bừa một bản.

### Hai cách đánh giá CVE

- **Theo tọa độ Maven (cách SCA hay dùng)**: tra GAV dự đoán trong **OSV** xem có nằm trong dải bị ảnh hưởng không.
- **Theo bằng chứng mã**: lấy danh sách class hoặc method bị sửa trong **fix commit**, kiểm tra mã trong input JAR giống bản trước vá hay sau vá. Đầu ra có 3 trạng thái: **có lỗi**, **không lỗi**, hoặc **không xác định** (chuyển rà soát).
- Khi xuất SBOM theo **CycloneDX 1.6**, có thể ghi riêng tập ứng viên vào `evidence.identity`, ghi backport vào `pedigree.patches`, và ghi trạng thái CVE vào **VEX**.

---

## 2. Pilot: Unshade hỏng ở đâu và baseline không dùng deep learning làm được tới đâu

Chi tiết nằm ở [`docs/pilot_report.md`](pilot_report.md), code ở [`pilot/pilot.py`](../pilot/pilot.py).

### 2.1. Đọc code Unshade trước khi chạy
Kiểm tra `unshade-core` thấy đúng như dự đoán:
- Unshade đọc class bằng ASM với `SKIP_DEBUG`, ghi lại bằng `ClassWriter(0)` rồi chạy `xxHash128`, không chuẩn hóa bytecode.
- Khâu match dùng `qualified_hashes <@ ?` trong PostgreSQL, tức phải đủ 100% class của phiên bản tham chiếu mới báo.
- Mặc định kho tham chiếu lấy từ `affected.versions` của OSV, không có bản đã vá.

### 2.2. Dựng tập biến thể và reference DB ban đầu
Em chọn **5 thư viện Java**, mỗi thư viện có 1 cặp `(bản lỗi -> bản vá)` và 1 CVE. Mỗi thư viện nhúng vào một app nhỏ `com.acme.App` gọi đúng API bị lỗi (để khi minimize hoặc shrink không xóa nhầm đường gọi chính). Reference DB ban đầu (S1) gồm **20 JAR** (4 phiên bản mỗi thư viện):

| Thư viện | CVE | Reference DB (in đậm: bản lỗi / bản vá đầu tiên) | Target gốc | Số class |
|---|---|---|---|---:|
| `commons-text` | CVE-2022-42889 | `1.8`, **`1.9`**, **`1.10.0`**, `1.11.0` | Java 8 | 135 |
| `commons-collections` | CVE-2015-7501 | `3.1`, `3.2`, **`3.2.1`**, **`3.2.2`** | Java 1.2 | 458 |
| `commons-io` | CVE-2021-29425 | `2.5`, **`2.6`**, **`2.7`**, `2.8.0` | Java 7 | 127 |
| `snakeyaml` *(đang tranh chấp)* | CVE-2022-38752 | `1.30`, **`1.31`**, **`1.32`**, `1.33` | Java 7 | 227 |
| `gson` | CVE-2022-25647 | `2.8.7`, **`2.8.8`**, **`2.8.9`**, `2.9.0` | Java 6 | 181 |

Từ 5 thư viện này em dựng tổng cộng **135 JAR biến thể**, mỗi lần chỉ đổi một yếu tố:
- **95 biến thể đợt đầu**: `rebundle`, `relocate`, `minimize` (Maven Shade), `subset75/50/25` (lặp 3 seed = 45 JAR), `recompile` (javac cùng/khác target, ECJ), `relocate_recompile`, `backport`, `fixed`.
- **40 biến thể đợt sau**: `fixed_recompile` (`javac8`, `ecj8`) và ProGuard 7.10.0 tách riêng 3 chế độ (`shrink`, `obf`, `opt`) cho cả bản lỗi lẫn bản vá.

### 2.3. Cách gán nhãn (ground truth 3 tầng) và mấy lỗi gán nhãn gặp phải

Mỗi JAR được gán **3 loại đáp án riêng**. Ví dụ một JAR lấy `commons-io 2.6` rồi ghép class vá từ `2.7` (`backport`):

| Tầng ground truth | Câu hỏi | Đáp án của ca `backport` |
|---|---|---|
| 1. Danh tính thành phần | Có chứa thư viện nào? | `commons-io` (mẫu dương cho thư viện) |
| 2. Nguồn gốc phiên bản | Dựng từ bản nào? | `2.6` |
| 3. Trạng thái CVE | Còn mã lỗi không? | Không (mẫu âm cho CVE) |

- Cùng một JAR có thể là **mẫu dương** cho câu hỏi này nhưng là **mẫu âm** cho câu hỏi khác.
- Trong **95 biến thể đợt đầu**, có **18 ca âm** cho CVE (`5 fixed` + `5 backport` + `8 subset` bị cắt mất hết class liên quan CVE), nên còn **77 ca dương**. Unshade bắt được `10/77` → recall `0,13`.
- Khi làm phần gán nhãn này em vấp phải 3 vấn đề và phải sửa lại:
  1. **Vòng lặp chọn tay**: lúc đầu danh sách class liên quan CVE do em tự chọn tay, rồi dùng chính nó để tạo `backport`, gán nhãn tầng 3 và chạy `patch vote` → kết quả đẹp giả tạo. Sau em viết [`pilot/fixclasses.py`](../pilot/fixclasses.py) để trích danh sách class tự động từ **fix commit** (tra lần lượt Vul4J → SAP Project KB → OSV/GHSA → tìm issue key trong git log).
  2. **CVE tranh chấp (`snakeyaml`)**: upstream và Debian security tracker đều ghi CVE-2022-38752 là false positive khi cấu hình đúng; danh sách tự động lệch `0/3` với danh sách tay. Em tách `snakeyaml` ra riêng, còn **107 biến thể không tranh chấp**.
  3. **Proxy mức class bị yếu**: quy tắc ban đầu kiểm tra "còn ít nhất 1 class liên quan CVE". Nhưng khi chạy `proguard_shrink`, ProGuard có thể giữ `FilenameUtils.class` (còn 7/35 method) mà xóa mất method có lỗi → nhãn mức class sẽ bị sai. Phần này em hạ xuống mức method ở Experiment 3.

### 2.4. Kết quả trên các baseline phi học sâu

Các baseline thử tăng dần:
1. **Unshade**: bytecode hash + exact 100%.
2. **Bytecode hash + partial**: giữ ứng viên có ≥ 3 class khớp và containment ≥ 10%.
3. **jNorm + exact**: chuẩn hóa Jimple rồi vẫn bắt khớp 100%.
4. **jNorm + partial**: chuẩn hóa Jimple + ngưỡng partial.
5. **+ Patch vote (chọn tay / từ fix commit)**: đếm số class trong danh sách bản vá chỉ khớp bản lỗi vs chỉ khớp bản vá để quyết định cờ CVE (nếu hòa hoặc không có phiếu thì fallback về `jNorm + partial`).

| Cách làm (không dùng deep learning) | 95 biến thể đầu (Recall / Precision) | 15 ProGuard bản lỗi (Recall) | 25 biến thể sạch mới (FP) |
|---|---:|---:|---:|
| 1. Unshade | 0,13 / 1,00 | 0,00 | 0 |
| 2. Bytecode hash + partial | 0,78 / 0,82 | 0,13 | 0 |
| 3. jNorm + exact | 0,06 / 1,00 | 0,00 | 0 |
| 4. **jNorm + partial** | **0,95** / 0,85 | 0,33 | 1 |
| 5. + patch vote (chọn tay, lạc quan) | 1,00 / 0,91 | 0,33 | 1 |
| 6. **+ patch vote (từ fix commit)** | **1,00** / 0,90 | **0,33** | 1 |

Tính trên 107 biến thể không tranh chấp (bỏ `snakeyaml`), chuỗi mạnh nhất đạt **Recall 0,89 / Precision 0,90**.

**Mấy điểm rút ra sau pilot:**
- **Ba thứ ban đầu tưởng phải dùng deep learning thì baseline rẻ đã giải được trên pilot:**
  - Chỉ còn một phần thư viện → hạ ngưỡng partial là xong (45/45 subset).
  - Recompile bằng javac → jNorm kéo containment từ `0,00–0,16` lên `0,83–0,95`.
  - Lệch bản do môi trường build (`commons-collections 3.2.1` bị jNorm + partial nhận nhầm thành `3.2.2`) → patch vote trên class của fix commit bỏ phiếu `6–0` cho `3.2.1`.
- **ProGuard làm gãy toàn bộ baseline** (`obf`: containment `0,00`; `opt`: `0,05–0,09`), nhưng khi em quét thực tế **523 thư viện Java phổ biến** trên Maven Central ([`pilot/obfscan.py`](../pilot/obfscan.py)) thì **0/523 bị obfuscate** (KTC 95%: `0–0,7%`; obfuscation chủ yếu gặp ở SDK Android thương mại như AppLovin, AppsFlyer). Nên chưa đủ cơ sở để lấy obfuscation làm hướng chính trên Java JAR.
- **jNorm hơi khó chịu khi dùng thực tế**: phải build SootUp đúng commit `4a53a8b182`, và output phụ thuộc trạng thái JVM (chạy chung 1 JVM làm lệch 29/21.010 fingerprint → phải tách mỗi JAR 1 JVM riêng).
- **Nguồn gốc phiên bản ≠ trạng thái vá**: ở **8/135 biến thể** (4 backport + 4 recompile của `commons-collections`), phiên bản dự đoán trong SBOM mâu thuẫn với kết quả patch vote. Nếu scanner phía sau chỉ đọc version từ SBOM thì sẽ báo nhầm hoặc bỏ sót CVE.

---

## 3. Ba thí nghiệm mở rộng

Pilot chỉ có 20 JAR tham chiếu và gần như chưa có mẫu âm. Em làm tiếp 3 thí nghiệm để kiểm tra khi kho lớn lên, khi gặp mã không liên quan, và khi đổi sang quyết định CVE ở mức method.

### 3.1. Experiment 1 — Mở rộng kho tham chiếu từ 20 lên 855 JAR
Code: [`pilot/scaling.py`](../pilot/scaling.py) · Kết quả: [`pilot/results/scaling.md`](../pilot/results/scaling.md)

Giữ nguyên 135 truy vấn pilot, tăng kho tham chiếu theo 3 mức:
- **S1 (20 JAR)**: kho pilot ban đầu.
- **S2 (151 JAR)**: toàn bộ các phiên bản đã phát hành của 5 thư viện.
- **S3 (855 JAR byte / 839 JAR jNorm)**: thêm 70 bản từ thư viện gần (`commons-lang3`, `collections4`…), **32 bản sao/wrapper** (`servicemix`, `guicedee`, `liferay`, `jcasbin`, `ratel-api`…), và **645 thư viện phổ biến làm nhiễu**.

| Kho & cách match | Tìm thấy thành phần | Không lẫn thành phần lạ | Đúng version | Số biến thể có thành phần lạ |
|---|---:|---:|---:|---:|
| Byte — S2 `count` | 98 | 98 | 83 | 0 |
| Byte — S3 `count` / `idf` | 95 | **50** | 83 | **48** |
| Byte — S3 **`origin`** | 95 | **95** | 83 | **3** |
| jNorm — S2 `count` | 114 | 114 | 105 | 0 |
| jNorm — S3 `count` | **98** | 70 | **89** | 43 |
| jNorm — S3 **`origin5`** | **113** | **113** | **104** | **0** |

Nhận xét:
- Thêm mọi phiên bản (S2) gần như không làm giảm kết quả; **645 thư viện phổ biến gây 0 báo nhầm**.
- Nhiễu ở S3 hoàn toàn đến từ **các bản sao giống hệt từng byte** (`servicemix`, `jcasbin`…). Trọng số `IDF` không giúp được vì mã giống y hệt. Riêng trên `jNorm`, output của một class phụ thuộc vào các class khác trong cùng JAR nên bản sao thắng hẳn bản gốc vài class (làm mất thành phần gốc ở 16 biến thể).
- Luật rẻ `origin5` gỡ được gần hết (`113/113`, 0 thành phần lạ), nên chỗ cho neural reranking ở bước nhận dạng thành phần là khá nhỏ.

### 3.2. Experiment 2 — Mẫu âm, phiên bản không có trong kho, kiểm tra lại `origin`
Code: [`pilot/negatives.py`](../pilot/negatives.py) · Kết quả: [`pilot/results/negatives.md`](../pilot/results/negatives.md)

| Phép thử | Truy vấn | Kết quả (`origin5`, Byte / jNorm) | Ghi chú |
|---|---|---|---|
| **2a. Ngẫu nhiên** | 270 thư viện phổ biến mới (ngoài kho) | **0** nhầm thư viện, **0** nhầm CVE *(byte)* | Ngưỡng partial an toàn với mã không liên quan. |
| **2a. Fork** | `snakeyaml-engine`, `collections-generic` | **0 / 0** nhầm thành thư viện gốc | Không bị lẫn fork với upstream. |
| **2a. Dùng chung mã** *(thư viện của truy vấn vắng khỏi kho)* | 51 bản của `commons-lang3`, `collections4`, `fileupload`, `tomcat` | **5 / 13** nhầm thư viện; **0 / 30** báo nhầm CVE | **Lỗi lớn nhất**: JAR chỉ có `commons-lang3` bị quy cho gói `vet` (đóng gói cả `lang3` + `commons-io`), thế là **bị báo nhầm 25 CVE của `commons-io`**. |
| **2b. Phiên bản ngoài kho** | 151 bản phát hành (đủ class & 25% class) | Có trong kho: **0** khẳng định sai. Ngoài kho: bắt được **96%** (đủ) / **85%** (25%) | Dùng luật "chắc chắn": chỉ chốt 1 version khi ứng viên duy nhất và không còn class lạ trong cùng package. |
| **2c. Kiểm tra lại `origin`** | 60 bundle Apache ServiceMix + bản gốc | **58/60** chọn đúng bản gốc (`count` hòa 53/60) | Luật `origin` chạy ổn trên dữ liệu chưa từng thấy. |
| **2d. Nhiều thành phần** | 100 JAR ghép 2–3 thư viện (mỗi loại 50% class) | Tìm thấy **262/263** thành phần; thừa `0–0,02`/JAR | Ghép nhiều thư viện không gây rắc rối lớn ở mức này. |

### 3.3. Experiment 3 — Quyết định CVE bằng bằng chứng ở mức method
Code: [`pilot/vulnevidence.py`](../pilot/vulnevidence.py) · Kết quả: [`pilot/results/vulnevidence.md`](../pilot/results/vulnevidence.md)

Thay vì tra OSV theo tọa độ GAV, em tách các **method bị fix commit chạm tới** (tổng 40 method cho 4 CVE không tranh chấp), tính fingerprint thân method trong bytecode (đã bỏ tên package trong constant pool) rồi đối chiếu với dạng trước vá / sau vá. Kết quả có 3 trạng thái: *có lỗi*, *không lỗi*, hoặc *không xác định (`?`)*.

| Tập thử | Số cặp | Theo tọa độ (jNorm) P / R | Mức class (jNorm) P / R (`?`) | **Mức method** P / R (`?`) |
|---|---:|---:|---:|---:|
| Biến thể pilot *(ground truth theo binary)* | 107 (73 lỗi) | 0,85 / 0,82 | 1,00 / 0,73 (28) | **1,00 / 0,97** (5) |
| Mẫu âm dùng chung mã (nguồn vắng kho) | 204 (1 lỗi) | **29 FP** | 0 FP (9) | **0 FP** (9) |
| Bản sao & đóng gói trong S3 | 15 (14 lỗi) | 1,00 / 0,86 | 1,00 / 1,00 | **1,00 / 1,00** |
| Phiên bản ngoài kho *(OSV + có class lỗi)* | 109 (47 lỗi) | 0,73 / 0,96 | 0,95 / 0,85 | **0,96 / 0,98**\* |

*(\* Dùng mức method trước, nếu `?` thì rơi về mức class trên jNorm.)*

Mấy điểm đáng chú ý nhất từ thí nghiệm này:
- **Hết lỗi thừa hưởng CVE qua container**: 29 FP trên mẫu âm dùng chung mã (ca `vet`, `collections4`) giảm về **0**. Đồng thời bắt được *hidden dependency* mà OSV không ghi (`siddhi-map-json` nhúng `gson 2.8.0`).
- **Bắt được lỗi ProGuard xóa mất bản vá dạng hook serialization**: bản vá của `commons-collections 3.2.2` và `gson 2.8.9` thêm `readObject` để chặn deserialize. Vì `readObject` chỉ được Java gọi qua reflection, ProGuard tưởng không dùng nên xóa mất trong khi class vẫn `Serializable` → bản "đã vá" có lỗi trở lại. Cách theo tọa độ không thể biết, còn **mức method bắt được cả 3/3 ca**.
- **Tránh sai lệch dữ liệu OSV**: OSV ghi dải `introduced: 0` nên tính luôn 16 bản 1.x chưa hề có class lỗi là bị ảnh hưởng; so theo mã lỗi thì không bị báo nhầm.

---

## 4. Kiểm chứng trên 30 JAR phát hành thật (Held-out)

Code: [`pilot/heldout.py`](../pilot/heldout.py) · Báo cáo chi tiết: [`docs/heldout_report.md`](heldout_report.md)

Vì các thí nghiệm trên đều là biến thể tự dựng, em chạy thêm một lượt **held-out** trên **30 JAR phát hành thật** với luật chấm và tiêu chí dừng được chốt trước khi chạy ([`pilot/heldout_cases.json`](../pilot/heldout_cases.json)).

### Thiết kế và khóa nhãn
- Gồm **20 JAR nhúng upstream**, **8 JAR đối chứng sạch** cùng dự án và **2 gói Debian** trước/sau backport, trải trên 4 họ upstream:
  - `gRPC / Flink` nhúng **Netty** (`CVE-2025-55163`)
  - `Tika App` nhúng **Commons Compress** (`CVE-2024-25710`)
  - `Flink Shaded Jackson` nhúng **Jackson Core** (`GHSA-h46c-h94j-95f3`)
  - `Hadoop Thirdparty` nhúng **Protobuf** (`GHSA-735f-pc8j-v9w8`)
  - `Debian` backport **Jackson Databind 2.12.1** (`CVE-2022-42003`, theo DSA-5283-1)
- Nhãn được đối chiếu độc lập từ `pom.xml`, `build.gradle`, advisory của maintainer, Debian DSA/changelog, và kiểm tra đường dẫn class + SHA-256 thực tế trong JAR trước khi khóa dữ liệu. Toàn bộ 30 JAR truy vấn nằm ngoài kho tham chiếu (153 JAR gồm 63 release upstream + 80 nền + 10 wrapper lân cận).

### Kết quả (30 JAR, gồm 11 ca bị ảnh hưởng, 11 ca đã vá, 8 đối chứng)

| Cách làm | Tìm được upstream / 20 | Đúng cả gói phân phối & upstream / 20 | Quyết định / 30 | TP / 11 | FP | FN | Chuyển rà soát |
|---|---:|---:|---:|---:|---:|---:|---:|
| Metadata (`pom.properties`) | 5 | 0 | 7 | 4 | 1 | 0 | 23 |
| Metadata + class (`origin5` greedy) | 12 | 3 | 18 | 9 | 1 | 0 | 12 |
| Quan hệ nguồn gốc + tọa độ | **20** | 3 | 22 | 11 | 1 | 0 | 8 |
| Quan hệ nguồn gốc + bằng chứng class | **20** | 3 | 21 | 10 | 0 | 0 | 9 |
| **Quan hệ nguồn gốc + bằng chứng method** | **20** | 3 | 22 | **11** | **0** | **0** | 8 |

### Rút ra từ đợt held-out
1. **Wrapper trong kho tham chiếu có thể che mất upstream**: ở baseline greedy (`Metadata + class`), một wrapper lân cận ăn hết các class khớp khiến hệ thống bỏ sót **8/20 upstream** (5 Netty, 3 Jackson Core). Giữ bằng chứng theo từng GA thì lấy lại đủ 20/20.
2. **Phân biệt được backport thật trên Debian**: cả hai gói Debian đều mang tọa độ Maven `jackson-databind:2.12.1`, nên tra tọa độ báo lỗi cả hai (1 FP). Bằng chứng mức method phân biệt đúng cả bản trước vá và bản sau vá (`0 FP, 0 FN`).
3. **Vẫn ra đúng quyết định khi rút bản upstream khỏi kho**: thử bỏ 16 phiên bản upstream đúng ra khỏi kho, cách method vẫn đúng **22/22 quyết định** (`11 TP, 11 sạch`).
4. **Quyết định theo tiêu chí đã chốt trước**: **dừng phát triển matcher tổng quát** vì số quan hệ chốt đủ cả GAV gói phân phối lẫn upstream vẫn đứng ở `3/20` (16/28 JAR Maven thiếu `pom.properties` gói ngoài) và lỗi advisory mới giảm ở 1 họ (Debian backport), chưa đạt ngưỡng ≥ 2 họ đặt ra ban đầu. Tuy nhiên 2 kết quả thực nghiệm riêng rất rõ để theo tiếp: ảnh hưởng của wrapper trong kho tham chiếu, và mức lệch giữa metadata phiên bản với trạng thái vá ngoài đời.

---

## 5. App: SBOM Studio

Code ở [`studio/`](../studio/README.md) và [`ui/`](../ui/README.md).

Em dựng thêm một web app cục bộ (**SBOM Studio**, chạy ở `127.0.0.1:8765`) để kiểm định SBOM, thử pipeline khôi phục và review kết quả bằng tay thay vì chỉ xem CSV:

- **Stack**: Backend Python 3.12 + **FastAPI** ([`studio/server.py`](../studio/server.py)), lưu trên **SQLite** theo cấu trúc `Project -> Release -> Analysis`. Frontend dùng HTML/CSS/JS thuần ([`ui/`](../ui/)).
- **Chạy offline và tái lập được**:
  - Đóng gói sẵn JSON Schema **CycloneDX 1.4–1.7** trong `studio/schemas/`.
  - Tải và chạy **OSV-Scanner 2.7.1 offline** cùng snapshot Maven (`all.zip`) có kiểm tra SHA-256 qua [`studio/bootstrap.py`](../studio/bootstrap.py).
  - Nạp bộ tool Java từ pilot (`HashDump`, `JNormDump` và kho S1 cho 2 profile `raw` / `jnorm`) bằng cờ `--java-from-pilot`.
- **Các màn hình chính**:
  - **New Analysis**: hỗ trợ 3 chế độ `sbom-only`, `artifact-assisted` (SBOM + JAR), và `artifact-only` (chỉ nộp JAR — đọc `pom.properties`, cả JAR lồng bên trong, rồi đối chiếu fingerprint).
  - **Recovery**: liệt kê ứng viên kèm bằng chứng (metadata, SHA-256, fingerprint), cho phép người dùng duyệt / từ chối / hoàn tác từng đề xuất và lưu lịch sử quyết định.
  - **Vulnerabilities & Remediation**: so sánh danh sách lỗ hổng giữa bản xem trước và bản đã duyệt.
  - **Research Lab**: chấm lại trực tiếp CSV của pilot ([`studio/research.py`](../studio/research.py)) để so `Unshade`, `raw (partial)` và `jNorm` ngay trên giao diện.

---

## 6. Hạn chế hiện tại và việc làm tiếp

### Hạn chế còn tồn tại
- Dữ liệu còn nhỏ: pilot có 5 thư viện (4 CVE không tranh chấp), held-out có 30 JAR (4 họ upstream).
- Fingerprint mức method hiện mới chạy trên bytecode thô, chưa có bản jNorm theo từng method nên một số ca recompile bằng ECJ hoặc ProGuard optimize vẫn rơi vào `?`.
- Nhận dạng GAV của gói phân phối ngoài còn thấp (`7/28` JAR Maven trên held-out do thiếu `pom.properties`; sau khi xem lại thấy kết hợp `Implementation-Title` với POM nhúng lấy thêm được 5 ca, nhưng chưa đưa vào bản chốt).
- SBOM Studio hiện mới nối kho S1 và tra OSV theo tọa độ, chưa đưa phần kiểm tra mức method và xuất CycloneDX `pedigree`/`VEX` vào.

### Việc làm tiếp
1. Mở rộng khảo sát thực nghiệm trên nhiều JAR phát hành thật hơn (tập trung vào các gói shaded/wrapper và các gói backport của distro Linux như Debian) để đo rõ 2 hiện tượng đã thấy ở held-out.
2. Nâng cấp bằng chứng mức method (thử chuẩn hóa jNorm ở mức method cho các ca `?`) và lấy thêm CVE có test **PoV từ Vul4J** để ground truth tầng 3 chắc hơn.
3. Cập nhật SBOM Studio: bổ sung luật đọc danh tính gói phân phối ngoài, tích hợp quyết định CVE 3 trạng thái ở mức method và xuất CycloneDX 1.6 (`pedigree`/`evidence`/`VEX`).
