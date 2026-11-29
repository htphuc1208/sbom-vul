# Pilot: Unshade thất bại ở đâu, jNorm sửa được bao nhiêu, và còn lại gì cho học sâu?

*Ngày chạy: 2026-11-28 · Unshade `b39cc3a` · jNorm 2.0.0 (`stschott/jnorm-tool` `5a615a3`) trên SootUp develop `4a53a8b182` ·
ProGuard 7.10.0 · 5 thư viện, 135 artifact biến đổi, 20 phiên bản tham chiếu.*
Mã: [`pilot/pilot.py`](../pilot/pilot.py) · Số liệu: [`pilot/results/`](../pilot/results/)

## Tóm tắt

| Cách tiếp cận (không cách nào dùng học sâu) | 95 biến thể ban đầu: recall / precision CVE | 15 biến thể ProGuard của bản lỗi: recall | 25 biến thể sạch mới: FP |
|---|---:|---:|---:|
| Unshade (hash byte, phải có đủ mọi class) | 0,13 / 1,00 | 0,00 | 0 |
| Hash byte + so khớp từng phần (≥ 10% class) | 0,78 / 0,82 | 0,13 | 0 |
| jNorm + phải có đủ mọi class (baseline ghi trong kế hoạch) | 0,06 / 1,00 | 0,00 | 0 |
| **jNorm + so khớp từng phần** | **0,95** / 0,85 | 0,33 | 1 |
| + bỏ phiếu trên class bản vá, danh sách chọn tay (*lạc quan, mục 4.4*) | 1,00 / 0,91 | 0,33 | 1 |
| **+ bỏ phiếu trên class bản vá, danh sách trích tự động từ fix commit** (mục 4.5) | **1,00** / 0,90 | **0,33** | 1 |

*"25 biến thể sạch mới" = bản vá biên dịch lại bằng javac/ECJ và bản vá qua ProGuard (mục 4.6). Gộp cả 135 biến thể, chuỗi mạnh nhất
đạt recall 0,89 và precision 0,89. "Báo CVE" nghĩa là phiên bản dự đoán nằm trong dải bị ảnh hưởng của OSV, không chỉ đúng bản lỗi
được nhúng.*

1. **Giả thuyết về Unshade là đúng, ở cả mã nguồn lẫn thực nghiệm.** Unshade chỉ báo một phiên bản khi *mọi* hash class của phiên
   bản đó có mặt (`ah.qualified_hashes <@ ?::bigint[]`). Nó trượt 100% các biến thể minimize, tập con, recompile và ProGuard.
2. **Ba đóng góp có vẻ tự nhiên đã có baseline phi học sâu giải được trên pilot:**
   - "Chỉ còn một phần thư viện": hạ ngưỡng là đủ (45/45 tập con).
   - "Recompile bằng javac": jNorm đưa containment của phiên bản đúng từ 0,00–0,16 lên 0,83–0,95.
   - "Chọn phiên bản theo bằng chứng bản vá": bỏ phiếu trên class của fix commit giải được ca commons-collections. Ở đó jNorm + từng
     phần nhận 3.2.1 (lỗi) thành 3.2.2 (vá) vì phần lệch do môi trường build, trong khi class bản vá bỏ phiếu 6–0 cho 3.2.1.
3. **ProGuard là nơi mọi cách phi học sâu gãy**, và là khoảng trống rõ nhất *trên pilot* (mục 4.6). Nhưng ngoài đời nó hiếm trong
   thư viện Java (điểm 7):
   - Obfuscation: containment 0,00 kể cả sau jNorm, nên không cách nào tìm thấy thư viện (0/5).
   - Tối ưu hóa: containment 0,05–0,09. Báo đúng CVE 2/5, nhưng commons-collections (cả bản lỗi lẫn **bản vá**) đều bị nhận thành 3.2,
     nên bản vá thành FP.
   - Shrinking: báo đúng 3/5.
   - Lưu ý: nhận dạng thư viện trong ứng dụng Android đã bị obfuscate là một hướng nghiên cứu lâu năm (LibScout, LibID, ATVHunter…).
     Đó là related work và baseline bắt buộc nếu đề tài đi theo hướng này.
4. **ECJ yếu hơn dự đoán.** Với ECJ, ở 3/5 thư viện không còn class bản vá nào khớp, nhưng bằng chứng ở mức phiên bản vẫn đủ. Bản vá
   biên dịch bằng ECJ được nhận đúng là bản vá 5/5, và không sinh FP nào.
5. **Còn lại hai vấn đề nhỏ hơn**: vendor vá ở class khác với fix commit upstream (snakeyaml backport, vote không thấy bản vá), và thiếu
   bằng chứng phân biệt phiên bản (gson 2.8.7/2.8.8; mã lỗi bị loại ở 8/45 tập con).
6. **jNorm khó tái lập và không hoàn toàn tất định** (mục 4.1). Có 5 vấn đề phải xử lý, trong đó output của một class còn phụ thuộc
   vào trạng thái JVM: 29/21.010 fingerprint khác nhau giữa chạy chung một JVM và mỗi JAR một JVM.
7. **Ngoài đời, obfuscation hầu như không có trong thư viện Java** (mục 4.7):
   - 0/523 JAR thư viện phổ biến bị obfuscate (KTC 95%: 0–0,7%).
   - SDK Android thương mại thì có, kể cả OM SDK bị obfuscate và đóng gói bên trong AppLovin và Unity Ads.
   - Vì vậy **chọn hướng B cho Java JAR** (mục 5). Hướng A chỉ hợp lý nếu chuyển sang Android, hoặc nếu fat JAR/ứng dụng (chưa đo) cho
     tỉ lệ khác.

## 1. Kiểm chứng thuật toán của Unshade trong mã nguồn

| Khía cạnh | Mã nguồn (`unshade-core`) | Hệ quả |
|---|---|---|
| Fingerprint | `JarProcessingServiceImpl.processJar`: ASM đọc class với `SKIP_DEBUG`, ghi lại bằng `ClassWriter(0)`, rồi xxHash128 trên toàn bộ byte | Không chuẩn hóa; phiên bản class file, thứ tự constant pool, mã do compiler sinh ra đều đi vào hash |
| Hash "unqualified" | `UnqualifyingRemapper`: bỏ package của **mọi** tên kiểu (kể cả `java/lang/String` thành `String`) | Bền với relocate; không bền với đổi tên class hay biến đổi trong thân method |
| Matching | `findIncludedArtifacts`: `qualified_hashes <@ ?` (containment của mảng PostgreSQL) | Phải có **toàn bộ** class của phiên bản đó; thiếu 1 class hoặc 1 class khác byte là trượt |
| Kho tham chiếu | `OsvInputSourceProcessor`: chỉ các phiên bản có trong `affected.versions` của OSV | Theo mặc định không có bản đã vá, nên không thể khẳng định "đây là bản sạch" |

Vấn đề khi tái lập (đã khắc phục cục bộ, không sửa mã của Unshade):
- `.env.example` thiếu `HIBERNATE_POOL_SIZE`, Hikari ném `NumberFormatException` và mọi lệnh đều crash. Đã thêm `HIBERNATE_POOL_SIZE=4`.
- `docker-compose.yml` mount volume vào `/var/lib/postgresql/data`, nhưng `postgres:18-alpine` từ chối mount này. Đã sửa bằng
  [`pilot/unshade-compose.override.yml`](../pilot/unshade-compose.override.yml).

## 2. Thiết kế

Mỗi thư viện có một phiên bản lỗi được nhúng vào một "ứng dụng" nhỏ (`com.acme.App` gọi đúng API liên quan CVE). Mỗi lần chỉ đổi
**một yếu tố**:

| Thư viện | Lỗi → vá | CVE | Target gốc (bản lỗi) | Class |
|---|---|---|---|---:|
| commons-text | 1.9 → 1.10.0 | CVE-2022-42889 | Java 8 | 135 |
| commons-collections | 3.2.1 → 3.2.2 | CVE-2015-7501 | Java 1.2 (bản vá: 1.3) | 458 |
| commons-io | 2.6 → 2.7 | CVE-2021-29425 | Java 7 (bản vá: 8) | 127 |
| snakeyaml | 1.31 → 1.32 | CVE-2022-38752 | Java 7 | 227 |
| gson | 2.8.8 → 2.8.9 | CVE-2022-25647 | Java 6 | 181 |

Kho tham chiếu gồm 4 phiên bản mỗi thư viện (bản lỗi, bản vá và các bản lân cận), import bằng chính `import-gav` của Unshade.

| Biến thể | Cách tạo |
|---|---|
| rebundle / relocate / minimize | `maven-shade-plugin` 3.6.0 thật (không relocate / có relocate / relocate + `minimizeJar`) |
| subset75/50/25 | Giữ ngẫu nhiên 75/50/25% class top-level (kèm inner class), 3 seed |
| recompile_javac_same, recompile_ecj_same | Biên dịch lại `-sources.jar` với **cùng target** bản gốc (chỉ làm được với target ≥ 7: text, io, snakeyaml) |
| recompile_javac8 / javac17 / ecj8 | javac 17 `--release 8` / `--release 17` / ECJ 3.33 `--release 8` (commons-collections dùng release 7 vì không biên dịch được ở 8+) |
| relocate_recompile | Kiểu "clone": find/replace tên package trong source rồi biên dịch (`--release 8`) |
| backport | Bản lỗi, thay các class liên quan bản vá bằng class của bản vá (giả lập vendor tự vá, không tăng version) |
| fixed | Bản vá, rebundle nguyên vẹn |
| fixed_recompile_javac8 / fixed_recompile_ecj8 | Source của **bản vá** biên dịch lại bằng javac / ECJ (mục 4.6) |
| proguard_shrink / proguard_obf / proguard_opt (+ `fixed_` cho bản vá) | ProGuard 7.10.0, chỉ giữ `App.main`: chỉ shrink / chỉ obfuscate / chỉ tối ưu (mục 4.6) |

"Có mã lỗi" = phiên bản lỗi, không phải backport, và còn ít nhất một class liên quan CVE (so theo tên đơn giản).

Các baseline (đều không học sâu):
- **Partial**: báo thư viện nếu một phiên bản có ≥ 3 class và ≥ 10% class khớp unqualified hash; phiên bản báo ra là phiên bản có
  nhiều class khớp nhất (hòa thì báo tất cả).
- **jNorm + exact / jNorm + partial**: cùng luật của Unshade / cùng luật partial, nhưng trên hash của Jimple đã chuẩn hóa bằng jNorm.
- **Patch vote**: trên các class liên quan bản vá, đếm class chỉ khớp bản lỗi và class chỉ khớp bản vá; nếu không có bằng chứng hoặc hòa
  thì dùng kết quả jNorm + partial.

## 3. Kết quả trên hash byte (Unshade và partial)

| Biến thể | n | Containment (qual / unqual) | Unshade: thành phần | Unshade: đúng version | Partial: thành phần | Partial: đúng version | Có mã lỗi |
|---|---:|---:|---:|---:|---:|---:|---:|
| rebundle | 5 | 1.00 / 1.00 | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 |
| relocate | 5 | 0.00 / 1.00 | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 |
| minimize | 5 | 0.00 / 0.48 | 0/5 | 0/5 | 4/5 | 4/5 | 5/5 |
| subset75 | 15 | 0.74 / 0.74 | 0/15 | 0/15 | 15/15 | 15/15 | 14/15 |
| subset50 | 15 | 0.50 / 0.50 | 0/15 | 0/15 | 15/15 | 14/15 | 13/15 |
| subset25 | 15 | 0.25 / 0.25 | 0/15 | 0/15 | 15/15 | 14/15 | 10/15 |
| recompile_javac_same | 3 | 0.79 / 0.79 | 0/3 | 0/3 | 3/3 | 3/3 | 3/3 |
| recompile_ecj_same | 3 | 0.30 / 0.30 | 0/3 | 0/3 | 3/3 | 3/3 | 3/3 |
| recompile_javac8 | 5 | 0.16 / 0.16 | 0/5 | 0/5 | 2/5 | 1/5 | 5/5 |
| recompile_javac17 | 4 | 0.00 / 0.00 | 0/4 | 0/4 | 0/4 | 0/4 | 4/4 |
| recompile_ecj8 | 5 | 0.06 / 0.06 | 0/5 | 0/5 | 2/5 | 1/5 | 5/5 |
| relocate_recompile | 5 | 0.00 / 0.16 | 0/5 | 0/5 | 2/5 | 1/5 | 5/5 |
| backport | 5 | 0.99 / 0.99 | 0/5 | 0/5 | 5/5 | 5/5 | 0/5 |
| fixed | 5 | 1.00 / 1.00 | 5/5 | 5/5 | 5/5 | 5/5 | 0/5 |

Ba quan sát chỉ có ở hash byte:
- **Phiên bản class file nằm trong hash.** Biên dịch lại khác target với bản gốc thì 0% class khớp (4/5 thư viện). Cùng target thì còn
  67–89% (javac) và 28–33% (ECJ).
- **Môi trường build làm sai phiên bản.** Source của commons-io 2.6 biên dịch với `--release 8` có 0 class trùng byte với 2.6 nhưng 75
  class trùng với 2.7 (bản vá, build bằng JDK 8). So khớp từng phần chọn 2.7, nên CVE bị che. jNorm sửa được ca này (mục 4).
- **Bản vá cục bộ vô hình.** Backport khớp 98–99% với bản lỗi. Unshade bỏ sót thành phần (đúng về CVE chỉ là tình cờ, SBOM vẫn thiếu
  thành phần), còn partial báo nhầm CVE.

## 4. Baseline jNorm

### 4.1 Tái lập jNorm: 5 vấn đề

| # | Vấn đề | Xử lý |
|---|---|---|
| 1 | jNorm 2.0.0 phụ thuộc **SootUp `2.0.0-SNAPSHOT`**. SootUp 2.0.0 phát hành thì thiếu API (`LValue`, `org.jspecify`); 3.0.x thì đã đổi API (`MutableStmtGraph`, `sootup.core.transform`) | Build SootUp từ commit develop `4a53a8b182` (2025-09-12, cùng ngày commit cuối của jNorm) |
| 2 | CLI **dừng cả lần chạy** ở class đầu tiên ném lỗi: SootUp `BlockGraphIterator` ném `IndexOutOfBoundsException` trên `commons-io FileUtils.contentEquals` | Driver riêng ([`JNormDump.java`](../pilot/java/JNormDump.java)) bắt lỗi theo từng class. Tỉ lệ lỗi: 17/21.010 class (0,08%), toàn bộ là `FileUtils` của commons-io |
| 3 | **Hết heap** (900 MB) sau class ứng dụng cuối cùng: view chứa cả JDK (`DefaultRuntimeAnalysisInputLocation`), và `getClasses()` nạp mọi class rồi mới lọc `isApplicationClass` | Dừng đọc stream khi đã thấy đủ các class trong JAR (vẫn giữ JDK trong view để resolve kiểu) |
| 4 | **Unqualifier của jNorm vẫn lộ package**: (a) thứ tự member trong Jimple "deterministic" phụ thuộc tên đầy đủ; (b) class constant `class "Lorg/...;"` không bị thay | Sắp xếp các khối member trước khi hash, và bỏ package trong class constant. Với relocate trên commons-io: 87/126 → 126/126 class khớp (kết hợp với cách xử lý vấn đề 5) |
| 5 | **Không tất định giữa các JVM**: thứ tự hai lệnh cast do normalizer chèn vào (và vì vậy cả tên `lc78`/`lc79`) phụ thuộc trạng thái JVM. Chạy chung một JVM thì 29/21.010 fingerprint (28/115 JAR) khác với mỗi JAR một JVM; mỗi JAR một JVM thì lặp lại được (6/6 JAR giống hệt) | Mỗi JAR chạy trong một JVM mới. Lệch còn lại giữa ngữ cảnh khác nhau (gson `ISO8601Utils`, commons-io `Tailer`) không sửa được nếu không phân tích ngữ nghĩa |

### 4.2 Kết quả nhận dạng thành phần (thành phần / đúng phiên bản)

| Biến thể | n | Containment byte | Containment jNorm | Unshade | Partial (byte) | jNorm + exact | jNorm + partial |
|---|---:|---:|---:|---:|---:|---:|---:|
| rebundle | 5 | 1.00 | 1.00 | 5 / 5 | 5 / 5 | 3 / 3 | 5 / 5 |
| relocate | 5 | 1.00 | 0.99 | 5 / 5 | 5 / 5 | 2 / 2 | 5 / 5 |
| minimize | 5 | 0.48 | 0.48 | 0 / 0 | 4 / 4 | 0 / 0 | 4 / 4 |
| subset75 | 15 | 0.74 | 0.70 | 0 / 0 | 15 / 15 | 0 / 0 | 15 / 15 |
| subset50 | 15 | 0.50 | 0.45 | 0 / 0 | 15 / 14 | 0 / 0 | 15 / 14 |
| subset25 | 15 | 0.25 | 0.22 | 0 / 0 | 15 / 14 | 0 / 0 | 15 / 14 |
| recompile_javac_same | 3 | 0.79 | **0.95** | 0 / 0 | 3 / 3 | 0 / 0 | 3 / 3 |
| recompile_ecj_same | 3 | 0.30 | 0.43 | 0 / 0 | 3 / 3 | 0 / 0 | 3 / 3 |
| recompile_javac8 | 5 | 0.16 | **0.90** | 0 / 0 | 2 / 1 | 0 / 0 | 5 / 4 |
| recompile_javac17 | 4 | 0.00 | **0.83** | 0 / 0 | 0 / 0 | 0 / 0 | 4 / 4 |
| recompile_ecj8 | 5 | 0.06 | 0.45 | 0 / 0 | 2 / 1 | 0 / 0 | 5 / 3 |
| relocate_recompile | 5 | 0.16 | **0.88** | 0 / 0 | 2 / 1 | 0 / 0 | 5 / 4 |
| backport | 5 | 0.99 | 0.98 | 0 / 0 | 5 / 5 | 0 / 0 | 5 / 5 |
| fixed | 5 | 1.00 | 1.00 | 5 / 5 | 5 / 5 | 5 / 5 | 5 / 5 |

Containment của phiên bản đúng sau jNorm, từng thư viện:

| | commons-text | commons-collections | commons-io | snakeyaml | gson |
|---|---:|---:|---:|---:|---:|
| javac `--release 8` | 0.79 → 0.91 | 0.00 → 0.70 | 0.00 → **0.96** (2.7 → 2.6 ✓) | 0.00 → 0.99 | 0.00 → 0.96 |
| javac `--release 17` | 0.00 → 0.81 | không biên dịch được | 0.00 → 0.89 | 0.00 → 0.78 | 0.00 → 0.83 |
| ECJ `--release 8` | 0.30 → 0.39 | 0.00 → 0.47 | 0.00 → 0.46 | 0.00 → 0.46 | 0.00 → 0.46 |

### 4.3 Mức CVE (95 biến thể, 77 có mã lỗi)

| Cách tiếp cận | TP | FN | FP | TN | Precision | Recall |
|---|---:|---:|---:|---:|---:|---:|
| Unshade | 10 | 67 | 0 | 18 | 1.00 | 0.13 |
| Partial (byte) | 60 | 17 | 13 | 5 | 0.82 | 0.78 |
| jNorm + exact | 5 | 72 | 0 | 18 | 1.00 | 0.06 |
| jNorm + partial | 73 | 4 | 13 | 5 | 0.85 | 0.95 |
| jNorm + partial + patch vote | 77 | 0 | 8 | 10 | 0.91 | 1.00 |

Không cách nào báo nhầm sang thư viện khác (0/95).

### 4.4 Đọc kết quả

- **"jNorm + so khớp tuyệt đối" không dùng được làm baseline.** Chuẩn hóa không ổn định 100% (vấn đề 5), và luật "đủ mọi class"
  biến một class lệch thành trượt cả thành phần, kể cả với rebundle nguyên byte (3/5). Baseline phi học sâu mạnh nhất cần so sánh là
  **jNorm + so khớp từng phần**, không phải Unshade.
- **4 FN còn lại của jNorm + partial** gồm 3 biến thể recompile của commons-collections (nhận thành 3.2.2) và commons-io minimize (chỉ
  còn 2 class, dưới ngưỡng).
- **Ca commons-collections** cho thấy chuẩn hóa *làm sụp* khoảng cách giữa các phiên bản. Hash byte của 3.2.1 và 3.2.2 không trùng class
  nào; sau jNorm thì trùng 416/458. Phần lệch còn lại (42 class) chủ yếu do môi trường build (3.2.1: JDK 1.5, target 1.2; 3.2.2: JDK 1.7,
  target 1.3; cả hai đều ngoài dải target jNorm thiết kế là Java 5–8 và 11), và lệch này nghiêng về 3.2.2. Bằng chứng đúng nằm ở
  class của bản vá: 6 class chỉ khớp 3.2.1, 0 class chỉ khớp 3.2.2.
- **Patch vote với danh sách chọn tay là cận trên lạc quan, không phải kết quả** (mục 4.5 thay bằng danh sách trích từ fix commit). Danh sách class bản vá được chọn tay, và chính danh sách đó dùng để dựng
  backport và định nghĩa "có mã lỗi", nên vòng lặp này thuận lợi theo cách xây dựng. 8 FP còn lại đúng là 8 tập con đã mất mọi class
  bản vá, nơi vote không có bằng chứng. Phần cần nhìn là **lượng bằng chứng**: với ECJ, 3/5 thư viện có **0 class bản vá khớp** với
  bất kỳ phiên bản nào, và vote chỉ đúng nhờ fallback; với javac `--release 17`, commons-text chỉ khớp 1/2 class bản vá có trong bản
  lỗi.

### 4.5 Danh sách class bản vá trích tự động từ fix commit

[`pilot/fixclasses.py`](../pilot/fixclasses.py) thử lần lượt 4 nguồn và dừng ở nguồn đầu tiên cho ra commit:
1. Vul4J (`dataset/vul4j_dataset.csv`, cột `human_patch`);
2. SAP Project KB (`statements/<CVE>/statement.yaml`);
3. link commit hoặc pull request trong bản ghi OSV/GHSA;
4. tìm issue key (JIRA, issue Bitbucket/GitHub, oss-fuzz) từ reference của OSV trong commit message, giới hạn giữa tag bản lỗi và tag bản
   vá.

File `.java` production bị đổi (bỏ thư mục test, chấp nhận mọi source root kể cả `src/java` kiểu Ant) được ánh xạ sang class trong JAR
bản lỗi (class top-level và các inner class). Kết quả: [`pilot/results/fix_classes.json`](../pilot/results/fix_classes.json).

| Thư viện | Nguồn | Commit | File production đổi | Class (kể cả inner) | Trùng danh sách tay |
|---|---|---|---|---:|---:|
| commons-text | Project KB | `b9b40b9` | StringSubstitutor, DefaultStringLookup, InterpolatorStringLookup, StringLookupFactory | 6 | 2/2 |
| commons-collections | Issue key `COLLECTIONS-580`, `collections-3.2.1..collections-3.2.2` | 5 commit | 7 functor class + PrototypeFactory | 11 | 9/9 |
| commons-io | Vul4J `VUL4J-14` (Project KB cho cùng commit) | `2736b6f` | FilenameUtils | 1 | 1/1 |
| snakeyaml | Issue 531 / oss-fuzz 47081, `snakeyaml-1.31..snakeyaml-1.32` | 4 commit (1 có đổi mã) | BaseConstructor, Constructor, SafeConstructor | 22 | **0/3** |
| gson | OSV: PR #1991 (`refs/pull/1991/head`) | `4906461` | LazilyParsedNumber, LinkedHashTreeMap, LinkedTreeMap | 19 | 3/3 |

- Danh sách tự động là **tập cha** của danh sách tay ở 4/5 thư viện. Nó dư nhiều inner class không bị đổi, nhưng vô hại: chỉ những hash
  khác nhau giữa bản lỗi và bản vá mới được bỏ phiếu.
- **snakeyaml lệch hoàn toàn, và bằng chứng tự nó còn tranh cãi.** Commit cuối của issue 531 ghi "*issue 531 is false positive when
  properly configured*". Ba class trong danh sách tay đổi trong 1.32 vì một lý do khác ("Set the limit for incoming data to prevent a
  CVE report in NIST"). Không có nguồn nào ở trên ghi một fix commit chính thức cho CVE-2022-38752.

Mức CVE với hai định nghĩa ground truth cho "có mã lỗi":

| Bỏ phiếu bằng | Truth theo danh sách tay (77 có mã lỗi) | Truth theo fix commit (79 có mã lỗi) |
|---|---|---|
| (không vote) jNorm + partial | P 0,85 / R 0,95 | P 0,87 / R 0,95 |
| Danh sách tay | P 0,91 / R 1,00 | P 0,93 / R 1,00 |
| **Danh sách từ fix commit** | **P 0,90 / R 1,00** | **P 0,92 / R 1,00** |

Phiếu của danh sách tự động trên các biến thể quan trọng (khớp chỉ bản lỗi / chỉ bản vá):

| | javac `--release 8` | javac `--release 17` | ECJ `--release 8` | backport |
|---|---:|---:|---:|---:|
| commons-text | 2 / 0 | 1 / 0 | **0 / 0** | 1 / 3 |
| commons-collections | 6 / 0 | không biên dịch được | 2 / 0 | 1 / 10 |
| commons-io | 1 / 0 | 1 / 0 | **0 / 0** | 0 / 1 |
| snakeyaml | 4 / 0 | 1 / 0 | 1 / 0 | **4 / 0** (vá ở class khác) |
| gson | 2 / 0 | 2 / 0 | **0 / 0** | 0 / 3 |

Đọc bảng:
- **Vòng lặp ở 4.4 đã gỡ được phần lớn.** Danh sách dùng để vote nay đến từ fix commit công khai, không từ người dựng benchmark. Kết quả
  gần như không đổi (chỉ thêm 1 FP: snakeyaml backport).
- **Với javac, bằng chứng bản vá sống sót sau chuẩn hóa ở mọi thư viện**, nên một baseline phi học sâu (jNorm + partial + vote theo fix
  commit) đã giải hết các ca recompile trong pilot, kể cả commons-collections.
- **Với ECJ, bằng chứng bản vá biến mất** ở 3/5 thư viện (0/0). Vote chỉ đúng nhờ fallback sang partial, tức là đúng vì *phiên bản*
  đúng, không phải vì thấy mã lỗi. Mình từng dự đoán biến thể ECJ của bản *đã vá* sẽ làm fallback sai; **đã thử ở mục 4.6, và dự
  đoán này sai**: fallback nhận đúng bản vá 5/5.
- **Vendor vá ở class khác fix commit upstream thì vote không thấy** (snakeyaml backport: 4/0, kết luận "còn lỗi"). Đây là giới hạn
  của mọi cách dựa trên danh sách class của fix commit.

### 4.6 Biến thể làm gãy chuỗi phi học sâu: bản vá biên dịch lại và ProGuard

40 biến thể mới, mỗi loại dựng cho cả bản lỗi và bản vá:
- `fixed_recompile_javac8` / `fixed_recompile_ecj8`: source của **bản vá** biên dịch lại (javac là đối chứng, ECJ là phép thử chính).
- `proguard_shrink`: ProGuard 7.10.0 chỉ shrink (bỏ class, method, field không dùng).
- `proguard_obf`: chỉ obfuscate (đổi tên mọi class và member, giữ nguyên mã).
- `proguard_opt`: chỉ tối ưu bytecode (3 pass).
- `fixed_proguard_*`: ba chế độ trên cho bản vá.

Với ProGuard, chỉ giữ `com.acme.App.main`. Ground truth "có mã lỗi" lấy tên gốc qua file mapping của ProGuard. ProGuard ghi lại **mọi**
class file ở cả ba chế độ: không class nào còn trùng byte với bản gốc, kể cả khi chỉ tối ưu.

| Biến thể | n | Containment byte | Containment jNorm | Unshade | Partial | jNorm + partial | Báo CVE (jNorm + partial + vote fix commit) |
|---|---:|---:|---:|---:|---:|---:|---:|
| proguard_shrink | 5 | 0.13 | 0.25 | 0 / 0 | 2 / 2 | 3 / 3 | 3/5 (có mã lỗi 5/5) |
| proguard_obf | 5 | 0.00 | **0.00** | 0 / 0 | 0 / 0 | **0 / 0** | **0/5** |
| proguard_opt | 5 | 0.05 | 0.08 | 0 / 0 | 0 / 0 | 2 / 1 | 2/5 |
| fixed_recompile_javac8 | 5 | 0.33 | 0.91 | 0 / 0 | 2 / 2 | 5 / 5 | 0/5 (sạch, đúng) |
| fixed_recompile_ecj8 | 5 | 0.11 | 0.45 | 0 / 0 | 2 / 2 | 5 / 5 | 0/5 (sạch, đúng) |
| fixed_proguard_shrink | 5 | 0.13 | 0.25 | 0 / 0 | 2 / 2 | 3 / 3 | 0/5 |
| fixed_proguard_obf | 5 | 0.00 | 0.00 | 0 / 0 | 0 / 0 | 0 / 0 | 0/5 (sạch, đúng do *không thấy gì*) |
| fixed_proguard_opt | 5 | 0.06 | 0.09 | 0 / 0 | 0 / 0 | 2 / 1 | **1/5 FP** |

(Cột nhận dạng: số biến thể tìm thấy thành phần / tìm đúng phiên bản.)

Đọc bảng:
- **Dự đoán của mình về ECJ sai.** Bản vá biên dịch bằng ECJ được jNorm + partial nhận đúng phiên bản ở 5/5 (commons-io 2.7, gson
  2.8.9…) và không sinh FP nào, dù ở 3/5 thư viện không còn class bản vá nào khớp. Bằng chứng ở mức phiên bản (class thêm hoặc đổi
  giữa hai release) đủ thay thế. Riêng commons-collections, mức phiên bản luôn nói 3.2.2 bất kể đầu vào, và vote mới là thứ quyết định
  (bản lỗi: 2/0, bản vá: 0/1).
- **Obfuscation xóa sạch mọi tín hiệu dựa trên tên.** Hash byte, hash unqualified của Unshade, Jimple unqualified của jNorm và vote
  theo tên class đều dựa trên tên kiểu bên trong thân method, nên khi tên bị đổi thì containment bằng 0 ở cả 10 biến thể. Bản vá
  obfuscate được tính "đúng" chỉ vì không tìm thấy gì.
- **Tối ưu hóa và shrinking làm đổi thân method**, nên hash sau chuẩn hóa không khớp dù tên còn nguyên. Shrinking còn bỏ bớt method
  trong class được giữ lại. commons-io shrink chỉ còn đúng 1 class (`FilenameUtils`), dưới ngưỡng ≥ 3 class.
- **Sai phiên bản theo cả hai chiều.** Sau tối ưu hóa, commons-collections 3.2.1 *và* 3.2.2 đều được nhận thành 3.2. Với bản lỗi thì
  vẫn báo đúng CVE (3.2 cũng bị ảnh hưởng), nhưng với bản vá thì thành FP.

**Lưu ý quan trọng về related work.** Nhận dạng thư viện bên thứ ba khi tên bị obfuscate là bài toán chính của mảng *Android TPL
detection*: LibScout (CCS 2016) dùng profile phân cấp class bền với đổi tên; LibID (ISSTA 2019); ATVHunter (ICSE 2021) nhận dạng
*phiên bản* và gắn lỗ hổng. Nếu đề tài nhắm vào obfuscation, đây là baseline phải so, và đóng góp phải cụ thể hơn "bền với
đổi tên": ví dụ phân biệt bản lỗi và bản vá trong mã đã obfuscate và tối ưu, hoặc áp dụng cho JAR Java chứ không phải APK.

### 4.7 Obfuscation trong JAR thật phổ biến đến đâu?

Mục 4.6 cho thấy ProGuard là chỗ duy nhất chuỗi phi học sâu gãy rõ. Câu hỏi tiếp theo: ngoài đời có bao nhiêu JAR như vậy? Mã:
[`pilot/obfscan.py`](../pilot/obfscan.py). Số liệu: [`pilot/results/obfuscation_prevalence.md`](../pilot/results/obfuscation_prevalence.md).

**Bộ phát hiện.** Mỗi JAR được đọc từ xa (cả file nếu ≤ 8 MB, còn lại đọc bằng HTTP Range). Lấy tên mọi class từ danh mục ZIP, rồi
phân tích tối đa 80 class file. Một JAR bị đánh dấu obfuscate nếu có ít nhất một trong ba tín hiệu:

| Tín hiệu | Điều kiện | Bắt được |
|---|---|---|
| Tên class | ≥ 25% class top-level có tên 1–2 chữ thường (`a`, `b`, `aa`…) | Đổi tên mặc định của ProGuard/R8 |
| Tên member | ≥ 10% class được phân tích có ≥ 50% method hoặc field tên 1–2 chữ | Obfuscate nhưng giữ tên class public (`-keep public`) |
| Khuôn tên | ≥ 50% tên class top-level (khác nhau) có cùng dạng ký tự, cùng 2 ký tự đầu và 3 ký tự cuối | Từ điển riêng, ví dụ `AFc1vSDK`, `AFg1kSDK` |

Độ chính xác của bộ phát hiện:
- Trên pilot: bắt đúng 13/13 JAR obfuscate (10 `proguard_obf` + 3 bản `-keep public`), không có FP trên 148 JAR không obfuscate.
- Ngoài đời, trên 3 SDK Android thương mại lấy từ Maven Central làm đối chứng dương:
  - `applovin-sdk` 13.7.1 bị bắt bằng tín hiệu tên member (37/80 class).
  - `af-android-sdk` (AppsFlyer) 7.0.4 bị **bỏ sót** lúc đầu: 252/286 class đặt tên theo từ điển riêng kiểu `AFc1vSDK`. Tín hiệu
    "khuôn tên" được thêm vào sau ca này. Trên mẫu, giá trị khuôn tên cao nhất ở JAR bình thường là 0,09, so với ngưỡng 0,5 và
    0,88 của AppsFlyer.
  - Mã của chính Unity Ads (`unity-ads` 4.22.0) không bị obfuscate.
  - **IAB Open Measurement SDK bị obfuscate rồi đóng gói bên trong cả AppLovin lẫn Unity Ads** (`libs/omsdk-android-*.jar`).
    Đây đúng là kịch bản "thành phần ẩn đã bị obfuscate", nhưng nằm trong hệ sinh thái Android.

**Mẫu.** Thiết kế ban đầu là 600 artifact ngẫu nhiên đều trên toàn Maven Central cộng 300 fat JAR, đều lấy qua `search.maven.org`.
Server này đã chặn IP của mình (HTTP 403) do sampler gửi request dồn dập, nên được thay bằng:
- Khung mẫu: 10.000 package Maven có nhiều package phụ thuộc nhất trên ecosyste.ms (mỗi package có ≥ 34 package phụ thuộc).
- Rút ngẫu nhiên 700 (seed cố định), dùng phiên bản mới nhất và JAR chính.

Kết quả trên khung mẫu này:

| Nhóm | JAR quét được (≥ 10 class) | Obfuscate | Tỉ lệ (KTC 95% Wilson) |
|---|---:|---:|---:|
| Thư viện phổ biến | 523 | **0** | 0,0% (0,0–**0,7%**) |
| … trong đó có ≥ 20 class ngoài package của groupId (đóng gói mã khác, heuristic) | 142 | 0 | 0,0% (0,0–2,6%) |
| AAR (Android) trong mẫu | 9 | 0 | — |

Bị loại khỏi mẫu:
- 50 artifact không có JAR chính: 24 pom/BOM, 9 AAR (đã quét riêng ở hàng cuối bảng), 8 klib của Kotlin/Native, còn lại là các định
  dạng khác.
- 127 JAR có dưới 10 class.
- Không JAR nào bị đánh dấu nên không có gì để kiểm tra tay. JAR gần ngưỡng nhất là `batik-parser` (tên member ngắn ở 5/55 class
  = 9%, ngưỡng 10%), và nó không bị obfuscate.

Đọc kết quả:
- **Trong thư viện Java phổ biến, obfuscation gần như không tồn tại**, với cận trên 0,7%. Đây chính là những thư viện hay bị rebundle
  vào ứng dụng, nên khi bị nhúng chúng thường ở dạng chưa obfuscate.
- Ngoại lệ là khi *ứng dụng* bị obfuscate cả khối. Phần này chưa đo được: mẫu fat JAR bị chặn, và phần mềm thương mại phần lớn không
  nằm trên Maven Central.
- **Obfuscation có thật ở SDK Android thương mại**, kể cả obfuscate thành phần bên thứ ba được đóng gói bên trong (OM SDK). Nhưng
  đó là bài toán của LibScout, LibID và ATVHunter.

## 5. Ý nghĩa với research gap và thiết kế phương pháp

Pilot loại bỏ ba đóng góp mà kế hoạch có thể dựa vào, vì mỗi cái đã có baseline phi học sâu giải được trên pilot:
- "nhận dạng khi chỉ còn một phần": hạ ngưỡng là đủ;
- "bền với recompile" (javac, và cả ECJ ở mức phiên bản): jNorm + partial là đủ;
- "chọn đúng phiên bản theo bằng chứng bản vá": vote trên class của fix commit là đủ, kể cả ca commons-collections.

Hội đồng sẽ hỏi *"sao không dùng chuỗi jNorm + partial + vote theo fix commit?"*. Chuỗi đó chỉ gãy rõ ở **ProGuard** (recall 0,33 trên
15 biến thể, 0/5 khi obfuscate), cộng thêm hai ca nhỏ hơn. Vì vậy có hai cách đặt đóng góp:

**Hướng A: nhận dạng thành phần và trạng thái vá trong bytecode đã qua ProGuard/obfuscation (khoảng trống lớn nhất trên pilot).**
- Mô hình học sâu học biểu diễn class/method *không dựa vào tên* (cấu trúc CFG, dòng dữ liệu, hằng số, API JDK được gọi, vì tên của
  JDK không bị obfuscate), bền với shrink/optimize, và vẫn tách được trước/sau vá trên class của fix commit.
- Rủi ro: mảng Android TPL detection (LibScout, LibID, ATVHunter…) đã làm "bền với obfuscation" và cả nhận dạng phiên bản kèm lỗ hổng
  (ATVHunter). Phải so với ít nhất một baseline kiểu đó, và chứng minh hơn ở (i) mức bản vá (trước/sau vá trong cùng phiên bản gần)
  hoặc (ii) dưới tối ưu hóa, nơi profile phân cấp class cũng bị đổi.
- **Đã đo (mục 4.7):** 0/523 thư viện Java phổ biến bị obfuscate (cận trên 0,7%), trong khi SDK Android thương mại thì có. Vì vậy
  hướng A chỉ đứng được nếu chuyển đề tài sang APK/AAR.

**Hướng B: giữ Java JAR, tập trung vào quyết định trạng thái vá (security-aware) thay vì nhận dạng.**
- Nhận ra bản vá không nằm ở class của fix commit upstream (snakeyaml backport); phân biệt bản lỗi và bản vá khi bằng chứng ở class bản
  vá bị mất (ECJ ở 3/5 thư viện; vote chỉ đúng nhờ mức phiên bản); trả tập ứng viên khi thiếu bằng chứng.
- Rủi ro: trên pilot, chuỗi phi học sâu đã đạt recall 1,00 / precision 0,90 ở phần này. Khoảng trống có thật nhưng nhỏ, nên cần một
  benchmark lớn hơn (Achilles, Vul4J, Project KB) để chứng minh nó đáng kể.

**Quyết định sau khi đo (mục 4.7): chọn hướng B cho Java JAR.**
- Hướng A không đứng được trên Java: chỗ chuỗi phi học sâu gãy rõ nhất (ProGuard) lại gần như không gặp trong thư viện trên Maven
  Central. Muốn làm A thì phải chuyển hẳn sang Android AAR/APK và cạnh tranh trực tiếp với ATVHunter.
- Điều có thể làm đổi quyết định: fat JAR hoặc ứng dụng Java thật có tỉ lệ obfuscation đáng kể (ví dụ ≥ 5%). Khi đó hướng A trên
  Java vẫn có lý (bước 1 ở mục 7).
- Cái giá của hướng B: trên pilot, chuỗi phi học sâu đã đạt recall 1,00 / precision 0,90. Khoảng trống phải được chứng minh trên
  benchmark lớn hơn. Nếu nó vẫn nhỏ, nên cân nhắc đặt đóng góp chính là benchmark và đánh giá thực nghiệm, thay vì một mô hình học sâu.

Thiết kế học tương phản ("security-aware") vẫn giữ:
- Positive: cùng mã nguồn qua nhiều compiler/target, shade/relocate và minimize (sinh được hàng loạt với pipeline hiện có). ProGuard
  chỉ còn là phép thử độ bền phụ.
- Hard negative: cùng class trước/sau vá qua *cùng* cấu hình (NEQ3 của BinEq, bản vá trong Vul4J/Project KB, fix commit tự động ở
  [`pilot/fixclasses.py`](../pilot/fixclasses.py)).

Đề xuất sửa RQ (theo hướng B):
- **RQ1**: so với **jNorm + partial + vote theo fix commit**, mức xác định đúng trạng thái vá (lỗi / đã vá / backport) trên benchmark lớn
  (Achilles, Vul4J, Project KB), nhất là khi bằng chứng ở class bản vá bị mất (ECJ, vendor backport).
- **RQ2** (trọng tâm): hard negative trước/sau vá có giúp phân biệt bản lỗi và bản vá tốt hơn vote theo fix commit không, khi bản vá
  nằm ở class khác với fix commit upstream (ca snakeyaml).
- **RQ3**: SBOM khôi phục cải thiện đánh giá CVE so với chuỗi phi học sâu đầy đủ. Độ bền với shrink/optimize là phân tích phụ.

## 6. Hạn chế của pilot

- Biến thể là tổng hợp có kiểm soát, chưa phải artifact ngoài đời (Achilles, Blind Spots, JBomAudit). Mới có 5 thư viện, nên các tỉ lệ
  chỉ mang tính minh họa, không suy rộng được.
- Biến thể backport vẫn được dựng bằng danh sách chọn tay. Vote theo fix commit không dùng danh sách đó, nhưng ground truth "có mã lỗi"
  có hai định nghĩa (mục 4.5) và kết quả của snakeyaml phụ thuộc vào định nghĩa nào được chọn.
- Danh sách theo fix commit ở mức class, chưa ở mức method. Nó dư inner class không đổi (vô hại cho vote), nhưng với thư viện mà fix
  commit đụng tới class lớn (commons-text `StringSubstitutor`) thì bằng chứng có thể bị pha loãng.
- Nguồn 4 (tìm theo issue key) là heuristic: với snakeyaml, nó lấy cả 3 commit chỉ đổi test, và commit có đổi mã thì chính người
  bảo trì ghi là "false positive".
- Gần như không có mẫu âm (chỉ kiểm tra chéo giữa 5 thư viện), nên precision ở mức thành phần chưa được đo đúng nghĩa. Ngưỡng partial
  (≥ 3 class, ≥ 10%) đặt tùy ý; kho tham chiếu lớn (toàn bộ OSV) sẽ có nhiều class dùng chung và FP có thể tăng. Chuẩn hóa còn làm
  tăng trùng lặp giữa các phiên bản (3.2.1 vs 3.2.2), nên rủi ro FP với jNorm lớn hơn với hash byte.
- jNorm được chạy qua driver riêng có 2 bước hậu xử lý (sắp xếp member, bỏ package trong class constant) và dừng stream sớm. Kết quả
  là "jNorm như một fingerprint", không phải tái lập thí nghiệm của bài jNorm.
- commons-collections và gson không tạo được biến thể recompile cùng target bằng JDK 17 (target gốc 1.2 / 6).
- ProGuard chạy với một cấu hình mặc định, chỉ giữ `App.main`. ProGuard ngoài đời thường giữ nhiều API hơn (`-keep` cho public API), nên
  shrink sẽ nhẹ hơn. Obfuscation ở đây là trường hợp xấu nhất.
- "Báo CVE" = phiên bản dự đoán nằm trong dải bị ảnh hưởng (mọi bản tham chiếu nhỏ hơn bản vá). Đã sửa từ "đúng bản lỗi được nhúng":
  chỉ làm đổi kết quả của 2 biến thể (commons-collections ProGuard optimize).
- Đo tỉ lệ obfuscation (mục 4.7):
  - Khung mẫu là thư viện *phổ biến*, không phải ngẫu nhiên đều trên toàn Maven Central, và chưa có fat JAR.
  - Bộ phát hiện chỉ bắt được việc *đổi tên*. Shrink/optimize mà giữ nguyên tên thì không đo được.
  - Kiểu từ điển riêng ngoài "khuôn tên" (ví dụ tên ngẫu nhiên dài) có thể bị sót.
  - Cận trên 0,7% chỉ áp dụng cho khung mẫu này.

## 7. Bước tiếp theo đề xuất

1. **Đo obfuscation ở mức ứng dụng**, điều kiện có thể làm đổi quyết định ở mục 5:
   - Mẫu fat JAR trên Maven Central, khi `search.maven.org` hết chặn. Sampler giờ chạy tuần tự, lưu từng response và dừng ngay khi gặp
     403/429.
   - Artifact của corpus Unshade (1.808 dự án) hoặc JBomAudit.
2. **Mở rộng sang Achilles** (2.505 fixture, có ground truth) và ca thật của **Blind Spots** (727 artifact; `xshady-release` có dự án
   kiểm chứng lỗ hổng cho từng artifact), thêm artifact *không* chứa thư viện, với kho tham chiếu cỡ OSV để đo precision. Hướng B cần
   bước này để chứng minh khoảng trống không nhỏ.
3. **Hạ danh sách bản vá xuống mức method** (hunk của fix commit → method bị đổi), vì dưới ProGuard shrink, class bản vá bị cắt bớt method.
4. **Chỉ khi chuyển sang Android (hướng A):** thêm baseline Android TPL kiểu LibScout/ATVHunter (profile phân cấp class, bền với đổi
   tên), chạy trên các biến thể ProGuard hiện có và trên SDK thật như AppLovin hay Unity Ads (OM SDK bị obfuscate bên trong).
