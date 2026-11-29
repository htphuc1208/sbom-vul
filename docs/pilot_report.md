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
đạt recall 0,89 và precision 0,89. Bỏ CVE đang tranh chấp của snakeyaml (mục 4.8), còn 107 biến thể: recall 0,89, precision 0,90.
"Báo CVE" nghĩa là phiên bản dự đoán nằm trong dải bị ảnh hưởng của OSV, không chỉ đúng bản lỗi được nhúng. "Có mã lỗi" vẫn là một
proxy ở mức class (mục 4.8).*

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
5. **Lỗi còn lại phần lớn không nằm ở khâu nhận dạng.** 10 FN đều là ProGuard. Còn 10 FP thì:
   - 8 là tập con đã mất class liên quan CVE nhưng vẫn bị báo, dù phiên bản được nhận đúng;
   - 1 là snakeyaml backport, mà CVE này đang bị tranh chấp nên chưa thể chấm (mục 4.8);
   - 1 là bản vá commons-collections bị nhận sai phiên bản sau tối ưu hóa.
6. **jNorm khó tái lập và không hoàn toàn tất định** (mục 4.1). Có 5 vấn đề phải xử lý, trong đó output của một class còn phụ thuộc
   vào trạng thái JVM: 29/21.010 fingerprint khác nhau giữa chạy chung một JVM và mỗi JAR một JVM.
7. **Ngoài đời, obfuscation hầu như không có trong thư viện Java** (mục 4.7):
   - 0/523 JAR thư viện phổ biến bị obfuscate (KTC 95%: 0–0,7%).
   - SDK Android thương mại thì có, kể cả OM SDK bị obfuscate và đóng gói bên trong AppLovin và Unity Ads.
   - Mẫu chỉ gồm thư viện phổ biến (phiên bản mới nhất, JAR chính) và chỉ phát hiện được đổi tên. Vì vậy kết luận là: *chưa có bằng
     chứng thực tiễn để chọn obfuscation làm trọng tâm trên Java JAR*. Ứng dụng thương mại và fat JAR chưa được đo.
8. **Nguồn gốc phiên bản ≠ trạng thái vá** (mục 4.8). Ở 8/135 biến thể, phiên bản ghi trong SBOM khôi phục mâu thuẫn với kết luận của
   vote bản vá:
   - 4 backport: SBOM ghi phiên bản lỗi, nên scanner phía sau báo CVE nhầm.
   - 4 bản recompile của commons-collections: SBOM ghi 3.2.2, nên scanner phía sau bỏ sót CVE.

   Từ đây đề tài chuyển sang **hướng C: khôi phục SBOM có xét đến tính bất định** (mục 5). Hướng này thay quyết định "hướng B" trước đó.
9. **Mở rộng kho tham chiếu từ 20 lên 855 (Experiment 1, mục 4.9):**
   - Nhận dạng *phiên bản* gần như không đổi.
   - Nhận dạng *thành phần* suy giảm mạnh do bản sao giống hệt từng byte (servicemix bundles, vendored copies). Trên jNorm, cách count
     mất thành phần gốc ở 16 biến thể, vì output của jNorm phụ thuộc vào các class khác trong cùng JAR.
   - Một luật quy nguồn gốc rẻ (`origin5`) gỡ được gần hết, nên chỗ cho neural reranking trên pilot này là nhỏ.
10. **Mẫu âm và phiên bản không có trong kho (Experiment 2, mục 4.10):**
    - 0/270 thư viện mới bị báo nhầm. Fork không bao giờ bị nhận thành thư viện gốc. Luật `origin` quy đúng 58/60 bundle ServiceMix chưa
      từng thấy.
    - Luật "chắc chắn" không bao giờ khẳng định sai khi phiên bản có trong kho, và phát hiện 96% trường hợp phiên bản không có trong kho.
    - Lỗi thật sự còn lại là **CVE được gắn theo tọa độ artifact**: một JAR chỉ chứa commons-lang3 bị báo CVE của commons-io, vì mã khớp
      với một fat JAR (`vet`) có đóng gói cả hai. Điều này đòi hỏi bằng chứng lỗ hổng ở mức class/method.
11. **Quyết định CVE theo mã lỗi ở mức method (Experiment 3, mục 4.11)** tốt hơn quyết định theo tọa độ trên mọi tập thử:
    - Biến thể pilot: precision/recall 1,00/0,97, so với 0,85/0,82.
    - Mẫu âm dùng chung mã: 0 báo nhầm, so với 29.
    - Bắt được hidden dependency mà OSV không liệt kê.
    - **Phát hiện ProGuard xóa bản vá dạng hook serialization** (commons-collections 3.2.2, gson 2.8.9), làm bản "đã vá" có lỗi trở lại:
      3/3 ca, trong khi cách theo tọa độ không thể thấy.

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
- **Obfuscation có thật ở SDK Android thương mại**, kể cả obfuscate thành phần bên thứ ba được đóng gói bên trong (OM SDK). Mảng
  này đã có LibScout, LibID và ATVHunter.
- Kết luận đúng mức: **chưa có bằng chứng thực tiễn để chọn obfuscation làm trọng tâm nghiên cứu trên Java JAR**.
  - Mẫu không đo ứng dụng thương mại, fat JAR, thư viện bị obfuscate *sau khi* được nhúng, hay tối ưu hóa giữ nguyên tên.
  - Vì vậy không thể kết luận obfuscation chỉ đáng nghiên cứu trên Android.

### 4.8 Ground truth ba tầng, ca tranh chấp, và nguồn gốc ≠ trạng thái vá

Mục này sửa đánh giá theo góp ý của người hướng dẫn. Số liệu: [`pilot/results/summary.md`](../pilot/results/summary.md).

**Ground truth tách thành ba tầng.** Pilot đo hai tầng đầu chắc chắn, vì biến thể do mình tự dựng; tầng thứ ba mới chỉ là proxy.

| Tầng | Câu hỏi | Pilot đang dùng | Độ tin cậy |
|---|---|---|---|
| 1. Danh tính thành phần | Thư viện nào có mặt? | Thư viện dùng để dựng biến thể | Chắc chắn, nhưng chưa có mẫu âm nên chưa đo được precision thật |
| 2. Nguồn gốc phiên bản | Bytecode bắt nguồn từ phiên bản nào? | Phiên bản dùng để dựng (backport = bản lỗi + class vá ghép vào) | Chắc chắn |
| 3. Bằng chứng lỗ hổng | Mã lỗi còn hay đã được sửa? | Còn ít nhất 1 class liên quan CVE (theo tên class) | Thấp |

Tầng 3 yếu vì ba lý do:
- **Kết quả phụ thuộc định nghĩa.** 2 trong 8 FP ở tập con (snakeyaml `subset25_s0`/`s1`) thành TP nếu dùng danh sách class theo fix
  commit.
- **Shrink giữ class nhưng bỏ method.** Sau `proguard_shrink`, `FilenameUtils` còn 7/35 method, `LoaderOptions` 8/15,
  `StringLookupFactory` 25/30. Ở gson, `writeReplace` của `LazilyParsedNumber` và `LinkedTreeMap` bị xóa: đó đúng là nhóm method
  serialization mà bản vá gson đụng tới.
  - Trên pilot, method có lỗi vẫn còn vì `App.main` gọi đúng API có lỗi (`normalize`, các lookup mặc định, `InvokerTransformer`).
  - Với một điểm vào khác, nhãn ở mức class sẽ sai mà không ai biết.
- **Thiếu PoV.** Trong 5 CVE, chỉ CVE-2021-29425 (commons-io) có trong Vul4J kèm test chứng minh lỗ hổng.

Hướng sửa:
- Hạ tầng 3 xuống mức method: hunk của fix commit → method bị đổi.
- Chọn CVE cho các vòng sau từ Vul4J, để mỗi CVE có test PoV.

**Ca tranh chấp: CVE-2022-38752 (snakeyaml).**
- Upstream cho rằng đây là false positive khi cấu hình đúng. Debian security tracker ghi *"Deemed a false positive by upstream, only
  added a test"*.
- Danh sách class chọn tay và danh sách theo fix commit không trùng nhau (0/3).
- Vì không chấm đúng/sai được, CVE này được tách riêng (`"disputed"` trong `libraries.json`) và không dùng làm bằng chứng cho research
  gap.

| CVE không tranh chấp (107 biến thể) | TP | FN | FP | TN | Precision | Recall |
|---|---:|---:|---:|---:|---:|---:|
| Unshade | 8 | 65 | 0 | 34 | 1,00 | 0,11 |
| jNorm + partial | 61 | 12 | 11 | 23 | 0,85 | 0,84 |
| + vote theo fix commit | 65 | 8 | 7 | 27 | 0,90 | 0,89 |

**Nguồn gốc ≠ trạng thái vá.** Trong pilot, vote bản vá chỉ đổi *cờ CVE*, không đổi phiên bản báo ra. Phiên bản vẫn là dự đoán của
jNorm + partial. Một scanner chỉ đọc SBOM khôi phục sẽ suy CVE từ phiên bản đó, và có 8/135 biến thể mà hai bên mâu thuẫn:

| Phiên bản trong SBOM nói | Vote bản vá nói | Biến thể | Ví dụ | Hệ quả với scanner phía sau |
|---|---|---:|---|---|
| bị ảnh hưởng | không lỗi | 4 | backport (3.2.1, 2.6, 1.9…) | Báo CVE nhầm, trừ khi có VEX/pedigree |
| không bị ảnh hưởng | có lỗi | 4 | commons-collections `recompile_javac8`, `recompile_ecj8`, `relocate_recompile` (ra 3.2.2) | Bỏ sót CVE: nguồn gốc sai, cờ đúng |

Hai thông tin này phải được biểu diễn riêng. CycloneDX đã có sẵn chỗ cho việc đó:
- **Backport:** giữ `version` = phiên bản gốc (3.2.1), ghi `pedigree.patches` loại `backport` kèm CVE được sửa. VEX đặt
  `analysis.state` = `resolved_with_pedigree`.
- **Tập con mất class lỗi:** giữ phiên bản, VEX `not_affected` với justification `code_not_present`. Chỉ được ghi vậy khi chắc chắn
  class *vắng mặt*, chứ không phải bị biến đổi đến mức không khớp được.
- **Không phân biệt được phiên bản:** CycloneDX 1.6 cho `evidence.identity` là một mảng, mỗi mục có `confidence` và `methods`, nên
  ghi được nhiều ứng viên.
- Scanner phía sau không nhất thiết đọc `pedigree`/`evidence`, nên công cụ vẫn cần một báo cáo đánh giá riêng.

### 4.9 Experiment 1: mở rộng kho tham chiếu

Mã: [`pilot/scaling.py`](../pilot/scaling.py). Số liệu: [`pilot/results/scaling.md`](../pilot/results/scaling.md),
[`pilot/results/scaling.csv`](../pilot/results/scaling.csv).

Độ phủ của jNorm: đã chuẩn hóa toàn bộ S1, S2, thư viện liên quan và bản sao, trừ `kernel-auth-adapter` (51 MB, hết bộ nhớ), và
629/645 thư viện nhiễu (khoảng 45 giây mỗi JAR, 1 JVM, chạy nền khoảng 8 giờ). 16 thư viện nhiễu còn thiếu là JAR lớn hoặc viết bằng
Scala, bị quá giới hạn 15 phút hoặc hết bộ nhớ (`fastutil`, `jruby-core`, `grpc-xds`, `bcprov-ext`, `spire`, `dotty-library`…).
Tổng cộng S3 có 839 tham chiếu trên jNorm, so với 855 trên hash byte.

**Thiết kế.** Truy vấn vẫn là 135 biến thể của pilot; chỉ kho tham chiếu thay đổi, theo các tầng cộng dồn:

| Tầng | Thêm vào | Tham chiếu có fingerprint |
|---|---|---:|
| S1 | 20 phiên bản tham chiếu của pilot | 20 |
| S2 | Mọi phiên bản đã phát hành của 5 thư viện (lấy từ `maven-metadata.xml`) | 151 (gson 1.7 không có class) |
| S3 | 70 tham chiếu từ các thư viện liên quan, 32 bản sao, 645 thư viện phổ biến làm nhiễu | 855 trên hash byte (44 JAR không có class hoặc ASM không đọc được), 839 trên jNorm |

Ở S3:
- Thư viện liên quan: commons-lang3, commons-collections4, snakeyaml-engine, commons-fileupload, tomcat-embed-core,
  collections-generic.
- Bản sao: lấy từ các gói mà OSV ghi là bị ảnh hưởng (servicemix bundles, `guicedee` commons-text, `liferay` jsass, `jcasbin`,
  `ratel-api`…), và từ các bản đóng gói tìm thấy trong mẫu phổ biến (`siddhi-map-json`, `kernel-auth-adapter`).

5 cách so khớp, đều không dùng học sâu:

| Cách | Mô tả |
|---|---|
| unshade | Luật của Unshade: báo một tham chiếu khi mọi class của nó có mặt |
| count | Luật hiện tại của pilot: ≥ 3 class và ≥ 10% class khớp; tham chiếu khớp nhiều class nhất thắng |
| idf | Như count, nhưng mỗi class khớp được cộng trọng số IDF thay vì đếm |
| twostage | Chọn thành phần theo IDF tính trên thành phần, rồi chọn phiên bản theo số class khớp |
| origin | Như count; khi tham chiếu của *các thành phần khác nhau* hòa điểm, ưu tiên tham chiếu có token groupId/artifactId khớp với tên package của các class được khớp, rồi đến tỉ lệ class được khớp. Phiên bản hòa điểm vẫn giữ thành tập |
| origin5 | Như origin, nhưng các thành phần có số class khớp chênh trong khoảng 5% so với mức cao nhất cũng được coi là hòa (lý do ở phần jNorm bên dưới) |

Cách chấm:
- Mọi cách trả về một *tập* ứng viên: các tham chiếu hòa điểm được giữ lại cả.
- **Oracle:** lấy các class gốc chưa biến đổi của phiên bản đúng mà biến thể còn giữ (theo tên), rồi xếp hạng chúng với mọi phiên bản
  của thư viện trong tầng. Nếu oracle cũng không phân biệt được phiên bản đúng, lần sai đó là *không thể giải*.
- CVE được chấm theo danh sách phiên bản bị ảnh hưởng của OSV, kể cả các bản sao; không tính snakeyaml.

**Kết quả trên hash byte** (135 biến thể; CVE trên 107 biến thể không tranh chấp):

| Tầng | Cách | Tìm thấy thành phần | Thành phần không bị lẫn | Đúng phiên bản | Phiên bản đúng nằm trong tập | Kích thước tập | Biến thể có thành phần lạ | CVE precision / recall |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| S1 | count | 89 | 89 | 84 | 86 | 1,02 | 0 | 0,83 / 0,67 |
| S2 | count | 98 | 98 | 83 | 86 | 1,14 | 0 | 0,83 / 0,67 |
| S3 | count | 95 | **50** | 83 | 86 | 1,15 | **48** | 0,84 / 0,71 |
| S3 | idf | 95 | 50 | 83 | 85 | 1,12 | 48 | 0,84 / 0,71 |
| S3 | twostage | 95 | 50 | 83 | 86 | 1,15 | 48 | 0,84 / 0,71 |
| S3 | **origin** | 95 | **95** | 83 | 86 | 1,15 | **3** | 0,84 / 0,71 |
| S3 | unshade | 15 | 13 | 15 | 15 | 1,00 | 2 | 1,00 / 0,11 |

Đọc kết quả:

1. **Nhập nhằng tăng theo quy mô ở mức thành phần, không ở mức phiên bản** (trên hash byte).
   - Thêm mọi phiên bản (S2) gần như không đổi gì: đúng phiên bản 84 → 83, tập ứng viên trung bình 1,02 → 1,14 phần tử.
   - Theo oracle, chỉ 3 lần nhận sai phiên bản là không thể giải. 49 lần sai còn lại do biến đổi, trong đó 36–39 lần là không tìm thấy
     thành phần (recompile, ProGuard).
   - Ở S3, với cách count, chỉ 50/135 biến thể có thành phần đúng mà không bị lẫn với thành phần khác (S2: 98); 48 biến thể bị báo thêm
     thành phần lạ.
2. **Nguyên nhân là bản sao giống hệt từng byte, không phải thư viện nhiễu.**
   - servicemix `3.2.1_1` chính là commons-collections 3.2.1 (450/450 class).
   - `guicedee` commons-text `1.2.2.1` chính là commons-text 1.9 (135/135 class) cộng thêm 1 class.
   - `liferay` jsass `1.0.1` và `jcasbin` `1.4.0` chứa trọn commons-io 2.6.
   - 645 thư viện phổ biến không gây báo nhầm nào, trên cả hash byte lẫn jNorm. Khi thêm 576 thư viện nhiễu đã chuẩn hóa vào kho
     jNorm (263 → 839 tham chiếu), mọi con số trong bảng jNorm bên dưới giữ nguyên.
3. **IDF và twostage không giúp.** Mã giống hệt nhau, nên mọi trọng số dựa trên tần suất đều bằng nhau.
4. **Một luật quy nguồn gốc rẻ tiền đã giải được** (`origin`): 95/135 biến thể có thành phần không bị lẫn, bằng S2; chỉ còn 3 biến thể
   có thành phần lạ.
   - Ở đây học sâu không giúp được gì: với mã giống hệt thì không biểu diễn nào tách được. Thứ quyết định là siêu dữ liệu: tỉ lệ class
     được khớp, và tên package so với groupId/artifactId.
   - Đầu ra đúng cho những ca này là "commons-io 2.6, có thể được đóng gói trong X". Đó là `pedigree` / quan hệ phụ thuộc trong SBOM,
     không phải một phiên bản khác.
5. **Ca còn lại đáng chú ý nhất là `ratel-api`.**
   - Nó chứa một bản commons-io *đã biên dịch lại*. Biến thể `recompile_javac8` khớp 113 class với bản sao này, nhưng chỉ 75 class với
     bản phát hành khớp nhất.
   - Hệ quả: thành phần bị quy sai sang `ratel-api` ở 3 biến thể. CVE vẫn được báo, vì OSV có liệt kê `ratel-api`, nhưng là đúng vì
     lý do sai. Đây cũng là nguồn của mức tăng recall 0,67 → 0,71.
   - Hai bản cùng được biên dịch lại thì giống nhau hơn so với bản gốc. Đây là chỗ cần chuẩn hóa (jNorm) hoặc biểu diễn học được.

**Kết quả trên jNorm** (135 biến thể):

| Tầng | Cách | Tìm thấy thành phần | Thành phần không bị lẫn | Đúng phiên bản | Phiên bản đúng nằm trong tập | Biến thể có thành phần lạ | CVE precision / recall |
|---|---|---:|---:|---:|---:|---:|---:|
| S1 | count | 114 | 114 | 106 | 109 | 0 | 0,85 / 0,84 |
| S2 | count | 114 | 114 | 105 | 108 | 0 | 0,85 / 0,84 |
| S3 | count | **98** | 70 | **89** | 92 | 43 | 0,85 / 0,82 |
| S3 | origin | 98 | 98 | 89 | 92 | 15 | 0,85 / 0,82 |
| S3 | **origin5** | **113** | **113** | **104** | **107** | **0** | 0,85 / 0,82 |

1. **Thêm mọi phiên bản (S2) vẫn gần như không đổi gì** (đúng phiên bản 106 → 105). Chuẩn hóa không làm các phiên bản dễ lẫn vào
   nhau hơn.
2. **Ở S3, bản sao làm mất hẳn thành phần gốc ở 16 biến thể** (114 → 98), nặng hơn trên hash byte.
   - Nguyên nhân là **output của jNorm cho một class phụ thuộc vào các class khác trong cùng JAR**. Cùng một class giống hệt từng byte
     cho fingerprint khác nhau tùy JAR chứa nó: lệch 1/127 class giữa commons-io 2.6 và bản trong `liferay` jsass, 7/126 class với
     bản trong `jcasbin` (`FileSystemUtils`, `XmlStreamWriter`, `Tailer`…), 1/458 class với servicemix bundle.
   - Vì vậy bản sao *thắng hẳn* bản gốc vài class, thay vì hòa điểm, nên luật `origin` (chỉ áp dụng khi hòa) không can thiệp được.
   - Đây là vấn đề thứ hai của jNorm khi dùng làm fingerprint trong một kho lớn, sau vấn đề phụ thuộc trạng thái JVM ở mục 4.1.
3. **`origin5` gỡ được gần hết:** 113/104, gần bằng S2 (114/105), và không còn biến thể nào có thành phần lạ.
   - Cảnh báo: hai lựa chọn của luật này (ngưỡng 5%, và xét tên package trước tỉ lệ khớp) được đặt *sau khi nhìn thấy chính các ca
     này*. Chúng phải được kiểm tra lại trên dữ liệu mới (Experiment 2) trước khi dùng làm baseline chính thức.
4. **Lần nhận sai còn lại ở S3** (`origin5`, 31 biến thể):

   | Loại | Số lần | Thành phần |
   |---|---:|---|
   | Không thể giải (đầu ra đúng là một tập) | 3 | subset25, subset50, 1 bản vá qua ProGuard shrink |
   | Không tìm thấy thành phần | 21 | 10 ProGuard obfuscate, 7 ProGuard optimize, 3 shrink, 1 minimize |
   | Sai phiên bản | 7 | 4 recompile (2 ECJ, 1 javac8, 1 relocate+recompile), 3 ProGuard optimize/shrink |

**Ý nghĩa với hướng C:**
- **RQ1:** suy giảm khi kho lớn lên là có thật, nhưng chỉ ở mức *thành phần*, và nguồn của nó là bản sao/mã vendored.
  - Trên hash byte, luật quy nguồn gốc khi hòa điểm đã đủ.
  - Trên jNorm, cần thêm sai số cho phép vì chuẩn hóa phụ thuộc ngữ cảnh.
  - Cả hai đều là luật rẻ, không dùng học sâu, và là baseline mà mọi phương pháp đề xuất phải vượt.
- **RQ2 (neural reranking):** theo tiêu chí đã đặt ở mục 5, chỗ cho nó trên pilot này là **nhỏ**.
  - Nhập nhằng thành phần đã được luật gỡ.
  - Nhập nhằng phiên bản hoặc không thể giải (3 ca), hoặc đến từ ProGuard (vốn hiếm ngoài đời, mục 4.7), hoặc chỉ là khoảng 4 ca
    recompile.
  - Kết luận này mới dựa trên 5 thư viện và biến thể tổng hợp, nên chưa đủ để bỏ RQ2. Nhưng cán cân đang nghiêng về **C kết hợp E**:
    đóng góp chính là khôi phục SBOM có quy nguồn gốc và có bất định, cùng benchmark; học sâu chỉ là phần tùy chọn cho mã bị biến đổi.
- **RQ3:** đầu ra dạng tập kèm quy nguồn gốc ("commons-io 2.6, đóng gói trong `jcasbin`") đã có cơ sở. Nếu không có nó, ở S3 cách count
  báo thành phần lạ ở 43–48/135 biến thể.

**Hạn chế:**
- Vẫn chỉ có 5 thư viện.
- Bản sao lấy từ OSV nên thiên về bản sao *có lỗ hổng*.
- jNorm còn thiếu 16/645 thư viện nhiễu (JAR lớn, Scala), nên kho jNorm hơi thiên về JAR nhỏ.
- Chưa làm S4.
- `origin`/`origin5` được tinh chỉnh trên chính các truy vấn này.
- Chỉ số CVE gần như không đổi giữa các cách so khớp. Lý do là OSV cũng liệt kê các bản sao, nên báo CVE qua bản sao vẫn được tính là
  đúng, dù nguồn gốc ghi trong SBOM sai.

### 4.10 Experiment 2: mẫu âm, phiên bản không có trong kho, kiểm tra lại luật nguồn gốc

Mã: [`pilot/negatives.py`](../pilot/negatives.py). Số liệu: [`pilot/results/negatives.md`](../pilot/results/negatives.md),
[`pilot/results/negatives.csv`](../pilot/results/negatives.csv).

**Thiết kế.** Theo bảng mẫu âm trong góp ý của người hướng dẫn, cộng thêm phần kiểm tra lại `origin` trên dữ liệu chưa từng thấy:

| Phần | Truy vấn | Kho tham chiếu | Đáp án đúng |
|---|---|---|---|
| 2a ngẫu nhiên | 270 thư viện phổ biến *mới* (top 10.000 của ecosyste.ms, không có trong kho, có class) | S3 | Không báo thư viện mục tiêu hay CVE nào |
| 2a dùng chung mã | Mọi phiên bản của commons-lang3, commons-collections4, commons-fileupload, tomcat-embed-core | S3, bỏ cả thư viện của truy vấn, hoặc chỉ bỏ đúng phiên bản đó | Không báo thư viện mục tiêu |
| 2a fork | snakeyaml-engine, collections-generic (cả bản servicemix) | S3, bỏ thư viện của truy vấn | Không bị nhận thành thư viện gốc |
| 2b phiên bản | 151 bản phát hành của 5 thư viện (đủ, 50%, 25% class), có hoặc không có trong kho | S2 | Đúng phiên bản; khi không có trong kho thì phải không khẳng định chắc chắn |
| 2c nguồn gốc | 60 bundle Apache ServiceMix ngẫu nhiên và thư viện gốc mà mỗi bundle đóng gói (đủ, 50%, 25% class) | S3 + 120 JAR đó | Thư viện gốc, theo `pkgGroupId`/`pkgArtifactId`/`pkgVersion` trong POM của bundle |
| 2d nhiều thành phần | 100 truy vấn ghép 2–3 thành phần (một bản phát hành mục tiêu + thư viện phổ biến), mỗi thành phần 50% class | S3 | Đủ các thành phần, không thừa |

"Có chứa thư viện mục tiêu" được xác định bằng hash byte giống hệt: ≥ 30% class của một bản phát hành có mặt. Ban đầu mình kiểm tra theo
tên class, nhưng cách đó coi commons-collections4 là "chứa commons-collections" chỉ vì collections4 giữ nguyên cấu trúc thư mục, trong
khi mã đã khác.

Luật **"chắc chắn"** (dùng cho 2b) chỉ khẳng định một phiên bản khi cả hai điều kiện sau đúng:
- tập ứng viên chỉ có một phiên bản;
- không có class nào nằm trong các package mà phiên bản đó đã khớp nhưng lại có fingerprint khác (tức class đã bị sửa hoặc được thêm vào).

Phần dư tính theo package của chính truy vấn, nên vẫn đúng sau relocate và bỏ qua class của ứng dụng. Phiên bản đầu tiên của luật chỉ
tính các class khớp với một phiên bản nào đó, nên không thấy class mới; lỗi này được phát hiện và sửa trong lúc chạy.

**Kết quả** (cách so khớp `origin5`; luật của Unshade không báo nhầm lần nào nhưng gần như cũng không tìm thấy gì):

| Phần | Hash byte | jNorm |
|---|---|---|
| 2a ngẫu nhiên (270) | **0** báo nhầm thư viện, **0** báo nhầm CVE | chưa chạy (chưa chuẩn hóa) |
| 2a dùng chung mã, thư viện của truy vấn có trong kho (51) | 1 báo nhầm | **0** |
| 2a dùng chung mã, thư viện của truy vấn vắng mặt (51) | 5 báo nhầm thư viện, 0 CVE | **13** báo nhầm thư viện, **30** báo CVE |
| 2a fork (20) | 0 lần nhận thành thư viện gốc | 0 |
| 2b có trong kho, đủ class / 25% class | đúng phiên bản 145 / 127; phiên bản đúng luôn nằm trong tập (151 / 150); **khẳng định sai 0** | 143 / 124; khẳng định sai 0 |
| 2b không có trong kho, đủ class / 25% class | khẳng định sai 6 / 23, trong đó 6 / 22 là bản phát hành giống hệt một bản khác; CVE sai 12 / 17 | khẳng định sai 8 / 27; CVE sai 12 / 15 |
| 2c nguồn gốc, đủ / 50% / 25% class | **58** / 56 / 54 trên 60 đúng thư viện gốc (cách count: hòa ở 53 / 49 / 48) | — |
| 2d nhiều thành phần | tìm được 262/263 thành phần; thành phần thừa mỗi truy vấn: 0 (2 thành phần) và 0,02 (3 thành phần), so với 0,16 và 0,03 của cách count | — |

Đọc kết quả:

1. **Ngưỡng so khớp từng phần (≥ 3 class, ≥ 10%) an toàn với mã không liên quan.** 0/270 thư viện mới bị báo nhầm. Fork không bao giờ
   bị nhận thành thư viện gốc.
2. **Báo nhầm thật sự chỉ xuất hiện khi nguồn gốc của mã vắng mặt khỏi kho.** Khi đó có ba hiện tượng có thật:
   - *Mã được sao chép giữa các thư viện:* commons-lang3 và commons-text 1.0-beta-1 có 12/77 class giống hệt (`StrBuilder`, `StrMatcher`,
     `StrLookup`…) vì commons-text được tách ra từ lang3. Gói `diff` của commons-text 1.8 được chép từ gói `sequence` của collections4;
     sau jNorm, collections4 khớp 8 class đó, và vì 1.8 nằm trong dải ảnh hưởng nên **collections4 bị báo nhầm CVE-2022-42889**.
   - *Thừa hưởng CVE qua container:* mã lang3 được quy cho `com.cosium.vet:vet`, một artifact đóng gói cả lang3 lẫn commons-io. OSV ghi
     `vet` bị CVE-2021-29425 (lỗi của commons-io), nên một JAR chỉ có lang3 bị báo CVE của commons-io. Đây là 25 trong 30 lần báo CVE
     trên jNorm.
   - *Quy về fork:* collections4 được quy cho fork `collections-generic` (OSV ghi bị CVE-2015-7501). Kết quả đúng với 4.0, nhưng báo
     nhầm với 4.1–4.4.

   jNorm khuếch đại cả ba hiện tượng so với hash byte, vì chuẩn hóa làm nhiều mã chép-rồi-sửa khớp lại với nhau.
3. **Luật "chắc chắn" không bao giờ khẳng định sai khi phiên bản có trong kho.** Khi phiên bản không có trong kho, nó phát hiện được 96%
   trường hợp với artifact đủ class, và 85% với artifact chỉ còn 25% class. Gần như mọi lần khẳng định sai đều là bản phát hành mà ở mức
   class giống hệt một bản khác, tức không thể phân biệt. Đây là tín hiệu bất định cho RQ3, và không cần học sâu.
4. **Luật `origin` đứng vững trên dữ liệu chưa từng thấy:** 58/60 bundle ServiceMix được quy đúng về thư viện gốc, trong khi cách count
   hòa ở 53/60.
   - Điểm mù có thể đoán trước là thư viện có tên package không theo tọa độ Maven: `jopt-simple` (package `joptsimple`, vẫn hòa) và
     `org.antlr:ST4` (package `org/stringtemplate`, bundle tên `stringtemplate` thắng).
   - Luật này lẽ ra cần thêm một tín hiệu khác, ví dụ ưu tiên artifact được phát hành trước, hoặc artifact không phải bundle OSGi.
5. **Artifact chứa nhiều thành phần không phải vấn đề** ở mức này: tìm đủ thành phần, và `origin5` gần như không báo thừa.

**Ý nghĩa với hướng C:**
- Chuỗi không dùng học sâu (jNorm/hash + so khớp từng phần + `origin5` + luật "chắc chắn" + đầu ra dạng tập) đã xử lý được mẫu âm ngẫu
  nhiên, fork, phần lớn bản sao, và phát hiện được phiên bản không có trong kho. Đó là baseline mà mọi phương pháp đề xuất phải vượt.
- Vấn đề còn lại không nằm ở *nhận dạng*:
  - Quy nguồn gốc khi nguồn gốc thật vắng mặt khỏi kho.
  - **Gắn CVE theo tọa độ artifact thay vì theo mã thật sự khớp**, như ca `vet`. Ca này là động lực trực tiếp cho tầng 3 ở mức
    class/method (mục 4.8) và cho RQ3: trạng thái lỗ hổng phải suy ra từ việc *mã lỗi* có được khớp hay không, không phải từ việc khớp với
    một artifact mà OSV ghi là bị ảnh hưởng.
  - Mã bị biến đổi (recompile, ProGuard), nơi học sâu vẫn có thể có chỗ (mục 4.9).

**Hạn chế:**
- Truy vấn 2b/2c/2d được dựng từ fingerprint của từng class, không dựng JAR thật. Riêng trên jNorm, tập con lấy từ fingerprint của cả
  JAR là hơi lạc quan, vì output của jNorm phụ thuộc vào các class khác trong JAR.
- Mẫu âm ngẫu nhiên chưa có kết quả jNorm.
- Bundle ServiceMix hầu hết giống hệt thư viện gốc, nên mới kiểm tra được luật quy nguồn gốc khi *hòa điểm*.
- Vẫn chỉ có 5 thư viện mục tiêu.

### 4.11 Experiment 3: quyết định CVE theo mã lỗi thay vì theo tọa độ artifact

Mã: [`pilot/vulnevidence.py`](../pilot/vulnevidence.py). Số liệu: [`pilot/results/vulnevidence.md`](../pilot/results/vulnevidence.md),
[`pilot/results/vulnevidence.csv`](../pilot/results/vulnevidence.csv),
[`pilot/results/fix_methods.json`](../pilot/results/fix_methods.json).

**Ba cách quyết định CVE**, chạy trên cùng một tập truy vấn:

| Cách | Báo CVE khi |
|---|---|
| Theo tọa độ (cách hiện nay của SCA) | Thành phần khôi phục được (`origin5` trên kho S3) có (groupId, artifactId, version) nằm trong danh sách bị ảnh hưởng của OSV |
| Bằng chứng mức class | Class do fix commit sửa có fingerprint ở *dạng lỗi* (chỉ gặp ở bản bị ảnh hưởng) nhiều hơn *dạng đã vá* (chỉ gặp ở bản không bị ảnh hưởng); tính trên hash byte và trên jNorm |
| Bằng chứng mức method | Như trên, nhưng với từng method mà fix commit chạm tới (từ diff → khoảng dòng của method trong mã nguồn). Fingerprint là thân method trong bytecode, với toán hạng constant pool đã bỏ tên package |

Hai cách dựa trên bằng chứng trả về 3 trạng thái: *có lỗi* / *không lỗi* (dạng đã vá, hoặc không có mã liên quan) / *không xác định*
(mã liên quan có mặt theo tên nhưng không khớp dạng nào).

Ngoài fingerprint khớp, còn có **bằng chứng yếu "method do bản vá thêm vào bị thiếu"**. Nó chỉ được tính khi:
- với hook serialization (`readObject`, `writeObject`…): class vẫn `implements Serializable`;
- với method khác: class đúng là của thư viện (≥ 50% thân method đã biết) và còn nguyên vẹn (≥ 90% số method).

Hai điều kiện này được thêm sau khi phiên bản đầu báo nhầm ở commons-collections4. Đó là các class trùng tên nhưng đã bỏ hẳn
`Serializable`.

Bản vá được tách thành method: 11 method cho commons-text, 19 cho commons-collections (chủ yếu là `readObject`/`writeObject` được thêm
vào), 5 cho commons-io (`getPrefixLength` và 4 hàm kiểm tra hostname được thêm vào), 5 cho gson (`readObject`).

**Kết quả** (không tính CVE tranh chấp; "?" là không xác định, tính là không báo):

| Tập truy vấn | Cặp truy vấn/CVE | Theo tọa độ (jNorm) P / R | Mức class (jNorm) P / R (?) | **Mức method** P / R (?) |
|---|---:|---:|---:|---:|
| Biến thể pilot, ground truth theo mã nguồn | 107 (70 lỗi) | 0,85 / 0,86 | 1,00 / 0,76 (28) | 0,96 / 0,97 (5) |
| Biến thể pilot, ground truth theo binary (bản vá bị build xóa tính là lỗi) | 107 (73 lỗi) | 0,85 / 0,82 | 1,00 / 0,73 (28) | **1,00 / 0,97** (5) |
| Mẫu âm: dùng chung mã, thư viện của truy vấn vắng mặt | 204 (1 lỗi) | **29 báo nhầm** | 0 báo nhầm (9) | **0 báo nhầm** (9) |
| Mẫu âm: ngẫu nhiên | 1.080 (0 lỗi) | 0 báo nhầm (hash byte) | 0 | 0 |
| Mẫu âm: fork (OSV ghi `collections-generic` bị ảnh hưởng) | 80 (2 lỗi) | 1,00 / 1,00 | 1,00 / 1,00 | 1,00 / 1,00 |
| Bản sao và bản đóng gói trong S3 | 15 (14 lỗi) | 1,00 / 0,86 | 1,00 / 1,00 | 1,00 / 1,00 |
| Phiên bản không có trong kho, ground truth theo nhãn OSV | 109 (63 lỗi) | 0,95 / 0,94 | 0,95 / 0,63 | 0,96 / 0,73* |
| Phiên bản không có trong kho, ground truth = nhãn OSV *và* có class lỗi | 109 (47 lỗi) | 0,73 / 0,96 | 0,95 / 0,85 | **0,96 / 0,98*** |

\* Kết hợp: bằng chứng mức method trước, rồi đến mức class trên jNorm khi mức method không xác định. Riêng mức method: 0,95 / 0,81.

Đọc kết quả:

1. **Trên biến thể pilot, bằng chứng mức method tốt hơn hẳn cách theo tọa độ**: precision 1,00 và recall 0,97, so với 0,85 / 0,82.
   - Bằng chứng mức class chính xác nhưng hụt nhiều (recall 0,73): recompile và shrink làm hash cả class thay đổi.
   - Mức method thì bền hơn, vì phần lớn thân method không đổi khi biên dịch lại (ví dụ `FilenameUtils.getPrefixLength` của bản javac8
     cho đúng fingerprint của bản phát hành).
   - Còn lại 4 ca "không xác định" (bản vá bị biên dịch lại hoặc optimize, thân method khác cả hai dạng) và 1 ca bỏ sót
     (`proguard_obf`: tên bị đổi hết).
2. **Phát hiện bảo mật: ProGuard xóa bản vá dạng hook serialization, và bản "đã vá" có lỗi trở lại.**
   - Bản vá của CVE-2015-7501 và CVE-2022-25647 hoạt động bằng cách *thêm* `readObject` để chặn deserialize. Các hook này chỉ được
     Java serialization gọi qua reflection, nên ProGuard coi là không dùng và xóa đi, trong khi class vẫn `Serializable`.
   - Đã kiểm tra trong `commons-collections fixed_proguard_shrink` (`InvokerTransformer`) và gson `fixed_proguard_shrink` /
     `fixed_proguard_opt` (`LinkedTreeMap`).
   - Cách theo tọa độ không thể thấy chuyện này, vì phiên bản vẫn là bản đã vá. Bằng chứng mức method bắt được cả 3 ca.
   - Đây là một dạng "thành phần ẩn" mới: không phải thư viện bị giấu, mà *bản vá* bị build làm mất.
3. **Gắn CVE theo tọa độ gây báo nhầm hàng loạt khi mã dùng chung hoặc bị đóng gói chung:** 29 lần (commons-lang3 bị quy cho `vet`
   rồi thừa hưởng CVE của commons-io; collections4 bị quy cho commons-text 1.8). Bằng chứng theo mã lỗi: 0 lần.
4. **Cách theo tọa độ cũng bỏ sót hidden dependency thật.** `siddhi-map-json` đóng gói gson 2.8.0 (có lỗi) nhưng OSV không liệt kê;
   mã được quy cho một bản `siddhi-map-json` khác cũng không có trong OSV, nên CVE bị bỏ sót. Bằng chứng mức method bắt được.
5. **Dữ liệu lỗ hổng có hai sai lệch, và cách theo tọa độ thừa hưởng cả hai:**
   - Dải "introduced: 0" của OSV coi 16 phiên bản chưa hề có class lỗi là bị ảnh hưởng (commons-collections 1.x–2.x, gson 1.x,
     commons-io 0.1/1.0). Theo ground truth theo mã, cách theo tọa độ báo nhầm 17 lần trên tập phiên bản không có trong kho.
   - Các phiên bản đặt tên theo ngày của commons-collections (`20031027.000000`, `20040616`…) xếp *sau* 3.2.2 theo thứ tự Maven, nên
     OSV ghi là không bị ảnh hưởng, dù chúng chứa class lỗi. Chúng bị loại khỏi việc dựng dạng lỗi/dạng vá.
6. **Giới hạn của bằng chứng theo mã:**
   - Nếu chính phiên bản ở *ranh giới* (commons-text 1.4; commons-collections 3.2.1/3.2.2) không có trong kho, các method không đổi qua
     ranh giới trông như chỉ thuộc một phía, dẫn tới 3 lần sai.
   - Không chạy được khi tên đã bị obfuscate.

**Ý nghĩa với hướng C.** Đây là kết quả rõ nhất của cả pilot:
- *Trạng thái lỗ hổng trong SBOM khôi phục nên được suy ra từ mã lỗi khớp được ở mức method, kèm 3 trạng thái*, chứ không phải từ tọa
  độ của thành phần.
- Điều đó sửa được ba loại lỗi mà nhận dạng tốt hơn không sửa được: thừa hưởng CVE qua container, hidden dependency không có trong OSV,
  và bản vá bị build làm mất.
- Học sâu còn một chỗ hẹp và cụ thể: so khớp method khi thân method bị biến đổi (recompile bằng ECJ, optimize), tức là các ca "không xác
  định". Chỗ này chồng lên PPT4J và PScan, nên đóng góp không thể là một bộ kiểm tra bản vá mới. Đóng góp phải là việc *tích hợp* bằng
  chứng mức method vào khôi phục SBOM (quy nguồn gốc, tập phiên bản, VEX 3 trạng thái).

**Hạn chế:**
- Tách method từ diff dùng một bộ phân tích Java đơn giản (đếm ngoặc), và gán thay đổi trong lambda hoặc class ẩn danh cho method bao
  ngoài.
- Fingerprint mức method chỉ trên bytecode thô, chưa có bản jNorm.
- Ground truth theo binary chỉ xét hook serialization.
- Vẫn chỉ có 5 CVE.

## 5. Ý nghĩa với research gap và hướng đề tài

Pilot loại bỏ ba đóng góp mà kế hoạch có thể dựa vào, vì mỗi cái đã có baseline phi học sâu giải được trên pilot:
- "nhận dạng khi chỉ còn một phần": hạ ngưỡng là đủ;
- "bền với recompile" (javac, và cả ECJ ở mức phiên bản): jNorm + partial là đủ;
- "chọn đúng phiên bản theo bằng chứng bản vá": vote trên class của fix commit là đủ, kể cả ca commons-collections.

**Lỗi còn lại chia thành hai bài toán khác nhau** (mục 4.8):
- *Không nhận dạng được thành phần.* 10 FN, đều là ProGuard.
- *Nhận dạng được, nhưng đánh giá sai trạng thái bảo mật hoặc biểu diễn sai trong SBOM.* 8 FP ở tập con, 1 backport đang tranh chấp,
  1 phiên bản sai sau tối ưu hóa, cộng với 8 biến thể mà SBOM mâu thuẫn với vote.

**Các hướng đã cân nhắc:**

| Hướng | Vì sao không chọn làm trọng tâm |
|---|---|
| A. Nhận dạng dưới obfuscation trên Java | Chưa có bằng chứng thực tiễn: 0/523 thư viện phổ biến (mục 4.7). Giữ lại làm phép thử độ bền. |
| B. Kiểm tra sự có mặt của bản vá (quyết định cũ) | Đã có BScout (USENIX Security 2020), PPT4J (ICSE 2024), Jaralyzer, và PScan (ICSE 2026, cả Java binary đã obfuscate, accuracy 97,1%). Cạnh tranh trực tiếp và lệch khỏi khôi phục SBOM. |
| D. Nhận dạng thư viện Android | Phải đổi cả dữ liệu, pipeline lẫn baseline (LibScout, LibID, ATVHunter). Không làm lúc này. |
| E. Chỉ benchmark và đánh giá thực nghiệm | Phương án dự phòng nếu Experiment 1 cho thấy không có khoảng trống (xem bên dưới). |

**Hướng chọn: C, khôi phục SBOM có xét đến tính bất định và bằng chứng bảo mật.**

Thay vì học ánh xạ `JAR → (thư viện, phiên bản)`, hệ thống trả về `JAR → (thành phần, tập phiên bản ứng viên, bằng chứng, trạng thái
bảo mật)`, và phải biết khi nào không đủ thông tin để khẳng định một phiên bản hay một trạng thái.

Related work phải định vị:
- **TIVER** (ICSE 2025): với C/C++, đưa ra khái niệm "adaptive version". Nhận dạng phiên bản ở mức function, dùng code clustering để
  loại mã dùng chung và phát hiện thành phần trùng lặp; 67% thành phần trong 2.025 phần mềm C/C++ chứa nhiều phiên bản.
- **LibScout**: đã trả tập phiên bản ứng viên khi không phân biệt được.
- **Rasheed et al. 2026** (arXiv 2604.21278): hidden dependency và biến thể thành phần (clone) khiến các scanner dựa trên SBOM xử lý
  CVE và VEX không nhất quán.

Phần đóng góp riêng phải đến từ Java bytecode: các biến đổi khi build (relocate, recompile, minimize, optimize) và việc gắn trạng thái
bảo mật vào kết quả nhận dạng.

**Thiết kế hybrid neural-symbolic:**
1. Truy xuất ứng viên bằng pipeline hiện có (hash, jNorm, partial).
2. Xếp hạng lại theo bằng chứng: trọng số IDF trước, encoder học sâu sau.
3. Ước lượng bất định.
4. Xuất SBOM (CycloneDX `pedigree`/`evidence`/VEX) kèm báo cáo CVE.

Hai điểm phải giữ trung thực:
- **Nhập nhằng do class giống hệt nhau giữa các phiên bản là không thể giải.** Đầu ra đúng là một tập phiên bản. Học sâu chỉ có đất ở
  chỗ bằng chứng *còn nhưng bị biến đổi* (ECJ: containment 0,43–0,45; shrink/optimize).
- **Học tương phản với hai không gian biểu diễn** (identity và security; trước/sau vá gần nhau về nguồn gốc nhưng xa nhau về bảo mật)
  mới là giả thuyết, phải kiểm bằng ablation.

Experiment 1 (mục 4.9) phải tách hai loại nhập nhằng trên, và có baseline IDF trước khi train bất kỳ mô hình nào.

**RQ (theo hướng C):**
- **RQ1** (component recovery): các phương pháp fingerprint suy giảm thế nào khi nhận dạng thành phần bị biến đổi trong kho tham chiếu
  lớn, có nhiều thư viện dùng chung mã?
- **RQ2** (neural evidence ranking): biểu diễn bytecode học tương phản, có xét khác biệt giữa phiên bản và bản vá, có xếp hạng ứng viên
  tốt hơn fingerprint và weighted matching (IDF) không?
- **RQ3** (security assessment): tách nguồn gốc thành phần, tập phiên bản ứng viên và trạng thái vá có giảm cảnh báo CVE sai mà vẫn giữ
  được khả năng phát hiện lỗ hổng không?

**Điều kiện đổi hướng:** nếu nhập nhằng không tăng khi kho tham chiếu lớn lên, hoặc IDF đã giải được, thì RQ2 không còn chỗ. Khi đó
chuyển sang hướng E.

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

| Ưu tiên | Việc | Trạng thái |
|---|---|---|
| P0 | Ground truth ba tầng, tách CVE tranh chấp, đo mâu thuẫn SBOM/vote | Xong (mục 4.8); tầng 3 ở mức method còn ở P1 |
| P0 | **Experiment 1: mở rộng kho tham chiếu** (S1 = 20 → S2 = 151 → S3 = 855 → S4 5.000–10.000) | Xong trên hash byte và jNorm (mục 4.9; jNorm phủ 629/645 thư viện nhiễu); S4 chưa làm |
| P0 | Kiểm tra lại luật `origin5` trên dữ liệu chưa thấy (thư viện khác, bản sao không có trong OSV) | Xong trên 60 bundle ServiceMix: 58/60 đúng (mục 4.10) |
| P0 | Experiment 2: mẫu âm ở mức artifact (ngẫu nhiên, dùng chung mã, fork, phiên bản gần, phiên bản không có trong kho) | Xong (mục 4.10); mẫu âm ngẫu nhiên trên jNorm chưa chạy |
| P1 | Experiment 3: bằng chứng lỗ hổng ở mức class/method: gắn CVE theo mã lỗi được khớp, không theo tọa độ artifact | Xong mức exact (mục 4.11); còn so khớp method khi bị biến đổi (jNorm theo method, hoặc học sâu) cho các ca "không xác định" |
| P1 | Experiment 4: ca thật từ Blind Spots (727 artifact), rồi Achilles, Vul4J (PoV), JBomAudit | Chưa làm |
| P2 | Neural reranker nhỏ, ablation, đánh giá bất định | Sau Experiment 1–3 |
| P3 | Công cụ khôi phục SBOM (CycloneDX `pedigree`/`evidence`/VEX) và báo cáo CVE | Sau cùng |

Bỏ khỏi danh sách: chuyển sang Android, và tiếp tục sinh thêm biến thể ProGuard. Việc đo obfuscation ở mức ứng dụng (fat JAR, khi
`search.maven.org` hết chặn) chỉ còn là kiểm tra phụ.
