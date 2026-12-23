# recovery_sbom2 / `sbom-proof` — Khôi phục SBOM bị ẩn & Xác minh CVE mức Bytecode Java

Công cụ phân tích bytecode Java **thuần Python (không cần Docker, không cần JDK)** phục vụ hai bài toán thực tế của DevSecOps & nghiên cứu bảo mật chuỗi cung ứng:

1. **Xác minh CVE ở mức method, tách cảnh báo thật khỏi lỗi đã vá (`sbom-proof verify`):** Với *bất kỳ* JAR / WAR / Spring Boot executable JAR nào (nhận báo cáo từ `--from-trivy`, `--from-grype`, `--from-osv`, chạy tự động qua `--auto-scan`, hoặc chỉ định trực tiếp `--cve`), tự động tra cứu OSV → tải commit vá lỗi (`.patch`) → tải cặp biên `(vuln, fixed)` từ Maven Central → so khớp bytecode chuẩn hóa mức method + **phân tích đồ thị gọi hàm tĩnh (Reachability)** → xuất **CycloneDX 1.6**, **CycloneDX VEX**, **OpenVEX v0.2.0**, **OSV-Scanner TOML**, và **SARIF 2.1.0** (tích hợp thẳng GitHub Code Scanning).
2. **Săn thành phần upstream bị ẩn/đóng gói lại (`sbom-proof hunt`):** Khôi phục các thư viện bị *shade / relocate / rebundle / minimize / recompile / backport* (bao gồm `BOOT-INF/lib/*.jar`, `META-INF/versions/*` multi-release, và bản vá bảo mật Debian DSA) thông qua bộ so khớp tiên đề **Origin-Aware + IDF v5** (dựa trên POM DAG, hậu tố relocation đại số, birth-time kiểu CENTRIS, tính tối giản nguyên tử và Maven Namespace Prior tự động từ OSV — không dùng từ khóa gõ tay).

> **Đọc nhanh cho người mới / giảng viên hướng dẫn:** xem bản tóm tắt dễ hiểu tại [`docs/TONG_QUAN_DU_AN.md`](docs/TONG_QUAN_DU_AN.md) và kịch bản demo video tại [`docs/KICH_BAN_VIDEO.md`](docs/KICH_BAN_VIDEO.md).

---

## Cài đặt & Sử dụng nhanh (`sbom-proof` CLI)

Yêu cầu Python 3.12 (không cần cài Java/Docker cho lõi phân tích):

```bash
python3 -m venv .studio-venv
.studio-venv/bin/python -m pip install -r studio/requirements.txt
.studio-venv/bin/python -m pip install -e . --no-build-isolation --no-deps
# (hoặc dùng trực tiếp .studio-venv/bin/python -m sbom_recovery.cli)
```

### 1) Xác minh CVE tự động cho bất kỳ artifact Java nào (On-Demand OSV + Reachability + SARIF)

```bash
# Cách A: Tự chạy scanner cục bộ (osv/trivy/grype) rồi xác minh bằng chứng bytecode
sbom-proof verify target/app.jar \
  --auto-scan osv,grype \
  --osv-zip .studio-data/runtime/osv/osv-scalibr/Maven/all.zip \
  --emit-dir out/sbom-proof

# Cách B: Đọc trực tiếp báo cáo JSON từ Trivy/Grype/OSV (--from-trivy / --from-grype / --from-osv)
# hoặc xác minh trực tiếp một CVE cụ thể (có thể chạy 100% --offline khi đã có cache/seed)
sbom-proof verify pilot/work/heldout/inputs/q28.jar \
  --cve com.fasterxml.jackson.core:jackson-databind:2.12.1:CVE-2022-42003 \
  --seed-forms .studio-data/runtime/references/method_forms.json \
  --offline --emit-dir out/sbom-proof
```

Thư mục `out/sbom-proof/` (hỗ trợ cả bí danh `--out-dir`) sẽ sinh đủ 7 tệp:
- `bom.cdx.json` (CycloneDX 1.6, hợp chuẩn JSON Schema)
- `bom.vex.cdx.json` (CycloneDX VEX với BOM-Link cho **Trivy**)
- `bom.openvex.json` (OpenVEX v0.2.0 với `subcomponents` cho **Grype**)
- `osv-scanner.toml` (`[[IgnoredVulns]]` có khóa an toàn chống trùng GA cho **OSV-Scanner**)
- `results.sarif` (SARIF 2.1.0 gồm `suppressions[]` và mức cảnh báo theo reachability cho **GitHub Code Scanning**)
- `proof-report.json` (báo cáo JSON chi tiết từng bằng chứng method và call chain)
- `proof-trace.json` (bằng chứng từng bước: JAR chứa gì, vì sao nhận ra thư viện, vì sao kết luận CVE)

### 2) Săn thư viện upstream bị ẩn trong fat/shaded JAR

```bash
# Xây dựng chỉ mục SQLite gọn nhẹ (~3–13 MB từ kho cục bộ, hoặc thêm --top-osv N từ OSV)
sbom-proof build-watchlist \
  --from-local-refs --offline \
  --out .studio-data/runtime/references/norm_watchlist.db

# Quét fat JAR, tìm thành phần ẩn + xác minh CVE mức method + reachability
sbom-proof hunt path/to/fat-or-shaded.jar \
  --watchlist .studio-data/runtime/references/norm_watchlist.db \
  --seed-forms .studio-data/runtime/references/method_forms.json \
  --emit-dir out/hunt
```

### 3) Quét trực tiếp Docker image / OCI tarball / container rootfs (`sbom-proof scan-image`)

```bash
# Quét ảnh Docker chính thức, giải nén đúng lớp OCI whiteout (.wh.*), khôi phục JAR ẩn & xác minh CVE
sbom-proof scan-image apache/flink:1.20-java17 \
  --watchlist .studio-data/runtime/references/norm_watchlist_prod.db \
  --emit-dir out/flink-audit
```

Thư mục `out/flink-audit/` sinh đủ `bom.cdx.json`, `bom.vex.cdx.json`, `bom.openvex.json`, `osv-scanner.toml`, `results.sarif` và `image-audit-report.json`.

### 4) Tích hợp GitHub Actions (Code Scanning SARIF)

```yaml
name: sbom-proof-verify
on: [push, pull_request]
permissions:
  security-events: write
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.12" }
      - run: pip install -r studio/requirements.txt && pip install -e . --no-build-isolation --no-deps
      - run: |
          trivy fs --format json --output trivy-report.json target/app.jar || true
          sbom-proof verify target/app.jar \
            --from-trivy trivy-report.json \
            --emit-dir sbom-proof-out
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: sbom-proof-out/results.sarif
```

---

## Kiến trúc lõi `sbom_recovery/` (v5, thuần Python, không cần Docker/JDK)

Phương pháp, bảng tham số và kết quả của đợt đo v5 nằm tại [`docs/v5_methodology_and_eval.md`](docs/v5_methodology_and_eval.md). Báo cáo đó được sinh từ dữ liệu trước ngày 22/12/2026 nên **vẫn giữ số cũ**; số hiện hành nằm ở hai mục dưới đây.

| Module | Vai trò |
|---|---|
| `sbom_recovery/bytecode.py` | **PyNorm v5**: giải mã JVM `.class` thuần Python 1 lượt đọc gồm chuẩn hóa `N0 class$` (JDK 1.2–1.4 ↔ JDK 7+), jNorm Step-4 alpha-renaming biến cục bộ theo kiểu (`LD:/ST:`), CFG có hướng + `try-catch`, trích **Semantic Graph Triplets** (`CFG_SEQ`, `CFG_BR`, `CFG_EXC`, `DFG`), và kiểm định **Binomial 1 phía + Bonferroni** phát hiện làm rối toàn JAR & từng gốc package (`0/523` FP). |
| `sbom_recovery/matcher.py` | **Origin-Aware Information-Weighted Matcher (v5)**: phân tách tiên đề $H_r^{\text{info}} = O_r \sqcup B_r$ qua 4 tiên đề thứ tự bộ phận chặt (POM DAG → Algebraic suffix relocation → CENTRIS birth-time 30d → Atomic parsimony) + **Maven Namespace Prior** tự động từ OSV (`593` gốc), hỗ trợ đa bản sao relocation và chỉ mục đĩa B-tree `SQLiteReferenceIndex` (`O(1)` RAM ~67 MB ở 5.000 JARs). Các baseline (`Unshade`, `CENTRIS-Java`, `Greedy`, `v3 Legacy`) tách riêng vào `sbom_recovery/baselines.py`. |
| `sbom_recovery/method_evidence.py` | **PatchEvidence v5**: phân cấp chứng cứ rõ ràng (`EXACT_HASH > MISSING_PROTOCOL_HOOK > SEMANTIC_TRIPLET`), điểm có dấu thống nhất $S \in [-1, +1]$ với dải từ chối đối xứng $[-\tau_\Delta, +\tau_\Delta]$, bảo vệ an toàn một phía khi `CT = ∅`, và Jaralyzer Class-Context Jaccard ($\theta_{CC} = 0.30$). Chỉ kết luận an toàn khi mọi lớp mà bản vá thay đổi đều có mặt và mọi method trong chữ ký đều khớp bản vá. Lớp vắng mặt thì mặc định là cần rà soát, trừ khi bật `verify --allow-absence-clear`. |
| `sbom_recovery/reachability.py` | **Typed Transitive CHA Reachability (v5)**: đồ thị lời gọi định kiểu `(class, method, raw_desc)` chống trùng overload, bao đóng CHA bắc cầu đầy đủ, cạnh `LambdaMetafactory`, annotation framework (`@RestController`, `@WebServlet`, ...), phân loại theo hệ phân loại Rasheed (`TYPE1_STATIC`, `TYPE2_DYNAMIC_CHA`, `TYPE3_REFLECTION`). |
| `sbom_recovery/ondemand.py` | **On-Demand AST + Multi-Branch Pipeline (v5)**: `OSV (all.zip / API) → GitHub/GitLab .patch → tree-sitter-java AST + lọc dư thừa ngữ nghĩa kiểu PPT4J → chọn cặp biên đa nhánh (major.minor), không trộn các biến thể build như `.jre8`/`.jre11` → tổng hợp chữ ký + cache SQLite`. |
| `sbom_recovery/outer_identity.py` | Nhận dạng gói ngoài thuần chứng cứ nội tại theo phân cấp 3 quy tắc hội tụ (`A1` checksum → `A2.1–A2.3` POM xác định → `A3` manifest chỉ gợi ý), không trọng số tùy tiện. |
| `sbom_recovery/emitter.py` | Xuất CycloneDX 1.6, CycloneDX VEX, OpenVEX v0.2.0, `osv-scanner.toml` (có guard chống conflict nhiều phiên bản cùng GA), và **SARIF 2.1.0**. |
| `sbom_recovery/metrics.py` | Precision/Recall/F1, Wilson 95% CI, Risk-Coverage / AURC (`ordinal_evidence_tier`), và **McNemar Exact Test** 2 phía. |
| `sbom_recovery/container.py` | **OCI/Docker Layer Java Extractor (`v5.1`)**: giải nén `.jar/.war/.ear/.hpi/.jpi/.nar` trực tiếp từ tarball OCI/Docker (`manifest.json` & `index.json`) hoặc rootfs, tuân thủ đầy đủ whiteout (`.wh.<name>`, `.wh..wh..opq`) và khử trùng lặp SHA-256 kèm `(layer_indices, container_paths)`. |
| `sbom_recovery/cli.py` | Giao diện dòng lệnh `sbom-proof` (`verify`, `hunt`, `scan-image`, `build-watchlist`). |

---

## Kết quả thực nghiệm

> **Cách đọc số liệu**
> - Ngày 22/12/2026 đã sửa năm lỗi (D1–D5) trong lõi và trong script đánh giá, rồi chạy lại các khảo sát bị ảnh hưởng: [`docs/RERUN_AFTER_FIX_2026-12-22.md`](docs/RERUN_AFTER_FIX_2026-12-22.md). Các bảng dưới dùng số **sau khi sửa**.
> - Sau đó sửa thêm 11 lỗi (D6–D16, [chi tiết](docs/RND_GUIDE_THESIS.md#11-defects-in-the-method)) và các phát hiện F-01 đến F-06, F-14, F-15 và F-20 của đợt [kiểm định pipeline](docs/PIPELINE_CORRECTNESS_AUDIT.md) ngày 23/12/2026. Trên 82 CVE phát triển, số CVE có chữ ký tăng từ 50 lên **64**. Công cụ kết luận 231/342 ca có nhãn không tranh chấp, đúng **230/231** (một báo nhầm), không gọi ca còn lỗi nào là an toàn. Đây là số trên dữ liệu đã dùng để sửa lỗi, **không phải kết quả kiểm thử**.
> - Đã chạy lại với mã hiện tại ngày 23/12/2026: ba tập E2E, 107 biến thể, tập phát triển có nhãn từ test khai thác, Red Hat, Debian, uber-JAR và ảnh Docker. **Chưa chạy lại:** 1.000 CVE, hai tập 120 CVE (số của bản đã sửa D1–D2) và Vul4J (kết luận không đổi đến D16, chưa chạy với bản mới nhất). F-06 (cách `scan-image` tìm CVE) được sửa sau đợt chạy này và không đổi các kết luận ở đây.
> - Quy tắc mới chặt hơn nên **ít ca được kết luận là an toàn hơn** và nhiều ca chuyển sang cần rà soát hơn. Mã hiện tại không gọi ca còn lỗi nào trong các tập vừa chạy lại là an toàn.
> - Trừ dòng **Kiểm thử chính**, mọi tập dưới đây nay là **tập phát triển**, vì lỗi được tìm ra khi đã xem chúng.
> - Kiểm thử chính dùng bản đóng băng ở commit `2c49b09`. Mã hiện tại đã sửa thêm lỗi D9–D16 và các phát hiện của đợt kiểm định, và **chưa được đóng băng**, nên số của kiểm thử chính không áp dụng cho nó. Các manifest v5.1–v5.1.2 cũng **không khớp** mã hiện tại, và bản mã tương ứng không được lưu đủ trong git.

| Thí nghiệm | Dữ liệu | Báo cáo chi tiết | Kết quả |
|---|---|---|---|
| **Chuẩn hóa Bytecode (`PyNorm v5` vs `jNorm`)** | 75 JAR + 48 CVE | [docs/v5_methodology_and_eval.md](docs/v5_methodology_and_eval.md#2-chuẩn-hóa-bytecode-pynorm-v5-vs-raw-pynorm-v3-jnorm-defaultaggressive) | Tỉ lệ khớp lớp/method. `javac8↔ecj8`: **`47.0%/79.7%`** (vượt `jNorm Default 40.0%/77.1%` & `Aggressive 41.0%/77.9%`); `javac8↔javac11`: `84.2%/97.6%` (**thấp hơn** `jNorm Default 88.4%/98.1%` & `Aggressive 91.8%/98.7%`); `javac8↔reloc8`: **`97.4%/99.7%`**; riêng bước chuẩn hóa nhanh hơn jNorm **56x–65x**, ít RAM hơn **63x** (`28 MB` vs `1.8 GB`, cùng 15 JAR), **4/4** security probes sạch. |
| **Reachability (`v5` vs `Rasheed CP` vs `SootUp CHA`)** | Micro (8 ca `javac 17`) + Real JARs | [docs/v5_methodology_and_eval.md](docs/v5_methodology_and_eval.md#5-phân-tích-khả-năng-tiếp-cận-reachability-v5-vs-rasheed-cp-poc-vs-sootup-cha) | **8/8** đúng cả verdict lẫn Rasheed taxonomy (so với **SootUp CHA 7/8**, **Rasheed CP 5/8**); trên `q07.jar` (~30k methods) mất `4.2s`, SootUp CHA mất `37.9s` (`816 MB`). |
| **E2E, tập phát triển** | `heldout` (30 JAR)<br>`real` (79 JAR: 65 phát hành thật, trong đó có 30 JAR `heldout`, và 14 dựng tổng hợp) | [docs/RERUN_AFTER_FIX_2026-12-22.md](docs/RERUN_AFTER_FIX_2026-12-22.md#added-23-dec-2026-end-to-end-study-with-the-audit-findings-fixed) | Giống nhau trên **OSV, Trivy, Grype**. `heldout`: `11 TP / 0 FP / 0 FN`, 19 JAR sạch đúng. `real`: `37 TP / 0 FP / 0 FN`; trong 42 JAR sạch, 34 đúng và 8 cần rà soát. Nếu không có tệp VEX rời thì còn 6 cảnh báo nhầm; VEX tắt 3, giữ 3 với nhãn cần rà soát. |
| **E2E, tập mù `blind_v5`** | 17 JAR, không trùng SHA-256. Nay cũng là tập phát triển | [docs/RERUN_AFTER_FIX_2026-12-22.md](docs/RERUN_AFTER_FIX_2026-12-22.md#added-23-dec-2026-end-to-end-study-with-the-audit-findings-fixed) | **`F1 = 0.952`** (`10 TP, 1 FP, 0 FN`, 5 JAR sạch đúng, 1 JAR sạch cần rà soát) trên cả **OSV, Trivy, Grype**. Vượt `Syft` (`F1 = 0.286`, `p = 0.0078`) và `Unshade` (`F1 = 0.400`, `p = 0.016`); **không khác** baseline kiểu CENTRIS (`p = 1.0`). |
| **Tự tạo chữ ký on-demand** | Tập phát triển 120 CVE<br>Tập Blind-C 120 CVE (110 thư viện) | [docs/RERUN_AFTER_FIX_2026-12-22.md](docs/RERUN_AFTER_FIX_2026-12-22.md) | Tập phát triển: 48/120 có chữ ký, đúng **83/85** khi kết luận.<br>Blind-C: 45/120 (**37.5%**) có chữ ký, đúng **73/76 (96.1%)** khi kết luận, 5/81 ca cần rà soát. Một trong 3 ca sai là do bản tin GHSA ghi nhầm phiên bản vá. |
| **Kiểm thử chính, nhãn từ test khai thác** | 102 CVE (73 nhóm thư viện) công cụ chưa từng chấm; nhãn lấy từ [bộ dữ liệu ASE 2026](https://doi.org/10.5281/zenodo.21702313) (CC-BY-4.0) | [docs/RND_GUIDE_THESIS.md](docs/RND_GUIDE_THESIS.md#44-main-test-exploit-backed-labels) | Đóng băng mã trước, chấm **một lần**. Có kết luận cho **55/102 CVE (53.9%)**, dưới mục tiêu 60. Trên các bản không dùng để tạo chữ ký: **0/37** bản còn lỗi bị gọi nhầm là an toàn, **1/52** bản sạch bị báo nhầm. **Có một ca sai thật nằm trong nhóm nhãn còn tranh chấp:** `spring-web 3.2.6` / CVE-2018-11039 còn lỗi nhưng bị gọi là an toàn. Tính cả ca này là **1/38 (2.6%, khoảng tin cậy 95%: 0.5–13.5%)**. |
| **So sánh trên Vul4J** | 42 CVE × 4 điều kiện (chuẩn, xóa debug, đổi tên gói, ProGuard) = 311 nhị phân | [docs/wild_census_report.md](docs/wild_census_report.md) | Xem bảng riêng ngay dưới. |

**Vul4J: so với các baseline (bản kiểu Jaralyzer là bản tự cài lại)**

| Phương pháp | Tỉ lệ kết luận | Đúng khi kết luận | Đúng trên toàn bộ | Theo từng CVE: hệ thống thắng / thua / hòa |
|---|---:|---:|---:|---|
| **`sbom-proof`** | **92.6%** | 95.8% (276/288) | **88.7%** | |
| Kiểu Jaralyzer (tự cài lại, không phải công cụ gốc) | 83.3% | 96.9% (251/259) | 80.7% | 7 / 1 / 34, `p = 0.07` (chưa có ý nghĩa thống kê) |
| jNorm + băm method | 71.7% | **98.2%** (219/223) | 70.4% | 16 / 0 / 26, `p = 3.1e-5` |
| PPT4J (công cụ gốc) | 79.4% | 69.2% (171/247) | 55.0% | 39 / 3 / 0, `p = 5.6e-9` |

- **So với Jaralyzer gốc của tác giả** (bản phát hành v0.0.1, [chi tiết](docs/JARALYZER_COMPARISON.md)): hệ thống **không hơn Jaralyzer**. Trên 29 CVE Vul4J mà cả hai cùng hỗ trợ, với JAR nguyên bản: 6 thắng / 1 thua / 22 hòa (`p = 0.125`). Trên 35 CVE phát triển có nhãn từ test khai thác: 2 thắng / 13 thua / 20 hòa (`p = 0.007`). **Kiểm thử chính, chạy một lần trên 22 CVE chưa từng dùng để chỉnh công cụ, xác nhận điều này**: 0 thắng / 10 thua / 12 hòa (`p = 0.002`). Jaralyzer kết luận 82.7% số ca, hệ thống chỉ 29.3%, chủ yếu do hệ thống không tạo được chữ ký cho 9 CVE. Hệ thống đúng 22/22 ca kết luận, Jaralyzer báo nhầm 5/62, nhưng khác biệt về số CVE trả lời sai chưa có ý nghĩa thống kê (`p = 0.25`).
- 311 nhị phân là biến thể của 42 CVE nên không độc lập; vì vậy kiểm định được tính theo CVE (kiểm định dấu hai phía).
- **30 CVE đã được đánh giá trước khi có v5.1, chỉ 12 CVE là mới.** 30 CVE cũ: kết luận 96.0%, đúng 94.4% (202/214). 12 CVE mới: kết luận 84.1%, đúng 74/74.
- Không nêu tỉ lệ tốc độ: `8.3 ms` chỉ là bước ra kết luận, còn tạo chữ ký mất trung vị `4.2 s`; thời gian của các baseline đã gồm phần khởi động JVM.

---

## Khảo sát thực địa

Phần Debian, Red Hat, uber-JAR và Docker là số của mã hiện tại, chạy lại ngày 23/12/2026; kết luận của từng phát hiện nằm trong `pilot/results/after_fix/audit/` (`s2_verdicts.json`, `s3_verdicts.json`, `s4_verdicts.json`). Phần 1.000 CVE chạy lại ngày 22/12/2026. Báo cáo gốc kèm 4 biểu đồ ([`docs/wild_census_report.md`](docs/wild_census_report.md)) **vẫn giữ số cũ**.

| Khảo sát | Quy mô | Kết quả | Lưu ý khi trích dẫn |
|---|---|---|---|
| **Production Watchlist DB** (`norm_watchlist_prod.db`) | **2.212 GAs** (`1.812` OSV + `400` hub POM) / **4.985 JARs** (`199.8 MB` SQLite v2) | Mở nguội **15.2 ms**, Peak `VmHWM` **64.7 MB**, truy vấn `5.6 ms` (JAR nhỏ) / `46.7 ms` (fat JAR); Clean-500: **0 xung đột băm ngẫu nhiên** | Ablation v1 (`1.800` OSV-only) vs v2 (`2.212` GAs) |
| **1.000 CVE Maven** | 1.000 CVE lấy mẫu (750 thư viện) | Tự tạo chữ ký dùng được cho **211 (21.1%)**, hay 35.8% khi có link commit. Trên các bản lân cận: đúng **354/364 (97.3%)** khi kết luận, Precision 96.4%, Recall 98.4%, 26 ca cần rà soát | Bản công bố là 165 (16.5%). 37 trong 47 chữ ký tăng thêm là nhờ tải lại được tệp, 10 là nhờ sửa lỗi |
| **Backport Debian** | 34 cặp (68 JAR) từ 20 gói nguồn | Có chữ ký cho **25/34** cặp: 20 bản lỗi xác nhận, 13 bản đã vá nhận đúng, 1 bản đã vá bị báo nhầm, còn lại cần rà soát. **Không bản lỗi nào bị gọi là an toàn** | Chỉ có ích khi JAR tách khỏi gói. Còn dữ liệu `dpkg` thì Trivy và Grype đúng **34/34** |
| **Backport Red Hat** | 28 bản build đã xác minh có vá ngược; 57 ca còn lỗi thật | Nhận đúng **17/28** ca đã vá, 2 ca báo còn lỗi, 9 ca cần rà soát. **0/57** ca còn lỗi bị gỡ nhầm (49 xác nhận, 8 rà soát) | Chạy lại toàn bộ với mã hiện tại ngày 23/12/2026. Cả ba scanner báo nhầm 28/28. Trong mẫu ngẫu nhiên, 57/58 cảnh báo xác định được là **đúng**. Nhãn do AI đọc mã, [chi tiết](docs/KET_QUA_RED_HAT_3_BUOC.md) |
| **Uber-JAR trên Maven Central** | 246 JAR (2020–2026) | **33.3%** (82/246) có thư viện ẩn (461 thành phần); **34 phát hiện còn lỗi** (19 CVE khác nhau, 15 JAR) bị cả Trivy, Grype và OSV-Scanner bỏ sót | Tập được chọn ưu tiên uber/shaded JAR. Tính theo cặp JAR và CVE là 30, vì `protobuf-java` và `protobuf-javalite` dùng chung mã. Chưa có người kiểm tra nhãn độc lập |
| **21 ảnh Docker chính thức** | 4.289 JAR, 2,22 triệu lớp | **20/21** ảnh có thư viện ẩn; **31 phát hiện còn lỗi** (27 CVE khác nhau, 8 ảnh) bị cả ba scanner bỏ sót. Với 332 cảnh báo có sẵn: xác nhận **234 (70%)**, 98 cần rà soát, **không gỡ được cảnh báo nào** | 2 trong 31 phát hiện là bản đóng gói khác của cùng thư viện (`bcprov`), không phải thư viện bị shade |
| **Thư viện nhúng không có metadata** | 514 JAR | 162 thư viện nhúng trong 34 JAR: Syft, Trivy và OSV-Scanner **nhận đúng 0/162** | Tập ưu tiên shaded JAR, không phải tỉ lệ của Maven Central. [Chi tiết](docs/kiem_chung_scanner_2026-12-20.md) |

---

## SBOM Studio (v5.1.2)

Giao diện web cục bộ gồm ba trang (**Kiểm tra JAR**, **Kết quả**, **Lịch sử**) và REST API (FastAPI + SQLite). Chạy offline với **OSV-Scanner / Trivy / Grype**, xuất CycloneDX, VEX và **SARIF 2.1.0**: xem [studio/README.md](studio/README.md) và [ui/README.md](ui/README.md).

```bash
# Chạy trực tiếp trên máy cục bộ
.studio-venv/bin/python -m sbom_recovery.cli build-watchlist --from-local-refs --offline
.studio-venv/bin/python -m studio

# Hoặc triển khai bằng Docker (1 lệnh, tự mount .studio-data/)
docker compose up --build
```

---

## Tái lập Benchmark & Bộ kiểm thử

```bash
# Chạy toàn bộ kiểm thử (bytecode, matcher, reachability, on-demand, quy tắc nhánh và lớp vắng mặt, container, CLI, Studio API)
.studio-venv/bin/python -m unittest discover -s studio/tests -v

# Chạy lại các khảo sát sau khi sửa lỗi: xem mục "Reproduce" trong docs/RERUN_AFTER_FIX_2026-12-22.md

# Chạy lại tập phát triển có nhãn từ test khai thác (kiểm thử chính chỉ được chấm một lần, xem tệp kết quả đã lưu)
.studio-venv/bin/python pilot/eval_exploit_cases.py dev

# Kiểm tra manifest đóng băng v5.1.2: hiện báo FAIL vì lõi đã được sửa sau v5.1.2
.studio-venv/bin/python pilot/freeze_v5.py --tag v5.1.2 --verify

# Sinh lại hai báo cáo gốc từ dữ liệu công bố (số cũ, ghi đè lên tệp trong docs/)
.studio-venv/bin/python pilot/generate_census_reports.py
.studio-venv/bin/python pilot/generate_v5_reports.py
```

### Tái lập thí nghiệm Pilot gốc (`pilot/`, chỉ cần Docker nếu muốn dựng lại Unshade/jNorm)

Kết quả thí nghiệm pilot gốc nằm tại [`pilot/results/ablation_unshade.md`](pilot/results/ablation_unshade.md), [`pilot/results/summary.md`](pilot/results/summary.md) và [`docs/e2e_heldout_report.md`](docs/e2e_heldout_report.md).

| File | Nội dung |
|---|---|
| `pilot/libraries.json` | 5 thư viện pilot, bản lỗi / bản vá / lân cận, lớp liên quan CVE |
| `pilot/pilot.py` | Pipeline 135 biến thể (shade, tập con, javac/ECJ, ProGuard 7.10.0, backport) |
| `pilot/scaling.py` | Experiment 1: mở rộng kho tham chiếu S1 → S3 |
| `pilot/negatives.py` | Experiment 2: mẫu âm, ServiceMix, artifact nhiều thành phần |
| `pilot/vulnevidence.py` | Experiment 3: bằng chứng mức method từ fix commit |
| `pilot/obfscan.py` | Đo tỉ lệ obfuscation thực tế trên Maven Central / AAR |
| `pilot/ablation_unshade.py` | Ablation công bằng 2×2 (byte vs pure-Python norm vs jNorm × OSV/Full DB × binary/source truth) |
| `pilot/corpus_real.py` | Dựng tập phát triển (79 JAR: 65 phát hành thật, 14 dựng tổng hợp) |
| `pilot/eval_e2e.py` | Benchmark E2E qua OSV-Scanner, Trivy, Grype. CVE cần kiểm tra được cho trước, nên không đo khâu tìm CVE |
| `pilot/eval_ondemand_scale.py` | Benchmark mở rộng 120 CVE Maven thật qua pipeline on-demand |
| `pilot/build_exploit_labels.py` | Dựng và khóa bảng nhãn từ test khai thác (tập phát triển, kiểm thử chính, dự trữ) |
| `pilot/eval_exploit_cases.py` | Đóng băng và chấm công cụ trên bảng nhãn đó |
