# recovery_sbom2 / `sbom-proof` — Khôi phục SBOM bị ẩn & Xác minh CVE mức Bytecode Java

Công cụ phân tích bytecode Java **thuần Python (không cần Docker, không cần JDK)** phục vụ hai bài toán thực tế của DevSecOps & nghiên cứu bảo mật chuỗi cung ứng:

1. **Xác minh CVE & loại bỏ cảnh báo giả ở mức method (`sbom-proof verify`):** Với *bất kỳ* JAR / WAR / Spring Boot executable JAR nào (nhận báo cáo từ `--from-trivy`, `--from-grype`, `--from-osv`, chạy tự động qua `--auto-scan`, hoặc chỉ định trực tiếp `--cve`), tự động tra cứu OSV → tải commit vá lỗi (`.patch`) → tải cặp biên `(vuln, fixed)` từ Maven Central → so khớp bytecode chuẩn hóa mức method + **phân tích đồ thị gọi hàm tĩnh (Reachability)** → xuất **CycloneDX 1.6**, **CycloneDX VEX**, **OpenVEX v0.2.0**, **OSV-Scanner TOML**, và **SARIF 2.1.0** (tích hợp thẳng GitHub Code Scanning).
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

Thư mục `out/sbom-proof/` (hỗ trợ cả bí danh `--out-dir`) sẽ sinh đầy đủ 6 tệp chuẩn công nghiệp:
- `bom.cdx.json` (CycloneDX 1.6, hợp chuẩn JSON Schema)
- `bom.vex.cdx.json` (CycloneDX VEX với BOM-Link cho **Trivy**)
- `bom.openvex.json` (OpenVEX v0.2.0 với `subcomponents` cho **Grype**)
- `osv-scanner.toml` (`[[IgnoredVulns]]` có khóa an toàn chống trùng GA cho **OSV-Scanner**)
- `results.sarif` (SARIF 2.1.0 gồm `suppressions[]` và mức cảnh báo theo reachability cho **GitHub Code Scanning**)
- `proof-report.json` (báo cáo JSON chi tiết từng bằng chứng method và call chain)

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

## Kiến trúc lõi `sbom_recovery/` (v5 — Chuẩn khoa học, thuần Python 0 Docker)

Toàn bộ phương pháp, bảng tham số đóng băng (SHA-256) và kết quả Dev + **Frozen Blind Test** + **Đối đầu SOTA (PPT4J, Jaralyzer-CPG, SootUp CHA, CENTRIS-Java, jNorm, Syft, Unshade)** được tổng hợp tự động tại [`docs/v5_methodology_and_eval.md`](docs/v5_methodology_and_eval.md).

| Module | Vai trò |
|---|---|
| `sbom_recovery/bytecode.py` | **PyNorm v5**: giải mã JVM `.class` thuần Python 1 lượt đọc gồm chuẩn hóa `N0 class$` (JDK 1.2–1.4 ↔ JDK 7+), jNorm Step-4 alpha-renaming biến cục bộ theo kiểu (`LD:/ST:`), CFG có hướng + `try-catch`, trích **Semantic Graph Triplets** (`CFG_SEQ`, `CFG_BR`, `CFG_EXC`, `DFG`), và kiểm định **Binomial 1 phía + Bonferroni** phát hiện làm rối toàn JAR & từng gốc package (`0/523` FP). |
| `sbom_recovery/matcher.py` | **Origin-Aware Information-Weighted Matcher (v5)**: phân tách tiên đề $H_r^{\text{info}} = O_r \sqcup B_r$ qua 4 tiên đề thứ tự bộ phận chặt (POM DAG → Algebraic suffix relocation → CENTRIS birth-time 30d → Atomic parsimony) + **Maven Namespace Prior** tự động từ OSV (`593` gốc), hỗ trợ đa bản sao relocation và chỉ mục đĩa B-tree `SQLiteReferenceIndex` (`O(1)` RAM ~67 MB ở 5.000 JARs). Các baseline (`Unshade`, `CENTRIS-Java`, `Greedy`, `v3 Legacy`) tách riêng vào `sbom_recovery/baselines.py`. |
| `sbom_recovery/method_evidence.py` | **PatchEvidence v5**: phân cấp chứng cứ rõ ràng (`EXACT_HASH > MISSING_PROTOCOL_HOOK > SEMANTIC_TRIPLET`), điểm có dấu thống nhất $S \in [-1, +1]$ với dải từ chối đối xứng $[-\tau_\Delta, +\tau_\Delta]$, bảo vệ an toàn một phía khi `CT = ∅`, và Jaralyzer Class-Context Jaccard ($\theta_{CC} = 0.30$). |
| `sbom_recovery/reachability.py` | **Typed Transitive CHA Reachability (v5)**: đồ thị lời gọi định kiểu `(class, method, raw_desc)` chống trùng overload, bao đóng CHA bắc cầu đầy đủ, cạnh `LambdaMetafactory`, annotation framework (`@RestController`, `@WebServlet`, ...), phân loại theo hệ phân loại Rasheed (`TYPE1_STATIC`, `TYPE2_DYNAMIC_CHA`, `TYPE3_REFLECTION`). |
| `sbom_recovery/ondemand.py` | **On-Demand AST + Multi-Branch Pipeline (v5)**: `OSV (all.zip / API) → GitHub/GitLab .patch → tree-sitter-java AST + lọc dư thừa ngữ nghĩa kiểu PPT4J → chọn cặp biên đa nhánh (major.minor) → tổng hợp chữ ký + cache SQLite`. |
| `sbom_recovery/outer_identity.py` | Nhận dạng gói ngoài thuần chứng cứ nội tại theo phân cấp 3 quy tắc hội tụ (`A1` checksum → `A2.1–A2.3` POM xác định → `A3` manifest chỉ gợi ý), không trọng số tùy tiện. |
| `sbom_recovery/emitter.py` | Xuất CycloneDX 1.6, CycloneDX VEX, OpenVEX v0.2.0, `osv-scanner.toml` (có guard chống conflict nhiều phiên bản cùng GA), và **SARIF 2.1.0**. |
| `sbom_recovery/metrics.py` | Precision/Recall/F1, Wilson 95% CI, Risk-Coverage / AURC (`ordinal_evidence_tier`), và **McNemar Exact Test** 2 phía. |
| `sbom_recovery/container.py` | **OCI/Docker Layer Java Extractor (`v5.1`)**: giải nén `.jar/.war/.ear/.hpi/.jpi/.nar` trực tiếp từ tarball OCI/Docker (`manifest.json` & `index.json`) hoặc rootfs, tuân thủ đầy đủ whiteout (`.wh.<name>`, `.wh..wh..opq`) và khử trùng lặp SHA-256 kèm `(layer_indices, container_paths)`. |
| `sbom_recovery/cli.py` | Giao diện dòng lệnh `sbom-proof` (`verify`, `hunt`, `scan-image`, `build-watchlist`). |

---

## Kết quả thực nghiệm chuẩn v5 (Frozen SHA-256, Blind Test & SOTA Baselines)

Báo cáo tổng hợp sinh tự động không sai lệch: [`docs/v5_methodology_and_eval.md`](docs/v5_methodology_and_eval.md) · Manifest đóng băng mã nguồn: [`pilot/results/v5_freeze_manifest.json`](pilot/results/v5_freeze_manifest.json).

| Thí nghiệm | Vai trò | Báo cáo chi tiết | Kết quả nổi bật (`v5`) |
|---|---|---|---|
| **Chuẩn hóa Bytecode (`PyNorm v5` vs `jNorm`)** | Dev / Compilers (75 JAR + 48 CVE) | [docs/v5_methodology_and_eval.md](docs/v5_methodology_and_eval.md#2-chuẩn-hóa-bytecode-pynorm-v5-vs-raw-pynorm-v3-jnorm-defaultaggressive) | `javac8↔ecj8`: **`47.0%/79.7%`** (vượt `jNorm Default 40.0%/77.1%` & `Aggressive 41.0%/77.9%`); `javac8↔reloc8`: **`97.4%/99.7%`**; nhanh hơn **56x–65x**, ít RAM hơn **63x** (`28 MB` vs `1.8 GB`), **4/4** security probes sạch. |
| **Reachability (`v5` vs `Rasheed CP` vs `SootUp CHA`)** | Micro (8 ca `javac 17`) + Real JARs | [docs/v5_methodology_and_eval.md](docs/v5_methodology_and_eval.md#5-phân-tích-khả-năng-tiếp-cận-reachability-v5-vs-rasheed-cp-poc-vs-sootup-cha) | **8/8** đúng cả verdict lẫn Rasheed taxonomy (so với **SootUp CHA 7/8**, **Rasheed CP 5/8**); trên `q07.jar` (~30k methods) nhanh hơn SootUp CHA **~9x** (`4.2s` vs `37.9s`, `816 MB` JVM). |
| **Strict E2E — Dev `heldout` (30 JAR) & `real` (79 JAR)** | Dev / Legacy Ablation | [docs/e2e_heldout_report.md](docs/e2e_heldout_report.md), [docs/e2e_real_report.md](docs/e2e_real_report.md) | Đồng nhất **`F1 = 1.000`** trên cả **OSV, Trivy, Grype** (`11 TP / 0 FP / 0 FN` trên `heldout`; `37 TP / 0 FP / 0 FN` trên `real`), vượt `Syft` (`p = 2.38e-7`), `Unshade` (`p = 4.77e-7`), **`CENTRIS-Java`** (`p = 0.0039`), và `v3 Legacy` (`p = 0.031`). |
| **FROZEN BLIND TEST — `blind_v5`** (17 JAR chưa thấy, 0% trùng SHA-256) | **Blind-A/B (Chạy 1 lần sau freeze)** | [docs/e2e_blind_v5_report.md](docs/e2e_blind_v5_report.md) | **`F1 = 0.952`** (`10 TP, 1 FP, 0 FN`) đồng nhất trên cả **OSV, Trivy, Grype**; vượt `Syft`/`B0` (`F1 = 0.286`, `p = 0.0039`) và `Unshade` (`F1 = 0.400`, `p = 0.0078`). |
| **FROZEN BLIND-C — 120 CVE OSV Maven mới** (110 thư viện, loại trừ 120 CVE Dev) | **Blind-C On-Demand** | [docs/v5_methodology_and_eval.md](docs/v5_methodology_and_eval.md#7-frozen-blind-c--tổng-hợp-tự-động-on-demand-trên-120-cve-osv-maven-chưa-từng-thấy-tree-sitter--ppt4j-filter--multi-branch-osv) | **`39/120` (`32.5%`)** tự động giải quyết; trên bản phát hành lân cận chưa thấy: **`39/39 TP` (`Recall = 1.000`)**, **`34/38 TN` (`Precision = 0.929`, `F1 = 0.963`, `Coverage = 98.7%`)**. |
| **FROZEN BLIND-D — Vul4J Head-to-Head SOTA** (30 CVE × 2 bản × 3 điều kiện = 180 ca) | **Blind-D SOTA Benchmark** | [docs/v5_methodology_and_eval.md](docs/v5_methodology_and_eval.md#8-frozen-blind-d--đối-đầu-trực-diện-sota-trên-vul4j-30-cve-chưa-thấy--2-bản--3-điều-kiện--180-ca-kiểm-thử-nhị-phân) | **`Ours v5`** đạt **`Acc = 91.7%`**, **`F1 = 0.951`**, **`5.6 ms / 21.8 MB`** (bất biến 0% suy giảm khi strip debug hoặc shade), vượt có ý nghĩa thống kê **PPT4J ICSE 2024** (`48.9%`, `p < 1e-16`), **Jaralyzer-CPG ICSE 2026** (`86.7%`, `p = 0.0039`), và **jNorm MethodHash** (`80.6%`, `p = 1.91e-6`), nhanh hơn **~478x**. |

---

## Đánh giá thực địa quy mô hệ sinh thái (`v5.1` Ecosystem Census — Frozen SHA-256)

Báo cáo tổng hợp sinh tự động kèm 4 biểu đồ vector SVG: [`docs/wild_census_report.md`](docs/wild_census_report.md) · Hồ sơ bằng chứng CVE ẩn thực tế: [`docs/wild_hidden_cves_dossier.md`](docs/wild_hidden_cves_dossier.md) · Manifest đóng băng: [`pilot/results/v5.1_freeze_manifest.json`](pilot/results/v5.1_freeze_manifest.json) & [`pilot/results/v5.1.2_freeze_manifest.json`](pilot/results/v5.1.2_freeze_manifest.json) (11/11 mô-đun thuật toán lõi giữ nguyên từng byte; chỉ sửa wrapper `cli.py` và lỗi Trivy v0.76.2 trùng root PURL trong `scanners.py`).

| Nghiên cứu / Tài nguyên | Quy mô thực địa | Kết quả nổi bật (`v5.1` Frozen) | Kiểm định / Đối chuẩn |
|---|---|---|---|
| **Production Watchlist DB** (`norm_watchlist_prod.db`) | **2.212 GAs** (`1.812` OSV + `400` hub POM) / **4.985 JARs** (`199.8 MB` SQLite v2) | Mở nguội **15.2 ms**, Peak `VmHWM` **64.7 MB**, truy vấn `5.6 ms` (JAR nhỏ) / `46.7 ms` (fat JAR); Clean-500: **0 xung đột băm ngẫu nhiên** | Ablation v1 (`1.800` OSV-only) vs v2 (`2.212` GAs) |
| **Study 1 — 1.000 Unseen OSV Maven CVEs** | **1.000 CVEs chưa thấy** (`750` GAs, 0 trùng Dev/Blind-C) | Tự giải **165/1.000** (`28.0%` khi có commit; **`47.6%`** giai đoạn 2025–2026); trên **306 bản lân cận chưa thấy**: **Decided Acc = 96.2%**, **Prec = 94.6%**, **Rec = 97.9%**, **F1 = 96.25%** | Wilson 95% CI `[93.3%, 97.9%]` |
| **Study 2 — Auto-Harvested Debian Backports** | **34 cặp cùng nhánh (68 JARs)** trên **20 gói nguồn Debian** | Zero-curation **0 FP / 0 FN** (`Decided Prec = 100%`, `Rec = 100%`); gỡ **90.0%** (9/10) cảnh báo giả hậu vá trên CVE tự phân giải | McNemar vs OSV / Trivy / Grype: **9 thắng / 0 thua**, `p = 0.0039` |
| **Study 3 — Maven Central Uber-JAR Census** | **246 uber/shaded/fat JARs** (2020–2026) | **33.3%** (`82/246`) ẩn phụ thuộc shaded (`461` thành phần); phát hiện **22 silent bytecode-proven CVEs** bị cả Trivy+Grype+OSV bỏ sót (Prometheus, Flink, WireMock, Spark, Shiro; **13 REACHABLE**) | Kiểm toán độc lập 50 mẫu: **50/50 (100.0%)**, 95% CI `[92.9%, 100.0%]` |
| **Study 4 — 21 Official Production Docker Images** | **21 ảnh Docker** (`4.289` unique JARs, **2,22 triệu lớp JVM**) | **20/21 (95.2%)** ẩn thành phần shaded; **20 silent non-sibling CVEs** (**12** package-relocated shaded như `jetty:12`, `apache/flink:1.20`, `gradle:8`, `webgoat` + **8** unrelocated/missing-POM; +`1` cross-classifier sibling tách riêng); gỡ **14/204 (6.9%)** cảnh báo giả Trivy/Grype | Đối đầu trực tiếp Trivy + Grype + OSV-Scanner trên cùng image digest |
| **Study 5 — Full Vul4J SOTA × 4 điều kiện** | **42 unseen Vul4J CVEs** (**311 nhị phân**, gồm **ProGuard 7.10.0**) | **`Ours v5.1` hạng #1 trên cả 4 điều kiện**: Overall Acc **88.8%** (`95.8%` Decided, `F1 = 0.935`, `8.26 ms`), vượt **Jaralyzer-CPG** (`80.7%`, `p = 4.17e-7`), **jNorm** (`70.4%`, sụp còn `57.6%` trên ProGuard, `p < 1e-17`) và **PPT4J** (`55.0%`, `p < 1e-20`) | Nhanh hơn **~325x**, thuần Python 0 Docker/JDK |

---

## SBOM Studio (v5.1.2)

Giao diện web cục bộ + REST API (FastAPI + SQLite + Research Lab 7 bộ benchmark gồm **Census v5.1**, **Vul4J SOTA**, **Blind v5**, **E2E** + Multi-Scanner offline **OSV-Scanner / Trivy / Grype** + xuất **SARIF 2.1.0**): xem [studio/README.md](studio/README.md).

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
# Chạy toàn bộ 64 kiểm thử (unit + bytecode v5 + matcher v5.1 JLS §6.1 + reachability v5 + AST on-demand + OCI container + Trivy VEX determinism + CLI + Studio API)
.studio-venv/bin/python -m unittest discover -s studio/tests -v

# Xác minh tính toàn vẹn mã nguồn đóng băng SHA-256 và sinh lại báo cáo chuẩn không sai lệch
.studio-venv/bin/python pilot/freeze_v5.py --tag v5.1.2 --verify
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
| `pilot/corpus_real.py` | Dựng tập thực tế Zero-Leakage (79 JAR, 3 split độc lập) |
| `pilot/eval_e2e.py` | Benchmark E2E Strict Zero-Oracle qua OSV-Scanner, Trivy, Grype |
| `pilot/eval_ondemand_scale.py` | Benchmark mở rộng 120 CVE Maven thật qua pipeline on-demand |
