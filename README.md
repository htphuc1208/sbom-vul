# recovery_sbom2 / `sbom-proof` — Khôi phục SBOM bị ẩn & Xác minh CVE mức Bytecode Java

Công cụ phân tích bytecode Java **thuần Python (không cần Docker, không cần JDK)** phục vụ hai bài toán thực tế của DevSecOps & nghiên cứu bảo mật chuỗi cung ứng:

1. **Xác minh CVE & loại bỏ cảnh báo giả ở mức method (`sbom-proof verify`):** Với *bất kỳ* JAR / WAR / Spring Boot executable JAR nào (kèm SBOM CycloneDX hoặc tự phát hiện), tự động tra cứu OSV → tải commit vá lỗi (`.patch`) → tải cặp biên `(vuln, fixed)` từ Maven Central → so khớp bytecode chuẩn hóa mức method + **phân tích đồ thị gọi hàm tĩnh (Reachability)** → xuất **CycloneDX 1.6**, **CycloneDX VEX**, **OpenVEX v0.2.0**, **OSV-Scanner TOML**, và **SARIF 2.1.0** (tích hợp thẳng GitHub Code Scanning).
2. **Săn thành phần upstream bị ẩn/đóng gói lại (`sbom-proof hunt`):** Khôi phục các thư viện bị *shade / relocate / rebundle / minimize / recompile / backport* (bao gồm `BOOT-INF/lib/*.jar`, `META-INF/versions/*` multi-release, và bản vá bảo mật Debian DSA) thông qua khớp *per-GA scoped* kèm **Relocation-Prefix Coherence**, **Core-vs-Relocated Guard**, và **Automatic Container Suppression**.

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
# Đọc SBOM CycloneDX (từ Syft/Trivy/Maven) hoặc quét trực tiếp JAR/WAR/Spring Boot
sbom-proof verify target/app.jar \
  --sbom target/bom.cdx.json \
  --osv-zip .studio-data/runtime/osv/osv-scalibr/Maven/all.zip \
  --out-dir out/sbom-proof
```

Thư mục `out/sbom-proof/` sẽ sinh đầy đủ 5 định dạng công nghiệp:
- `sbom.cdx.json` (CycloneDX 1.6, hợp chuẩn JSON Schema)
- `vex.cdx.json` (CycloneDX VEX với BOM-Link cho **Trivy**)
- `vex.openvex.json` (OpenVEX v0.2.0 với `subcomponents` cho **Grype**)
- `osv-scanner.toml` (`[[IgnoredVulns]]` có khóa an toàn chống trùng GA cho **OSV-Scanner**)
- `sbom-proof.sarif` (SARIF 2.1.0 gồm `suppressions[]` và mức cảnh báo theo reachability cho **GitHub Code Scanning**)

### 2) Săn thư viện upstream bị ẩn trong fat/shaded JAR

```bash
# Xây dựng chỉ mục SQLite gọn nhẹ (~3–5 MB, nạp trong ~400 ms, không cần Docker)
sbom-proof build-watchlist \
  --jars-dir /path/to/reference/jars \
  --out .studio-data/runtime/references/norm_watchlist.db

# Quét fat JAR, tìm thành phần ẩn + xác minh CVE mức method + reachability
sbom-proof hunt path/to/fat-or-shaded.jar \
  --watchlist .studio-data/runtime/references/norm_watchlist.db \
  --seed-forms .studio-data/runtime/references/method_forms.json \
  --out-dir out/hunt
```

### 3) Tích hợp GitHub Actions (Code Scanning SARIF)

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
          sbom-proof verify target/app.jar \
            --sbom target/bom.cdx.json \
            --out-dir sbom-proof-out
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: sbom-proof-out/sbom-proof.sarif
```

---

## Kiến trúc lõi `sbom_recovery/` (v3)

| Module | Vai trò |
|---|---|
| `sbom_recovery/bytecode.py` | Bộ giải mã JVM `.class` thuần Python 1 lượt đọc: hash thân method chuẩn hóa (bất biến relocate, `major_version`, `ldc`/`ldc_w`, `goto`/`goto_w`, `StringBuilder` ↔ Java 9+ `StringConcatFactory`), phát hiện obfuscation 3 tín hiệu, trích đồ thị gọi hàm tĩnh `INVOKE*`, giải nén đệ quy JAR/WAR/`BOOT-INF/lib/*.jar`/`META-INF/versions/*`. |
| `sbom_recovery/matcher.py` | Bộ khớp *Per-GA Scoped* + `origin5`, **Relocation-Prefix Coherence**, **Core-vs-Relocated Balance Guard**, **Automatic Container Suppression**, và lưu/nạp chỉ mục SQLite (`ReferenceIndex.save_sqlite` / `load_sqlite`). |
| `sbom_recovery/method_evidence.py` | So khớp chữ ký mức method (`forms` thô + `norm_forms` chuẩn hóa) trên từng bản sao class độc lập (fail-safe: bản lỗi thắng bản vá nếu có 2 bản sao trong fat JAR), bảo vệ `weak_v` bằng `is_serializable` + ngưỡng phương thức biết trước, và bảo vệ `allow_class_absence_clear` khi phát hiện obfuscation. |
| `sbom_recovery/reachability.py` | Phân tích Reachability tĩnh thuần Python (BFS + mở rộng CHA theo lớp con từ `Main-Class`/`Start-Class`/`main()`/API công khai) phân loại `REACHABLE`, `REACHABLE_REFLECTION`, `LIBRARY_API_EXPOSED`, `UNREACHABLE_STATIC`. |
| `sbom_recovery/ondemand.py` | Pipeline tự động `OSV (all.zip / API) → GitHub/GitLab .patch → trích method Java → tải cặp JAR biên Maven Central → tổng hợp chữ ký + cache SQLite`. |
| `sbom_recovery/outer_identity.py` | Nhận dạng gói ngoài thuần chứng cứ nội tại (`pom.properties`, `pom.xml`, `MANIFEST.MF`, `BOOT-INF/lib`, `<relocations>`), không bịa GAV khi thiếu bằng chứng xác thực. |
| `sbom_recovery/emitter.py` | Xuất CycloneDX 1.6, CycloneDX VEX, OpenVEX v0.2.0, `osv-scanner.toml` (có guard chống conflict nhiều phiên bản cùng GA), và **SARIF 2.1.0**. |
| `sbom_recovery/cli.py` | Giao diện dòng lệnh `sbom-proof` (`verify`, `hunt`, `build-watchlist`). |

---

## Kết quả thực nghiệm chuẩn (Zero-Oracle, Zero-Leakage, v3)

Tất cả thí nghiệm v3 đều áp dụng quy tắc kiểm định nghiêm ngặt: **Zero-Leakage SHA-256** (0 tệp trùng giữa query và reference DB), **Strict Zero-Oracle** (thành phần bị lỗi vắng mặt trong SBOM bị tính thẳng là `Silent FN`, không giấu vào `in_triage`), tên file Maven chuẩn cho `Syft`, so sánh **Paired Intersection** công bằng, và đo **Full-SBOM Spurious Components**.

| Thí nghiệm | Báo cáo chi tiết | Kết quả nổi bật |
|---|---|---|
| **Ablation công bằng 2×2 với Unshade** (107 biến thể, 2 nhãn `binary` & `source`) | [pilot/results/ablation_unshade.md](pilot/results/ablation_unshade.md) | **`Pure-Python Norm + scoped` (0 Docker)** đạt `F1 0.86` (binary) / `0.88` (source), vượt cả `jNorm + partial` chạy Docker (`0.84` / `0.86`) và nhanh hơn ~100 lần; kết hợp `Method-VEX` đạt `F1 0.99` (binary) / `0.96` (source). |
| **Strict E2E — Tập `heldout` (30 JAR + rút 16 bản upstream)** | [docs/e2e_heldout_report.md](docs/e2e_heldout_report.md) | Khôi phục **`20/20`** upstream (so với `Syft=5`, `Unshade=5`, `Greedy=12`). Trên cả **OSV, Trivy, Grype**: `P4` đạt **`11 TP, 0 FP, 0 FN` (`F1 1.000`, Zero-Oracle AURC `0.000`)** so với `Syft` (`4 TP, 1 FP, 7 Silent FN, F1 0.500`). Khi rút 16 bản upstream: OSV & Grype giữ `11 TP, 0 FP, 0 FN`. Spurious Comps: `4` (`jaxb-jxc` trong `tika-app`). |
| **Strict E2E — Tập `real` (79 JAR, 3 split độc lập: `real_new=35`, `synthetic_shade=14`, `heldout_overlap=30`)** | [docs/e2e_real_report.md](docs/e2e_real_report.md) | Khôi phục **`52/52`** upstream, giải sạch **5/5 cặp Debian backport** (kể cả `libcommons-collections3-java` DSA-3407-1). Trên **OSV & Grype**: toàn tập **`37 TP, 0 FP, 0 FN (F1 1.000)`**; riêng tập độc lập **`real_new` (35 JAR)**: **`19 TP, 0 FP, 0 FN (F1 1.000)`** so với `Syft` (`8 TP, 2 FP, 11 Silent FN, F1 0.552`). Trên **Trivy**: `34 TP, 0 FP, 3 FN` (do lỗi không tất định `--vex` của Trivy v0.76.2). Full-SBOM Spurious Comps: `22` trên 12 JAR (đã xóa sạch ảo giác `MutabilityDetector`, `flink-shaded-*`, `hadoop-shaded-*`). |
| **Tự động hóa On-Demand trên 120 CVE Maven thật** (ngẫu nhiên trên `111` thư viện từ `7.268` advisory OSV, **0 cấu hình tay**) | [docs/ondemand_scale_report.md](docs/ondemand_scale_report.md) | **`43/120 (35.8%)`** tổng hợp chữ ký hoàn toàn tự động. Kiểm chứng trên **các bản phát hành lân cận chưa từng thấy**: `40 TP, 0 FN, 2 in_triage` (Recall trên ca quyết định **`1.000`**, tổng `0.952`), Precision trên ca quyết định **`0.909`** (`35 TN, 4 FP, 2 in_triage` — trong đó 4 ca FP đều là nhánh song song còn lỗi như `activemq 5.17.0`). |

---

## SBOM Studio (v3)

Giao diện web cục bộ + REST API (FastAPI + SQLite + Research Lab + Multi-Scanner offline **OSV-Scanner / Trivy / Grype** + xuất **SARIF 2.1.0**): xem [studio/README.md](studio/README.md).

```bash
.studio-venv/bin/python -m studio.bootstrap --osv --scanners --java-from-pilot --tier all
.studio-venv/bin/python -m studio
```

---

## Tái lập Benchmark & Bộ kiểm thử

```bash
# Chạy toàn bộ 33 kiểm thử (unit + bytecode + reachability + on-demand + CLI + Studio API)
.studio-venv/bin/python -m unittest discover -s studio/tests -v

# Chạy lại Ablation công bằng, E2E Strict Zero-Oracle, và Benchmark 120 CVE On-Demand
.studio-venv/bin/python -I -B pilot/ablation_unshade.py
.studio-venv/bin/python -I -B pilot/corpus_real.py --limit 120
.studio-venv/bin/python -I -B pilot/eval_e2e.py --dataset heldout --profile norm --scanners osv,trivy,grype --with-heldback
.studio-venv/bin/python -I -B pilot/eval_e2e.py --dataset real --profile norm --scanners osv,trivy,grype
.studio-venv/bin/python -I -B pilot/eval_ondemand_scale.py --limit 120 --seed 20261201
```

### Tái lập thí nghiệm Pilot gốc (`pilot/`, chỉ cần Docker nếu muốn dựng lại Unshade/jNorm)

Kết quả và phân tích gốc: [docs/pilot_report.md](docs/pilot_report.md) và [docs/heldout_report.md](docs/heldout_report.md).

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
