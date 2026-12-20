# Phương pháp Khoa học v5 & Đánh giá Thực nghiệm Độc lập (Zero-Patch, Frozen Blind Test & SOTA Baselines)

- **Phiên bản đóng băng hiện tại:** `v5.1.2-scientific` · **Thời điểm đóng băng (UTC):** `2026-12-17T19:47:56Z` · **Pre-Blind `v5` Freeze:** `efc5fb1d03af8cc4` (`2026-12-10T04:49:40Z`)
- **Git HEAD:** `b0371e59d09091385dcea52a173fd553d93a51ed` · **Core SHA-256 Bundle (`sbom_recovery/*.py`):** `ad13abbebcffffcdfe1e079162b334997cb6c68686924220552eb43bdd1caefd`
- **Kiến trúc lõi:** 100% thuần Python (không Docker, không JDK khi chạy sản phẩm; `tree-sitter-java` AST cho phân tích patch). Docker/JDK 17 chỉ dùng trong `pilot/` để chạy các SOTA baseline đối chứng (**PPT4J ICSE 2024**, **Jaralyzer-CPG / SootUp**, **jNorm**, **SootUp CHA**, **Syft**, **Unshade**).
- **Cam kết chống Leakage / chống Overfitting:** Toàn bộ tham số & mã nguồn thuật toán `sbom_recovery/*.py` được đóng băng SHA-256 **TRƯỚC** khi xây dựng và chạy 1 lần duy nhất các tập **Frozen Blind Test** (`blind_v5`, `blind_v5_ondemand`, `vul4j_baselines`). Từ `v5.1` → `v5.1.2`, **11/11 mô-đun thuật toán lõi giữ nguyên từng byte**; chỉ cập nhật wrapper `cli.py` và `scanners.py` (sửa lỗi Trivy v0.76.2 trùng root PURL).

## 1. Bảng Minh bạch Tham số Toàn Hệ thống (Auto-Reflected từ Mã Nguồn Đóng Băng)

| Mô-đun | Tham số | Giá trị đóng băng | Cơ sở khoa học / Nguồn gốc |
|---|---|---:|---|
| `bytecode.py` | `OBF_NULL_P0_CLASS` | `0.02` | Kiểm định Binomial 1 phía (điều chỉnh từ 523 Maven Central JAR sạch, thực nghiệm `p0=4.4e-5`) |
| `bytecode.py` | `OBF_NULL_P0_MEMBER` | `0.03` | Kiểm định Binomial 1 phía (thực nghiệm trên 523 JAR sạch `p0=9.0e-4`) |
| `bytecode.py` | `OBF_NULL_P0_TEMPLATE` | `0.1` | Tỉ lệ lớp trùng cấu trúc tối đa cho null hypothesis không bị làm rối |
| `bytecode.py` | `OBF_ALPHA` | `0.0001` | Mức ý nghĩa Bonferroni trên toàn JAR + từng gốc package 2 đoạn (`0/523` FP) |
| `bytecode.py` | `MAX_NESTED_JARS` | `1024` | Giới hạn giải nén lồng chống zip-bomb (có cờ báo cắt ngắn minh bạch) |
| `matcher.py` | `MIN_MATCH` ($k_\min$) | `3` | Ngưỡng số lớp khớp tối thiểu (CENTRIS / Unshade family) |
| `matcher.py` | `MIN_CONTAIN` ($\theta$) | `0.1` | Ngưỡng containment có trọng số IDF (CENTRIS ICSE 2021: $\theta = 0.10$) |
| `matcher.py` | `BIRTH_TIME_MARGIN_SECONDS` | `2592000` (`30d`) | Biên thời gian phát hành cho Axiom 3 (CENTRIS birth-time, sweep `{0d, 7d, 30d}`) |
| `matcher.py` | `Maven Namespace Prior` | `593 roots` | Thu tự động từ OSV Maven `all.zip` + reference DB (0 từ khóa gõ tay) |
| `method_evidence.py` | `THETA_CT` ($\theta_{CT}$) | `0.5` | Ngưỡng bối cảnh chung tối thiểu (2D sweep `[0.30..0.70]`) |
| `method_evidence.py` | `TAU_DELTA` ($\tau_\Delta$) | `0.5` | Dải từ chối đối xứng $[-\tau, +\tau]$ cho điểm $S \in [-1, +1]$ |
| `method_evidence.py` | `THETA_CC` ($\theta_{CC}$) | `0.3` | Jaralyzer (ICSE 2026 §III-C) Class-Context Jaccard |
| `ondemand.py` | `MAX_BRANCH_PAIRS` | `6` | Số nhánh `(major.minor)` tối đa khi tổng hợp chữ ký đa nhánh OSV |

## 2. Chuẩn hóa Bytecode (`PyNorm v5` vs `Raw`, `PyNorm v3`, `jNorm Default/Aggressive`)

### 2.1 Tốc độ & Peak RSS (15 thư viện Java biên dịch thực tế)

| Bộ chuẩn hóa | Warm 15 JAR (ms) | Thông lượng (cls/s) | Cold Median (ms/JAR) | Peak RSS (MB) |
|---|---:|---:|---:|---:|
| PyNorm v3 (Legacy) | 1239.8 | 1605.1 | 77.4 | 27.3 |
| **PyNorm v5 (Active, N0 + Step-4 Alpha)** | 1961.1 | 1014.7 | 123.7 | 28.0 |
| jNorm Default (-o -n, Docker JVM) | 110387.9 | 18.0 | 9181.3 | 1771.2 |
| jNorm Aggressive (-o -n -a, Docker JVM) | 127551.8 | 15.6 | 9206.2 | 1832.8 |

### 2.2 Độ bất biến xuyên JDK / Compiler / Relocation (Class-level & Method-level %)

| Cặp biên dịch | Raw Unq (Cls / Meth) | PyNorm v3 (Cls / Meth) | **PyNorm v5 (Cls / Meth)** | jNorm Default (Cls / Meth) | jNorm Aggressive (Cls / Meth) |
|---|---:|---:|---:|---:|---:|
| `javac8_vs_javac11` | 61.35% / 85.92% | 61.40% / 86.03% | **84.20% / 97.57%** | 88.39% / 98.13% | 91.77% / 98.71% |
| `javac8_vs_javac17` | 60.43% / 85.72% | 61.40% / 86.03% | **84.20% / 97.57%** | 88.14% / 98.03% | 91.21% / 98.57% |
| `javac11_vs_javac17` | 98.88% / 99.79% | 100.00% / 100.00% | **100.00% / 100.00%** | 96.78% / 99.47% | 99.23% / 99.84% |
| `javac8_vs_ecj8` | 39.32% / 74.96% | 41.54% / 76.82% | **47.01% / 79.71%** | 39.99% / 77.12% | 41.02% / 77.88% |
| `javac8_vs_reloc8` | 97.39% / 99.66% | 97.39% / 99.66% | **97.39% / 99.66%** | 90.55% / 98.14% | 94.02% / 98.77% |

### 2.3 Tỉ lệ va chạm bản vá trên 48 CVE thật (`cve_touched_methods`)

| Bộ chuẩn hóa | Tổng method vá | Số va chạm (Collision) | Tỉ lệ va chạm |
|---|---:|---:|---:|
| PyNorm v3 | 101 | 2 | 1.98% |
| **PyNorm v5** | 101 | 2 | 1.98% |
| jNorm Default | 90 | 2 | 2.22% |
| jNorm Aggressive | 90 | 2 | 2.22% |

## 3. Bộ So khớp Nguồn gốc Thuần Tiên đề (`Origin-Aware v5` vs `Unshade`, `CENTRIS-Java`, `v3 Legacy`)

### 3.1 Ablation trên DEV `heldout_30` (30 JAR) (RAM vs SQLite v2 parity mismatches: `0`)

| Biến thể | Tham số | Embedded Recall | Version In-Set (1v) | Spurious Comps (JARs) |
|---|---:|---:|---:|---:|
| `0_exact_unshade` | 0 | 4/20 | 4 (4) | 0 (0) |
| `1_centris_birthtime` | 2 | 19/20 | 19 (12) | 15 (11) |
| `1b_greedy_origin5` | 3 | 10/20 | 10 (9) | 2 (2) |
| `2_v3_scoped_bare` | 2 | 20/20 | 20 (16) | 40 (22) |
| `3_v3_plus_coherence` | 2 | 20/20 | 20 (16) | 30 (18) |
| `4_v3_plus_core_guard` | 6 | 20/20 | 20 (16) | 22 (18) |
| `5_v3_plus_clone_dedup` | 8 | 20/20 | 20 (16) | 22 (18) |
| `6_v3_full_4layers` | 15 | 20/20 | 20 (16) | 4 (4) |
| `7_v5_origin_no_coh` | 3 | 20/20 | 20 (16) | 0 (0) |
| `8_v5_origin_no_idf` | 3 | 20/20 | 20 (15) | 0 (0) |
| `8a_v5_no_pom_dag` | 3 | 20/20 | 20 (12) | 0 (0) |
| `8b_v5_no_suffix_reloc` | 3 | 20/20 | 20 (15) | 0 (0) |
| `8c_v5_no_birth_time` | 2 | 20/20 | 20 (15) | 0 (0) |
| `8d_v5_birthtime_0d` | 3 | 20/20 | 20 (15) | 0 (0) |
| `8e_v5_birthtime_7d` | 3 | 20/20 | 20 (15) | 0 (0) |
| `8f_v5_no_parsimony` | 3 | 20/20 | 20 (15) | 0 (0) |
| `9_v5_origin_idf_full` | 3 | 20/20 | 20 (15) | 0 (0) |

### 3.1 Ablation trên DEV `real_79` + `commons-lang3` DB (79 JAR) (RAM vs SQLite v2 parity mismatches: `0`)

| Biến thể | Tham số | Embedded Recall | Version In-Set (1v) | Spurious Comps (JARs) |
|---|---:|---:|---:|---:|
| `0_exact_unshade` | 0 | 15/52 | 15 (15) | 0 (0) |
| `1_centris_birthtime` | 2 | 50/52 | 50 (38) | 31 (12) |
| `1b_greedy_origin5` | 3 | 48/52 | 48 (37) | 9 (9) |
| `2_v3_scoped_bare` | 2 | 50/52 | 50 (38) | 76 (27) |
| `3_v3_plus_coherence` | 2 | 50/52 | 50 (38) | 56 (18) |
| `4_v3_plus_core_guard` | 6 | 50/52 | 50 (38) | 34 (18) |
| `5_v3_plus_clone_dedup` | 8 | 50/52 | 50 (38) | 34 (18) |
| `6_v3_full_4layers` | 15 | 50/52 | 50 (38) | 22 (12) |
| `7_v5_origin_no_coh` | 3 | 49/52 | 49 (38) | 2 (2) |
| `8_v5_origin_no_idf` | 3 | 49/52 | 49 (37) | 0 (0) |
| `8a_v5_no_pom_dag` | 3 | 50/52 | 50 (34) | 6 (6) |
| `8b_v5_no_suffix_reloc` | 3 | 49/52 | 49 (37) | 0 (0) |
| `8c_v5_no_birth_time` | 2 | 49/52 | 49 (37) | 0 (0) |
| `8d_v5_birthtime_0d` | 3 | 49/52 | 49 (37) | 0 (0) |
| `8e_v5_birthtime_7d` | 3 | 49/52 | 49 (37) | 0 (0) |
| `8f_v5_no_parsimony` | 3 | 49/52 | 49 (37) | 0 (0) |
| `9_v5_origin_idf_full` | 3 | 49/52 | 49 (37) | 0 (0) |

### 3.2 Family-Disjoint Stress Test (ServiceMix Bundles & 200 Random Negative Maven Central JARs)

| Phương pháp | ServiceMix Bundle→Upstream | ServiceMix Exact-Clean | ServiceMix Spurious | 200 Random Negatives (FP JARs) |
|---|---:|---:|---:|---:|
| `centris_birthtime` | 55/59 | 25/59 | 46 | — |
| `greedy_origin5` | 43/59 | 42/59 | 17 | — |
| `v3_scoped_origin5` | 57/59 | 40/59 | 37 | 5 |
| `v5_origin_aware` | 55/59 | 20/59 | 49 | 3 |
| **`v5.1_origin_aware (+Axiom 2b JLS §6.1)`** | 57/59 | 37/59 | 30 | 3 |

### 3.3 Khả năng mở rộng (150 → 1,000 → 5,000 Reference JARs — RAM vs Disk SQLite v2)

| Quy mô DB (JARs) | Dung lượng DB (MB) | Startup RAM v3 (ms) | Startup Disk v5 (ms) | Peak RSS RAM v3 (MB) | Peak RSS Disk v5 (MB) | Query Fat JAR Disk v5 (ms) |
|---:|---:|---:|---:|---:|---:|---:|
| 150 | 7.33 | 487.56 | **3.1** | 85.62 | **63.59** | 491.46 |
| 1000 | 34.98 | 1584.92 | **33.23** | 194.78 | **62.72** | 727.05 |
| 5000 | 174.56 | 12434.43 | **100.49** | 725.21 | **66.82** | 2204.64 |

## 4. Xác minh Mức Method (`PatchEvidence v5` — Exact Hash + Semantic Graph Triplets)

| Tập Dev | Chế độ | TP | FP | FN | TN | In-Triage | Coverage | Precision | Recall (All) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Pilot 107 (truth=binary) | `phase1_exact_only` | 71 | 0 | 0 | 24 | 12 | 88.8% | 1.000 | 0.973 |
| Pilot 107 (truth=binary) | `phase1_plus_phase2_diff` | 72 | 0 | 0 | 26 | 9 | 91.6% | 1.000 | 0.986 |
| On-Demand 43 CVEs (83 unseen) | `phase1_exact_only` | 38 | 4 | 0 | 34 | 7 | 91.6% | 0.905 | — |
| On-Demand 43 CVEs (83 unseen) | `phase1_plus_phase2_diff` | 42 | 4 | 0 | 37 | 0 | 100.0% | 0.913 | — |
| Real 79 JARs (10 Debian) | `phase1_exact_only` | 37 | 0 | 0 | 42 | 0 | 100.0% | — | — |
| Real 79 JARs (10 Debian) | `phase1_plus_phase2_diff` | 37 | 0 | 0 | 42 | 0 | 100.0% | — | — |

- **2D Sensitivity Sweep (`THETA_CT × TAU_DELTA ∈ [0.30..0.70]²`, 25 điểm lưới):** Pilot 107 phẳng tuyệt đối (`coverage=[0.9159]`, `accuracy_decided=[1.0]`, `0 FP / 0 FN` trên toàn lưới); On-Demand 83 unseen đạt coverage `96.4%–100.0%` (đỉnh `100.0%` tại mặc định `THETA_CT=0.50, TAU_DELTA=0.50`).

## 5. Phân tích Khả năng Tiếp cận (`Reachability v5` vs `Rasheed CP PoC` vs `SootUp CHA`)

- **Micro-benchmark 8 ca biên dịch thực `javac 17` (Rasheed Taxonomy):** **Ours v5 = `8/8`** (đúng cả 8/8 verdict & phân loại `TYPE1_STATIC` / `TYPE2_DYNAMIC_CHA` / `TYPE3_REFLECTION`), so với **SootUp CHA = `7/8`** (`7/7` static/CHA, bỏ sót Type-3 reflection), và **Rasheed CP PoC = `5/8`** (FP trên dead code & overload trap).

| JAR thật | Số lớp | Ours v5 Status (ms, Nodes/Edges) | SootUp CHA (ms, Nodes/Edges, Peak RSS) |
|---|---:|---|---|
| `commons-io-2.6.jar` | 127 | `REACHABLE` (`190.15 ms`, `1325n/4276e`) | `reachable=True` (`3923.77 ms`, `1292n/4497e`, `184.16 MB`) |
| `flink-shaded-netty-q07.jar` | 2988 | `REACHABLE` (`4200.04 ms`, `29911n/171562e`) | `reachable=True` (`37887.44 ms`, `23961n/186349e`, `816.25 MB`) |

## 6. Đánh giá End-to-End (Zero-Oracle): Dev/Legacy vs **FROZEN BLIND TEST (`blind_v5`)**

### DEV / LEGACY — `heldout` (30 JAR) (`30 JAR`)

| Scanner | Phương pháp | TP | FP | FN (Silent) | Precision | Recall | F1 | Spurious Comps | McNemar vs P4 (p-value) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `OSV` | `B0_metadata` | 4 | 1 | 7 (7) | 0.800 | 0.364 | 0.500 | 0 | 8/0 (`p=0.007813`) |
| `OSV` | `B1_syft` | 4 | 1 | 7 (7) | 0.800 | 0.364 | 0.500 | 0 | 8/0 (`p=0.007813`) |
| `OSV` | `B3_greedy_origin5` | 9 | 1 | 2 (2) | 0.900 | 0.818 | 0.857 | 2 | 3/0 (`p=0.25`) |
| `OSV` | `B4_centris_birthtime` | 11 | 2 | 0 (0) | 0.846 | 1.000 | 0.917 | 15 | 2/0 (`p=0.5`) |
| `OSV` | `B5_v3_legacy` | 11 | 1 | 0 (0) | 0.917 | 1.000 | 0.957 | 4 | 1/0 (`p=1.0`) |
| `OSV` | `P4_representative_vex` | 11 | 0 | 0 (0) | 1.000 | 1.000 | 1.000 | 0 | — |
| `TRIVY` | `B0_metadata` | 4 | 1 | 7 (7) | 0.800 | 0.364 | 0.500 | 0 | 8/0 (`p=0.007813`) |
| `TRIVY` | `B1_syft` | 4 | 1 | 7 (7) | 0.800 | 0.364 | 0.500 | 0 | 8/0 (`p=0.007813`) |
| `TRIVY` | `B3_greedy_origin5` | 9 | 1 | 2 (2) | 0.900 | 0.818 | 0.857 | 2 | 3/0 (`p=0.25`) |
| `TRIVY` | `B4_centris_birthtime` | 11 | 2 | 0 (0) | 0.846 | 1.000 | 0.917 | 15 | 2/0 (`p=0.5`) |
| `TRIVY` | `B5_v3_legacy` | 11 | 1 | 0 (0) | 0.917 | 1.000 | 0.957 | 4 | 1/0 (`p=1.0`) |
| `TRIVY` | `P4_representative_vex` | 11 | 0 | 0 (0) | 1.000 | 1.000 | 1.000 | 0 | — |
| `GRYPE` | `B0_metadata` | 4 | 1 | 7 (7) | 0.800 | 0.364 | 0.500 | 0 | 8/0 (`p=0.007813`) |
| `GRYPE` | `B1_syft` | 4 | 1 | 7 (7) | 0.800 | 0.364 | 0.500 | 0 | 8/0 (`p=0.007813`) |
| `GRYPE` | `B3_greedy_origin5` | 9 | 1 | 2 (2) | 0.900 | 0.818 | 0.857 | 2 | 3/0 (`p=0.25`) |
| `GRYPE` | `B4_centris_birthtime` | 11 | 2 | 0 (0) | 0.846 | 1.000 | 0.917 | 15 | 2/0 (`p=0.5`) |
| `GRYPE` | `B5_v3_legacy` | 11 | 1 | 0 (0) | 0.917 | 1.000 | 0.957 | 4 | 1/0 (`p=1.0`) |
| `GRYPE` | `P4_representative_vex` | 11 | 0 | 0 (0) | 1.000 | 1.000 | 1.000 | 0 | — |

### DEV / LEGACY — `real` (79 JAR) (`79 JAR`)

| Scanner | Phương pháp | TP | FP | FN (Silent) | Precision | Recall | F1 | Spurious Comps | McNemar vs P4 (p-value) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `OSV` | `B0_metadata` | 20 | 5 | 17 (17) | 0.800 | 0.540 | 0.645 | 0 | 22/0 (`p=4.768e-07`) |
| `OSV` | `B1_syft` | 19 | 5 | 18 (18) | 0.792 | 0.513 | 0.623 | 0 | 23/0 (`p=2.384e-07`) |
| `OSV` | `B3_greedy_origin5` | 37 | 6 | 0 (0) | 0.861 | 1.000 | 0.925 | 10 | 6/0 (`p=0.03125`) |
| `OSV` | `B4_centris_birthtime` | 37 | 9 | 0 (0) | 0.804 | 1.000 | 0.892 | 31 | 9/0 (`p=0.003906`) |
| `OSV` | `B5_v3_legacy` | 37 | 6 | 0 (0) | 0.861 | 1.000 | 0.925 | 20 | 6/0 (`p=0.03125`) |
| `OSV` | `P4_representative_vex` | 37 | 0 | 0 (0) | 1.000 | 1.000 | 1.000 | 9 | — |
| `TRIVY` | `B0_metadata` | 20 | 5 | 17 (17) | 0.800 | 0.540 | 0.645 | 0 | 22/0 (`p=4.768e-07`) |
| `TRIVY` | `B1_syft` | 19 | 5 | 18 (18) | 0.792 | 0.513 | 0.623 | 0 | 23/0 (`p=2.384e-07`) |
| `TRIVY` | `B3_greedy_origin5` | 37 | 6 | 0 (0) | 0.861 | 1.000 | 0.925 | 10 | 6/0 (`p=0.03125`) |
| `TRIVY` | `B4_centris_birthtime` | 37 | 9 | 0 (0) | 0.804 | 1.000 | 0.892 | 31 | 9/0 (`p=0.003906`) |
| `TRIVY` | `B5_v3_legacy` | 37 | 6 | 0 (0) | 0.861 | 1.000 | 0.925 | 20 | 6/0 (`p=0.03125`) |
| `TRIVY` | `P4_representative_vex` | 37 | 0 | 0 (0) | 1.000 | 1.000 | 1.000 | 9 | — |
| `GRYPE` | `B0_metadata` | 20 | 5 | 17 (17) | 0.800 | 0.540 | 0.645 | 0 | 22/0 (`p=4.768e-07`) |
| `GRYPE` | `B1_syft` | 19 | 5 | 18 (18) | 0.792 | 0.513 | 0.623 | 0 | 23/0 (`p=2.384e-07`) |
| `GRYPE` | `B3_greedy_origin5` | 37 | 6 | 0 (0) | 0.861 | 1.000 | 0.925 | 10 | 6/0 (`p=0.03125`) |
| `GRYPE` | `B4_centris_birthtime` | 37 | 9 | 0 (0) | 0.804 | 1.000 | 0.892 | 31 | 9/0 (`p=0.003906`) |
| `GRYPE` | `B5_v3_legacy` | 37 | 6 | 0 (0) | 0.861 | 1.000 | 0.925 | 20 | 6/0 (`p=0.03125`) |
| `GRYPE` | `P4_representative_vex` | 37 | 0 | 0 (0) | 1.000 | 1.000 | 1.000 | 9 | — |

### **FROZEN BLIND TEST — `blind_v5` (100% Chưa từng thấy, 0% trùng SHA-256)** (`17 JAR`)

| Scanner | Phương pháp | TP | FP | FN (Silent) | Precision | Recall | F1 | Spurious Comps | McNemar vs P4 (p-value) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `OSV` | `B0_metadata` | 2 | 2 | 8 (8) | 0.500 | 0.200 | 0.286 | 0 | 9/0 (`p=0.003906`) |
| `OSV` | `B1_syft` | 2 | 2 | 8 (8) | 0.500 | 0.200 | 0.286 | 0 | 9/0 (`p=0.003906`) |
| `OSV` | `B3_greedy_origin5` | 10 | 2 | 0 (0) | 0.833 | 1.000 | 0.909 | 7 | 1/0 (`p=1.0`) |
| `OSV` | `B4_centris_birthtime` | 10 | 2 | 0 (0) | 0.833 | 1.000 | 0.909 | 7 | 1/0 (`p=1.0`) |
| `OSV` | `B5_v3_legacy` | 10 | 2 | 0 (0) | 0.833 | 1.000 | 0.909 | 8 | 1/0 (`p=1.0`) |
| `OSV` | `P4_representative_vex` | 10 | 1 | 0 (0) | 0.909 | 1.000 | 0.952 | 7 | — |
| `TRIVY` | `B0_metadata` | 2 | 2 | 8 (8) | 0.500 | 0.200 | 0.286 | 0 | 9/0 (`p=0.003906`) |
| `TRIVY` | `B1_syft` | 2 | 2 | 8 (8) | 0.500 | 0.200 | 0.286 | 0 | 9/0 (`p=0.003906`) |
| `TRIVY` | `B3_greedy_origin5` | 10 | 2 | 0 (0) | 0.833 | 1.000 | 0.909 | 7 | 1/0 (`p=1.0`) |
| `TRIVY` | `B4_centris_birthtime` | 10 | 2 | 0 (0) | 0.833 | 1.000 | 0.909 | 7 | 1/0 (`p=1.0`) |
| `TRIVY` | `B5_v3_legacy` | 10 | 2 | 0 (0) | 0.833 | 1.000 | 0.909 | 8 | 1/0 (`p=1.0`) |
| `TRIVY` | `P4_representative_vex` | 10 | 1 | 0 (0) | 0.909 | 1.000 | 0.952 | 7 | — |
| `GRYPE` | `B0_metadata` | 2 | 2 | 8 (8) | 0.500 | 0.200 | 0.286 | 0 | 9/0 (`p=0.003906`) |
| `GRYPE` | `B1_syft` | 2 | 2 | 8 (8) | 0.500 | 0.200 | 0.286 | 0 | 9/0 (`p=0.003906`) |
| `GRYPE` | `B3_greedy_origin5` | 10 | 2 | 0 (0) | 0.833 | 1.000 | 0.909 | 7 | 1/0 (`p=1.0`) |
| `GRYPE` | `B4_centris_birthtime` | 10 | 2 | 0 (0) | 0.833 | 1.000 | 0.909 | 7 | 1/0 (`p=1.0`) |
| `GRYPE` | `B5_v3_legacy` | 10 | 2 | 0 (0) | 0.833 | 1.000 | 0.909 | 8 | 1/0 (`p=1.0`) |
| `GRYPE` | `P4_representative_vex` | 10 | 1 | 0 (0) | 0.909 | 1.000 | 0.952 | 7 | — |

## 7. FROZEN BLIND-C — Tổng hợp Tự động On-Demand trên 120 CVE OSV Maven Chưa từng thấy (`Tree-Sitter + PPT4J Filter + Multi-Branch OSV`)

- **Mẫu kiểm thử mù (`seed=20261210`, loại trừ `120` advisory Dev):** `120` advisory trên `110` thư viện Maven khác nhau.
- **Tỉ lệ tự động giải quyết (`resolved`):** **`32.5%`** (`39/120`) · Trạng thái chi tiết: `{'resolved': 39, 'no_version_pair': 12, 'non_method_patch': 24, 'jar_download_failed': 36, 'no_discriminative_signature': 9}`.
- **Độ chính xác trên các bản phát hành lân cận CHƯA TỪNG THẤY:** Unseen Vuln = `39 TP / 0 FN / 0 triage` (trên `39` JAR); Unseen Fixed = `34 TN / 3 FP / 1 triage` (trên `38` JAR); **Precision (decided) = `0.929`**, **Recall (decided) = `1.000`**, **Recall (overall) = `1.000`**.

## 8. FROZEN BLIND-D — Đối đầu Trực diện SOTA trên Vul4J (`30 CVE chưa thấy × 2 bản × 3 điều kiện = 180 ca kiểm thử nhị phân`)

- **Phễu chọn mẫu khách quan (`seed=20261210`, 0 cherry-picking, bản test khác hoàn toàn bản boundary):** `{'ppt4j_osv_with_java_hunks': 98, 'no_complete_4jar_discriminative_pair': 28, 'selected': 30, 'no_osv_boundary_pair': 6, 'no_java_methods_extracted': 2, 'skipped_quota_or_dup_cve': 2}`.

### Điều kiện `C1_standard`

| Phương pháp | Coverage | Acc Overall (95% CI) | Acc Decided | Precision | Recall Overall | F1 Overall | TP/FP/FN/TN/Tr/Err | Median ms | Peak RSS (MB) | McNemar vs Ours v5 |
|---|---:|---|---:|---:|---:|---:|---|---:|---:|---:|
| `Ours_v5` | 96.7% | **91.7%** (`[0.82, 0.96]`) | 94.8% | 0.935 | 0.967 | 0.951 | `29/2/1/26/2/0` | 5.5 | 21.8 | — |
| `PPT4J_ICSE2024` | 100.0% | **81.7%** (`[0.70, 0.89]`) | 81.7% | 0.757 | 0.933 | 0.836 | `28/9/2/21/0/0` | 2897.1 | 255.9 | 7/1 (`p=0.0703125`) |
| `Jaralyzer_CPG_ICSE2026` | 90.0% | **86.7%** (`[0.76, 0.93]`) | 96.3% | 0.963 | 0.867 | 0.912 | `26/1/1/26/6/0` | 2751.3 | 125.1 | 3/0 (`p=0.25`) |
| `jNorm_MethodHash` | 83.3% | **81.7%** (`[0.70, 0.89]`) | 98.0% | 0.962 | 0.833 | 0.893 | `25/1/0/24/10/0` | 2751.3 | 125.1 | 6/0 (`p=0.03125`) |

### Điều kiện `C2_debug_stripped`

| Phương pháp | Coverage | Acc Overall (95% CI) | Acc Decided | Precision | Recall Overall | F1 Overall | TP/FP/FN/TN/Tr/Err | Median ms | Peak RSS (MB) | McNemar vs Ours v5 |
|---|---:|---|---:|---:|---:|---:|---|---:|---:|---:|
| `Ours_v5` | 96.7% | **91.7%** (`[0.82, 0.96]`) | 94.8% | 0.935 | 0.967 | 0.951 | `29/2/1/26/2/0` | 5.5 | 21.8 | — |
| `PPT4J_ICSE2024` | 30.0% | **15.0%** (`[0.08, 0.26]`) | 50.0% | 0.500 | 0.300 | 0.375 | `9/9/0/0/0/42` | 2577.2 | 242.6 | 47/1 (`p=0.0`) |
| `Jaralyzer_CPG_ICSE2026` | 90.0% | **86.7%** (`[0.76, 0.93]`) | 96.3% | 0.963 | 0.867 | 0.912 | `26/1/1/26/6/0` | 2619.8 | 113.9 | 3/0 (`p=0.25`) |
| `jNorm_MethodHash` | 83.3% | **81.7%** (`[0.70, 0.89]`) | 98.0% | 0.963 | 0.867 | 0.912 | `26/1/0/23/10/0` | 2619.8 | 113.9 | 6/0 (`p=0.03125`) |

### Điều kiện `C3_shaded_relocated`

| Phương pháp | Coverage | Acc Overall (95% CI) | Acc Decided | Precision | Recall Overall | F1 Overall | TP/FP/FN/TN/Tr/Err | Median ms | Peak RSS (MB) | McNemar vs Ours v5 |
|---|---:|---|---:|---:|---:|---:|---|---:|---:|---:|
| `Ours_v5` | 96.7% | **91.7%** (`[0.82, 0.96]`) | 94.8% | 0.935 | 0.967 | 0.951 | `29/2/1/26/2/0` | 5.7 | 21.8 | — |
| `PPT4J_ICSE2024` | 100.0% | **50.0%** (`[0.38, 0.62]`) | 50.0% | 0.500 | 0.933 | 0.651 | `28/28/2/2/0/0` | 2574.1 | 240.1 | 27/2 (`p=1.62e-06`) |
| `Jaralyzer_CPG_ICSE2026` | 90.0% | **86.7%** (`[0.76, 0.93]`) | 96.3% | 0.963 | 0.867 | 0.912 | `26/1/1/26/6/0` | 2577.4 | 115.9 | 3/0 (`p=0.25`) |
| `jNorm_MethodHash` | 80.0% | **78.3%** (`[0.66, 0.87]`) | 97.9% | 0.960 | 0.800 | 0.873 | `24/1/0/23/12/0` | 2577.4 | 115.9 | 8/0 (`p=0.0078125`) |

### Điều kiện `ALL_CONDITIONS`

| Phương pháp | Coverage | Acc Overall (95% CI) | Acc Decided | Precision | Recall Overall | F1 Overall | TP/FP/FN/TN/Tr/Err | Median ms | Peak RSS (MB) | McNemar vs Ours v5 |
|---|---:|---|---:|---:|---:|---:|---|---:|---:|---:|
| `Ours_v5` | 96.7% | **91.7%** (`[0.87, 0.95]`) | 94.8% | 0.935 | 0.967 | 0.951 | `87/6/3/78/6/0` | 5.6 | 21.8 | — |
| `PPT4J_ICSE2024` | 76.7% | **48.9%** (`[0.42, 0.56]`) | 63.8% | 0.586 | 0.722 | 0.647 | `65/46/4/23/0/42` | 2674.9 | 244.0 | 81/4 (`p=0.0`) |
| `Jaralyzer_CPG_ICSE2026` | 90.0% | **86.7%** (`[0.81, 0.91]`) | 96.3% | 0.963 | 0.867 | 0.912 | `78/3/3/78/18/0` | 2639.8 | 116.7 | 9/0 (`p=0.00390625`) |
| `jNorm_MethodHash` | 82.2% | **80.6%** (`[0.74, 0.86]`) | 98.0% | 0.962 | 0.833 | 0.893 | `75/3/0/70/32/0` | 2639.8 | 116.7 | 20/0 (`p=1.91e-06`) |

## 9. Đánh giá Trung thực Giới hạn & Mối đe dọa Tính hợp lệ (Threats to Validity)

1. **Tập Dev (`heldout`, `real`) vs Tập Mù (`blind_v5`, `blind_v5_ondemand`, `vul4j_baselines`):** Mọi kết luận tổng quát hóa đều căn cứ trên các tập **Frozen Blind** chạy đúng 1 lần sau khi đóng băng mã nguồn; các kết quả trên `heldout`/`real` chỉ mang tính ablation thiết kế.
2. **Phân tích tĩnh & Reflection/Native Code:** Bộ phân tích reachability CHA phân loại chính xác Type 1/2/3 và cảnh báo bảo thủ khi phát hiện gọi Reflection (`Class.forName`, `Method.invoke`, `ObjectInputStream.readObject`), nhưng không giải được tên lớp sinh động tại runtime hay mã JNI/native.
3. **Làm rối mạnh (Obfuscation):** Khi kiểm định Binomial xác nhận JAR bị ProGuard/R8 làm rối tên lớp/method, hệ thống chủ động **abstain (`in_triage`)** thay vì phỏng đoán để giữ 0 False Clear; khôi phục dưới làm rối nặng đòi hỏi khớp đồ thị toàn cục vượt ngoài phạm vi hash cấu trúc.
4. **Cơ sở dữ liệu OSV / Multi-Module Patches:** Một số bản vá chỉ thay đổi file cấu hình XML/POM hoặc thay đổi hằng số `static final` được compiler inline sang lớp khác, dẫn đến không có chữ ký phân biệt ở mức thân method (được báo cáo minh bạch ở mục `non_method_patch` / `no_discriminative_signature`).
5. **Thang tin cậy AURC:** Điểm tin cậy trong Risk-Coverage biểu diễn **thứ tự phân tầng bằng chứng (ordinal evidence tier)** chứ không phải xác suất hậu nghiệm được hiệu chuẩn (calibrated posterior probability).
