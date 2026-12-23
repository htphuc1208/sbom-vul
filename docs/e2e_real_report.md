# Đánh giá End-to-End Chuẩn v5 (`DEV / LEGACY BENCHMARK`, Zero-Oracle, Zero-Leakage) — Tập `real` (79 JAR)

> **Số cũ (bản v5.1).** Kết quả với mã hiện tại: [báo cáo chạy lại](RERUN_AFTER_FIX_2026-12-22.md#added-23-dec-2026-end-to-end-study-with-the-audit-findings-fixed). Cách gọi "Zero-Oracle" dưới đây không đúng: CVE cần kiểm tra được cho công cụ biết trước. "Zero-Leakage" chỉ có nghĩa là không trùng tệp (SHA-256).

- **Profile bytecode:** `norm` (`PyNorm v5` + `Origin-Aware v5` + `PatchEvidence v5`, thuần Python 0 Docker; đối chứng trực tiếp với `Syft`, `Unshade`, `CENTRIS-Java`, `v3 Legacy`).
- **Kiểm định Zero-Leakage SHA-256:** `PASS (0 trùng khớp giữa query và reference DB)` · **Phân tách tập:** `heldout_overlap`=30, `real_new`=35, `synthetic_shade`=14

## 1. Chất lượng khôi phục SBOM & Chống ảo giác (Full-SBOM)

- **Nhận dạng gói phân phối ngoài (thuần nội tại, phân cấp 3 mức):** `38/69` (`55.1%`)
- **Thu hồi thành phần upstream bị nhúng (`/52`):** `B0_metadata` = **25**, `B1_syft` = **24**, `B2_unshade` = **27**, `B3_greedy_origin5` = **52**, `B4_centris_birthtime` = **52**, `B5_v3_legacy` = **52**, `Ours_v5_origin_aware` = **52**
- **Hiệu ứng Wrapper Shadowing cứu được (`Ours v5` vs `Greedy`):** `+0` upstream
- **Quan hệ đủ `GAV gói ngoài → GA upstream`:** `Ours v5` = **28/52** (so với `Greedy` = 28/52)
- **Phiên bản & Lớp tương đương Advisory:** Chốt 1 bản đúng = `40/52`, Có trong tập ứng viên = `52/52`, **Tương đương theo advisory = `52/52`**, Scan-ready rate = `100.0%` (kích thước tập TB = `1.308`)

## 2. Kết quả Strict End-to-End (Zero-Oracle — Hành vi thật của Scanner, KHÔNG che Silent FN)

> **Quy tắc chấm Strict Zero-Oracle:** Nếu một thành phần bị lỗi vắng mặt trong SBOM, scanner ngoài đời trả về 0 cảnh báo → tính thẳng là **FN (`Silent FN`)**, không ẩn vào `in_triage`. Cột `Spurious Comps` đếm tổng số thành phần ảo giác bơm thêm vào SBOM ngoài thành phần hợp lệ.

### Scanner: `OSV`

| Phương pháp | TP | FP | FN (Silent) | Explicit Triage | Precision | Recall | F1 | Error Rate | Zero-Oracle AURC | Spurious Comps |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `B0_metadata` | 20 | 5 | 17 (17) | 0 | 0.800 | 0.540 | 0.645 | 0.279 | 0.188 | 0 |
| `B1_syft` | 19 | 5 | 18 (18) | 0 | 0.792 | 0.513 | 0.623 | 0.291 | 0.196 | 0 |
| `B2_unshade` | 20 | 5 | 17 (17) | 0 | 0.800 | 0.540 | 0.645 | 0.279 | 0.140 | 0 |
| `B3_greedy_origin5` | 37 | 6 | 0 (0) | 0 | 0.861 | 1.000 | 0.925 | 0.076 | 0.062 | 10 |
| `B4_centris_birthtime` | 37 | 9 | 0 (0) | 0 | 0.804 | 1.000 | 0.892 | 0.114 | 0.032 | 31 |
| `B5_v3_legacy` | 37 | 6 | 0 (0) | 0 | 0.861 | 1.000 | 0.925 | 0.076 | 0.049 | 20 |
| `P1_conservative` | 37 | 6 | 0 (0) | 0 | 0.861 | 1.000 | 0.925 | 0.076 | 0.031 | 9 |
| `P2_multi_version` | 37 | 6 | 0 (0) | 0 | 0.861 | 1.000 | 0.925 | 0.076 | 0.031 | 9 |
| `P3_representative_pedigree` | 37 | 6 | 0 (0) | 0 | 0.861 | 1.000 | 0.925 | 0.076 | 0.031 | 9 |
| `P4_representative_vex` | 37 | 0 | 0 (0) | 0 | 1.000 | 1.000 | 1.000 | 0.000 | 0.000 | 9 |

**So sánh ghép đôi (Paired Intersection + McNemar Exact Test: `P4 v5` vs Baseline trên `OSV`):**

| Baseline | Ca chung | Lỗi Baseline (FP/FN) | Lỗi P4 (FP/FN) | Giảm Risk | McNemar (b/c, p-value) |
|---|---:|---:|---:|---:|---:|
| `B0_metadata` | 33 | 5 (5/0) | 0 (0/0) | +0.151 | 22/0 (p=4.768e-07) |
| `B1_syft` | 32 | 5 (5/0) | 0 (0/0) | +0.156 | 23/0 (p=2.384e-07) |
| `B2_unshade` | 33 | 5 (5/0) | 0 (0/0) | +0.151 | 22/0 (p=4.768e-07) |
| `B3_greedy_origin5` | 62 | 6 (6/0) | 0 (0/0) | +0.097 | 6/0 (p=0.03125) |
| `B4_centris_birthtime` | 65 | 9 (9/0) | 0 (0/0) | +0.139 | 9/0 (p=0.003906) |
| `B5_v3_legacy` | 65 | 6 (6/0) | 0 (0/0) | +0.092 | 6/0 (p=0.03125) |
| `P3_representative_pedigree` | 65 | 6 (6/0) | 0 (0/0) | +0.092 | 6/0 (p=0.03125) |

### Scanner: `TRIVY`

| Phương pháp | TP | FP | FN (Silent) | Explicit Triage | Precision | Recall | F1 | Error Rate | Zero-Oracle AURC | Spurious Comps |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `B0_metadata` | 20 | 5 | 17 (17) | 0 | 0.800 | 0.540 | 0.645 | 0.279 | 0.188 | 0 |
| `B1_syft` | 19 | 5 | 18 (18) | 0 | 0.792 | 0.513 | 0.623 | 0.291 | 0.196 | 0 |
| `B2_unshade` | 20 | 5 | 17 (17) | 0 | 0.800 | 0.540 | 0.645 | 0.279 | 0.140 | 0 |
| `B3_greedy_origin5` | 37 | 6 | 0 (0) | 0 | 0.861 | 1.000 | 0.925 | 0.076 | 0.062 | 10 |
| `B4_centris_birthtime` | 37 | 9 | 0 (0) | 0 | 0.804 | 1.000 | 0.892 | 0.114 | 0.032 | 31 |
| `B5_v3_legacy` | 37 | 6 | 0 (0) | 0 | 0.861 | 1.000 | 0.925 | 0.076 | 0.049 | 20 |
| `P1_conservative` | 37 | 6 | 0 (0) | 0 | 0.861 | 1.000 | 0.925 | 0.076 | 0.031 | 9 |
| `P2_multi_version` | 37 | 6 | 0 (0) | 0 | 0.861 | 1.000 | 0.925 | 0.076 | 0.031 | 9 |
| `P3_representative_pedigree` | 37 | 6 | 0 (0) | 0 | 0.861 | 1.000 | 0.925 | 0.076 | 0.031 | 9 |
| `P4_representative_vex` | 37 | 0 | 0 (0) | 0 | 1.000 | 1.000 | 1.000 | 0.000 | 0.000 | 9 |

**So sánh ghép đôi (Paired Intersection + McNemar Exact Test: `P4 v5` vs Baseline trên `TRIVY`):**

| Baseline | Ca chung | Lỗi Baseline (FP/FN) | Lỗi P4 (FP/FN) | Giảm Risk | McNemar (b/c, p-value) |
|---|---:|---:|---:|---:|---:|
| `B0_metadata` | 33 | 5 (5/0) | 0 (0/0) | +0.151 | 22/0 (p=4.768e-07) |
| `B1_syft` | 32 | 5 (5/0) | 0 (0/0) | +0.156 | 23/0 (p=2.384e-07) |
| `B2_unshade` | 33 | 5 (5/0) | 0 (0/0) | +0.151 | 22/0 (p=4.768e-07) |
| `B3_greedy_origin5` | 62 | 6 (6/0) | 0 (0/0) | +0.097 | 6/0 (p=0.03125) |
| `B4_centris_birthtime` | 65 | 9 (9/0) | 0 (0/0) | +0.139 | 9/0 (p=0.003906) |
| `B5_v3_legacy` | 65 | 6 (6/0) | 0 (0/0) | +0.092 | 6/0 (p=0.03125) |
| `P3_representative_pedigree` | 65 | 6 (6/0) | 0 (0/0) | +0.092 | 6/0 (p=0.03125) |

### Scanner: `GRYPE`

| Phương pháp | TP | FP | FN (Silent) | Explicit Triage | Precision | Recall | F1 | Error Rate | Zero-Oracle AURC | Spurious Comps |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `B0_metadata` | 20 | 5 | 17 (17) | 0 | 0.800 | 0.540 | 0.645 | 0.279 | 0.188 | 0 |
| `B1_syft` | 19 | 5 | 18 (18) | 0 | 0.792 | 0.513 | 0.623 | 0.291 | 0.196 | 0 |
| `B2_unshade` | 20 | 5 | 17 (17) | 0 | 0.800 | 0.540 | 0.645 | 0.279 | 0.140 | 0 |
| `B3_greedy_origin5` | 37 | 6 | 0 (0) | 0 | 0.861 | 1.000 | 0.925 | 0.076 | 0.062 | 10 |
| `B4_centris_birthtime` | 37 | 9 | 0 (0) | 0 | 0.804 | 1.000 | 0.892 | 0.114 | 0.032 | 31 |
| `B5_v3_legacy` | 37 | 6 | 0 (0) | 0 | 0.861 | 1.000 | 0.925 | 0.076 | 0.049 | 20 |
| `P1_conservative` | 37 | 6 | 0 (0) | 0 | 0.861 | 1.000 | 0.925 | 0.076 | 0.031 | 9 |
| `P2_multi_version` | 37 | 6 | 0 (0) | 0 | 0.861 | 1.000 | 0.925 | 0.076 | 0.031 | 9 |
| `P3_representative_pedigree` | 37 | 6 | 0 (0) | 0 | 0.861 | 1.000 | 0.925 | 0.076 | 0.031 | 9 |
| `P4_representative_vex` | 37 | 0 | 0 (0) | 0 | 1.000 | 1.000 | 1.000 | 0.000 | 0.000 | 9 |

**So sánh ghép đôi (Paired Intersection + McNemar Exact Test: `P4 v5` vs Baseline trên `GRYPE`):**

| Baseline | Ca chung | Lỗi Baseline (FP/FN) | Lỗi P4 (FP/FN) | Giảm Risk | McNemar (b/c, p-value) |
|---|---:|---:|---:|---:|---:|
| `B0_metadata` | 33 | 5 (5/0) | 0 (0/0) | +0.151 | 22/0 (p=4.768e-07) |
| `B1_syft` | 32 | 5 (5/0) | 0 (0/0) | +0.156 | 23/0 (p=2.384e-07) |
| `B2_unshade` | 33 | 5 (5/0) | 0 (0/0) | +0.151 | 22/0 (p=4.768e-07) |
| `B3_greedy_origin5` | 62 | 6 (6/0) | 0 (0/0) | +0.097 | 6/0 (p=0.03125) |
| `B4_centris_birthtime` | 65 | 9 (9/0) | 0 (0/0) | +0.139 | 9/0 (p=0.003906) |
| `B5_v3_legacy` | 65 | 6 (6/0) | 0 (0/0) | +0.092 | 6/0 (p=0.03125) |
| `P3_representative_pedigree` | 65 | 6 (6/0) | 0 (0/0) | +0.092 | 6/0 (p=0.03125) |

## 3. Phân tách trung thực theo từng tập độc lập (Disjoint Splits — Strict Zero-Oracle trên `OSV` & `GRYPE`)

Tách riêng **JAR phát hành thật mới (`real_new`)**, **JAR tự build Maven Shade (`synthetic_shade`)**, và **phần trùng tập held-out (`heldout_overlap`)**:

### Split `heldout_overlap` (30 JAR)

| Scanner / Phương pháp | TP | FP | FN (Silent) | Precision | Recall | F1 | Spurious Comps |
|---|---:|---:|---:|---:|---:|---:|---:|
| `OSV` · `B0_metadata` | 4 | 1 | 7 (7) | 0.800 | 0.364 | 0.500 | 0 |
| `OSV` · `B1_syft` | 4 | 1 | 7 (7) | 0.800 | 0.364 | 0.500 | 0 |
| `OSV` · `B3_greedy_origin5` | 11 | 1 | 0 (0) | 0.917 | 1.000 | 0.957 | 2 |
| `OSV` · `B4_centris_birthtime` | 11 | 1 | 0 (0) | 0.917 | 1.000 | 0.957 | 12 |
| `OSV` · `B5_v3_legacy` | 11 | 1 | 0 (0) | 0.917 | 1.000 | 0.957 | 8 |
| `OSV` · `P3_representative_pedigree` | 11 | 1 | 0 (0) | 0.917 | 1.000 | 0.957 | 4 |
| `OSV` · `P4_representative_vex` | 11 | 0 | 0 (0) | 1.000 | 1.000 | 1.000 | 4 |
| `GRYPE` · `B0_metadata` | 4 | 1 | 7 (7) | 0.800 | 0.364 | 0.500 | 0 |
| `GRYPE` · `B1_syft` | 4 | 1 | 7 (7) | 0.800 | 0.364 | 0.500 | 0 |
| `GRYPE` · `B3_greedy_origin5` | 11 | 1 | 0 (0) | 0.917 | 1.000 | 0.957 | 2 |
| `GRYPE` · `B4_centris_birthtime` | 11 | 1 | 0 (0) | 0.917 | 1.000 | 0.957 | 12 |
| `GRYPE` · `B5_v3_legacy` | 11 | 1 | 0 (0) | 0.917 | 1.000 | 0.957 | 8 |
| `GRYPE` · `P3_representative_pedigree` | 11 | 1 | 0 (0) | 0.917 | 1.000 | 0.957 | 4 |
| `GRYPE` · `P4_representative_vex` | 11 | 0 | 0 (0) | 1.000 | 1.000 | 1.000 | 4 |
| `TRIVY` · `B0_metadata` | 4 | 1 | 7 (7) | 0.800 | 0.364 | 0.500 | 0 |
| `TRIVY` · `B1_syft` | 4 | 1 | 7 (7) | 0.800 | 0.364 | 0.500 | 0 |
| `TRIVY` · `B3_greedy_origin5` | 11 | 1 | 0 (0) | 0.917 | 1.000 | 0.957 | 2 |
| `TRIVY` · `B4_centris_birthtime` | 11 | 1 | 0 (0) | 0.917 | 1.000 | 0.957 | 12 |
| `TRIVY` · `B5_v3_legacy` | 11 | 1 | 0 (0) | 0.917 | 1.000 | 0.957 | 8 |
| `TRIVY` · `P3_representative_pedigree` | 11 | 1 | 0 (0) | 0.917 | 1.000 | 0.957 | 4 |
| `TRIVY` · `P4_representative_vex` | 11 | 0 | 0 (0) | 1.000 | 1.000 | 1.000 | 4 |

### Split `real_new` (35 JAR)

| Scanner / Phương pháp | TP | FP | FN (Silent) | Precision | Recall | F1 | Spurious Comps |
|---|---:|---:|---:|---:|---:|---:|---:|
| `OSV` · `B0_metadata` | 9 | 2 | 10 (10) | 0.818 | 0.474 | 0.600 | 0 |
| `OSV` · `B1_syft` | 8 | 2 | 11 (11) | 0.800 | 0.421 | 0.552 | 0 |
| `OSV` · `B3_greedy_origin5` | 19 | 3 | 0 (0) | 0.864 | 1.000 | 0.927 | 7 |
| `OSV` · `B4_centris_birthtime` | 19 | 6 | 0 (0) | 0.760 | 1.000 | 0.864 | 18 |
| `OSV` · `B5_v3_legacy` | 19 | 3 | 0 (0) | 0.864 | 1.000 | 0.927 | 11 |
| `OSV` · `P3_representative_pedigree` | 19 | 3 | 0 (0) | 0.864 | 1.000 | 0.927 | 4 |
| `OSV` · `P4_representative_vex` | 19 | 0 | 0 (0) | 1.000 | 1.000 | 1.000 | 4 |
| `GRYPE` · `B0_metadata` | 9 | 2 | 10 (10) | 0.818 | 0.474 | 0.600 | 0 |
| `GRYPE` · `B1_syft` | 8 | 2 | 11 (11) | 0.800 | 0.421 | 0.552 | 0 |
| `GRYPE` · `B3_greedy_origin5` | 19 | 3 | 0 (0) | 0.864 | 1.000 | 0.927 | 7 |
| `GRYPE` · `B4_centris_birthtime` | 19 | 6 | 0 (0) | 0.760 | 1.000 | 0.864 | 18 |
| `GRYPE` · `B5_v3_legacy` | 19 | 3 | 0 (0) | 0.864 | 1.000 | 0.927 | 11 |
| `GRYPE` · `P3_representative_pedigree` | 19 | 3 | 0 (0) | 0.864 | 1.000 | 0.927 | 4 |
| `GRYPE` · `P4_representative_vex` | 19 | 0 | 0 (0) | 1.000 | 1.000 | 1.000 | 4 |
| `TRIVY` · `B0_metadata` | 9 | 2 | 10 (10) | 0.818 | 0.474 | 0.600 | 0 |
| `TRIVY` · `B1_syft` | 8 | 2 | 11 (11) | 0.800 | 0.421 | 0.552 | 0 |
| `TRIVY` · `B3_greedy_origin5` | 19 | 3 | 0 (0) | 0.864 | 1.000 | 0.927 | 7 |
| `TRIVY` · `B4_centris_birthtime` | 19 | 6 | 0 (0) | 0.760 | 1.000 | 0.864 | 18 |
| `TRIVY` · `B5_v3_legacy` | 19 | 3 | 0 (0) | 0.864 | 1.000 | 0.927 | 11 |
| `TRIVY` · `P3_representative_pedigree` | 19 | 3 | 0 (0) | 0.864 | 1.000 | 0.927 | 4 |
| `TRIVY` · `P4_representative_vex` | 19 | 0 | 0 (0) | 1.000 | 1.000 | 1.000 | 4 |

### Split `synthetic_shade` (14 JAR)

| Scanner / Phương pháp | TP | FP | FN (Silent) | Precision | Recall | F1 | Spurious Comps |
|---|---:|---:|---:|---:|---:|---:|---:|
| `OSV` · `B0_metadata` | 7 | 2 | 0 (0) | 0.778 | 1.000 | 0.875 | 0 |
| `OSV` · `B1_syft` | 7 | 2 | 0 (0) | 0.778 | 1.000 | 0.875 | 0 |
| `OSV` · `B3_greedy_origin5` | 7 | 2 | 0 (0) | 0.778 | 1.000 | 0.875 | 1 |
| `OSV` · `B4_centris_birthtime` | 7 | 2 | 0 (0) | 0.778 | 1.000 | 0.875 | 1 |
| `OSV` · `B5_v3_legacy` | 7 | 2 | 0 (0) | 0.778 | 1.000 | 0.875 | 1 |
| `OSV` · `P3_representative_pedigree` | 7 | 2 | 0 (0) | 0.778 | 1.000 | 0.875 | 1 |
| `OSV` · `P4_representative_vex` | 7 | 0 | 0 (0) | 1.000 | 1.000 | 1.000 | 1 |
| `GRYPE` · `B0_metadata` | 7 | 2 | 0 (0) | 0.778 | 1.000 | 0.875 | 0 |
| `GRYPE` · `B1_syft` | 7 | 2 | 0 (0) | 0.778 | 1.000 | 0.875 | 0 |
| `GRYPE` · `B3_greedy_origin5` | 7 | 2 | 0 (0) | 0.778 | 1.000 | 0.875 | 1 |
| `GRYPE` · `B4_centris_birthtime` | 7 | 2 | 0 (0) | 0.778 | 1.000 | 0.875 | 1 |
| `GRYPE` · `B5_v3_legacy` | 7 | 2 | 0 (0) | 0.778 | 1.000 | 0.875 | 1 |
| `GRYPE` · `P3_representative_pedigree` | 7 | 2 | 0 (0) | 0.778 | 1.000 | 0.875 | 1 |
| `GRYPE` · `P4_representative_vex` | 7 | 0 | 0 (0) | 1.000 | 1.000 | 1.000 | 1 |
| `TRIVY` · `B0_metadata` | 7 | 2 | 0 (0) | 0.778 | 1.000 | 0.875 | 0 |
| `TRIVY` · `B1_syft` | 7 | 2 | 0 (0) | 0.778 | 1.000 | 0.875 | 0 |
| `TRIVY` · `B3_greedy_origin5` | 7 | 2 | 0 (0) | 0.778 | 1.000 | 0.875 | 1 |
| `TRIVY` · `B4_centris_birthtime` | 7 | 2 | 0 (0) | 0.778 | 1.000 | 0.875 | 1 |
| `TRIVY` · `B5_v3_legacy` | 7 | 2 | 0 (0) | 0.778 | 1.000 | 0.875 | 1 |
| `TRIVY` · `P3_representative_pedigree` | 7 | 2 | 0 (0) | 0.778 | 1.000 | 0.875 | 1 |
| `TRIVY` · `P4_representative_vex` | 7 | 0 | 0 (0) | 1.000 | 1.000 | 1.000 | 1 |

## 4. Scanner Consumption Gap (`P3: pedigree` vs `P4: VEX companion`)

| Scanner | FP với P3 (`pedigree` không VEX) | FP với P4 (`+ VEX`) | FP giảm nhờ VEX | FN (P3 → P4) |
|---|---:|---:|---:|---:|
| `OSV` | 6 | 0 | +6 | 0 → 0 |
| `TRIVY` | 6 | 0 | +6 | 0 → 0 |
| `GRYPE` | 6 | 0 | +6 | 0 → 0 |

## 6. Chi phí thời gian xử lý (ms / JAR, không tính thời gian chạy scanner ngoài)

| Phương pháp | Trung bình (ms) | p95 (ms) |
|---|---:|---:|
| `B0_metadata` | 91.16 | 531.29 |
| `B1_syft` | 1.71 | 4.74 |
| `B2_unshade` | 92.71 | 539.24 |
| `B3_greedy_origin5` | 115.15 | 663.93 |
| `B4_centris_birthtime` | 111.57 | 634.76 |
| `B5_v3_legacy` | 130.42 | 727.98 |
| `P1_conservative` | 129.03 | 694.46 |
| `P2_multi_version` | 129.03 | 694.46 |
| `P3_representative_pedigree` | 372.06 | 1980.18 |
| `P4_representative_vex` | 372.06 | 1980.18 |
