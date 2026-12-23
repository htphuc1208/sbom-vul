# Đánh giá End-to-End Chuẩn v5 (`FROZEN BLIND TEST`, Zero-Oracle, Zero-Leakage) — Tập `blind_v5` (17 JAR)

> **Số cũ (bản v5.1).** Kết quả với mã hiện tại: [báo cáo chạy lại](RERUN_AFTER_FIX_2026-12-22.md#added-23-dec-2026-end-to-end-study-with-the-audit-findings-fixed). Cách gọi "Zero-Oracle" dưới đây không đúng: CVE cần kiểm tra được cho công cụ biết trước. "Zero-Leakage" chỉ có nghĩa là không trùng tệp (SHA-256).

- **Profile bytecode:** `norm` (`PyNorm v5` + `Origin-Aware v5` + `PatchEvidence v5`, thuần Python 0 Docker; đối chứng trực tiếp với `Syft`, `Unshade`, `CENTRIS-Java`, `v3 Legacy`).
- **Kiểm định Zero-Leakage SHA-256:** `PASS (0 trùng khớp giữa query và reference DB)` · **Phân tách tập:** `blind_a_debian`=4, `blind_b_control`=4, `blind_b_maven_shaded`=9

## 1. Chất lượng khôi phục SBOM & Chống ảo giác (Full-SBOM)

- **Nhận dạng gói phân phối ngoài (thuần nội tại, phân cấp 3 mức):** `6/13` (`46.2%`)
- **Thu hồi thành phần upstream bị nhúng (`/9`):** `B0_metadata` = **0**, `B1_syft` = **0**, `B2_unshade` = **2**, `B3_greedy_origin5` = **9**, `B4_centris_birthtime` = **9**, `B5_v3_legacy` = **9**, `Ours_v5_origin_aware` = **9**
- **Hiệu ứng Wrapper Shadowing cứu được (`Ours v5` vs `Greedy`):** `+0` upstream
- **Quan hệ đủ `GAV gói ngoài → GA upstream`:** `Ours v5` = **2/9** (so với `Greedy` = 2/9)
- **Phiên bản & Lớp tương đương Advisory:** Chốt 1 bản đúng = `6/9`, Có trong tập ứng viên = `7/9`, **Tương đương theo advisory = `7/9`**, Scan-ready rate = `77.8%` (kích thước tập TB = `1.111`)

## 2. Kết quả Strict End-to-End (Zero-Oracle — Hành vi thật của Scanner, KHÔNG che Silent FN)

> **Quy tắc chấm Strict Zero-Oracle:** Nếu một thành phần bị lỗi vắng mặt trong SBOM, scanner ngoài đời trả về 0 cảnh báo → tính thẳng là **FN (`Silent FN`)**, không ẩn vào `in_triage`. Cột `Spurious Comps` đếm tổng số thành phần ảo giác bơm thêm vào SBOM ngoài thành phần hợp lệ.

### Scanner: `OSV`

| Phương pháp | TP | FP | FN (Silent) | Explicit Triage | Precision | Recall | F1 | Error Rate | Zero-Oracle AURC | Spurious Comps |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `B0_metadata` | 2 | 2 | 8 (8) | 0 | 0.500 | 0.200 | 0.286 | 0.588 | 0.534 | 0 |
| `B1_syft` | 2 | 2 | 8 (8) | 0 | 0.500 | 0.200 | 0.286 | 0.588 | 0.534 | 0 |
| `B2_unshade` | 3 | 2 | 7 (7) | 0 | 0.600 | 0.300 | 0.400 | 0.529 | 0.318 | 0 |
| `B3_greedy_origin5` | 10 | 2 | 0 (0) | 0 | 0.833 | 1.000 | 0.909 | 0.118 | 0.052 | 7 |
| `B4_centris_birthtime` | 10 | 2 | 0 (0) | 0 | 0.833 | 1.000 | 0.909 | 0.118 | 0.047 | 7 |
| `B5_v3_legacy` | 10 | 2 | 0 (0) | 0 | 0.833 | 1.000 | 0.909 | 0.118 | 0.052 | 8 |
| `P1_conservative` | 10 | 2 | 0 (0) | 0 | 0.833 | 1.000 | 0.909 | 0.118 | 0.047 | 7 |
| `P2_multi_version` | 10 | 2 | 0 (0) | 0 | 0.833 | 1.000 | 0.909 | 0.118 | 0.047 | 7 |
| `P3_representative_pedigree` | 10 | 2 | 0 (0) | 0 | 0.833 | 1.000 | 0.909 | 0.118 | 0.047 | 7 |
| `P4_representative_vex` | 10 | 1 | 0 (0) | 0 | 0.909 | 1.000 | 0.952 | 0.059 | 0.079 | 7 |

**So sánh ghép đôi (Paired Intersection + McNemar Exact Test: `P4 v5` vs Baseline trên `OSV`):**

| Baseline | Ca chung | Lỗi Baseline (FP/FN) | Lỗi P4 (FP/FN) | Giảm Risk | McNemar (b/c, p-value) |
|---|---:|---:|---:|---:|---:|
| `B0_metadata` | 4 | 2 (2/0) | 1 (1/0) | +0.250 | 9/0 (p=0.003906) |
| `B1_syft` | 4 | 2 (2/0) | 1 (1/0) | +0.250 | 9/0 (p=0.003906) |
| `B2_unshade` | 6 | 2 (2/0) | 1 (1/0) | +0.167 | 8/0 (p=0.007813) |
| `B3_greedy_origin5` | 13 | 2 (2/0) | 1 (1/0) | +0.077 | 1/0 (p=1.0) |
| `B4_centris_birthtime` | 13 | 2 (2/0) | 1 (1/0) | +0.077 | 1/0 (p=1.0) |
| `B5_v3_legacy` | 13 | 2 (2/0) | 1 (1/0) | +0.077 | 1/0 (p=1.0) |
| `P3_representative_pedigree` | 13 | 2 (2/0) | 1 (1/0) | +0.077 | 1/0 (p=1.0) |

### Scanner: `TRIVY`

| Phương pháp | TP | FP | FN (Silent) | Explicit Triage | Precision | Recall | F1 | Error Rate | Zero-Oracle AURC | Spurious Comps |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `B0_metadata` | 2 | 2 | 8 (8) | 0 | 0.500 | 0.200 | 0.286 | 0.588 | 0.534 | 0 |
| `B1_syft` | 2 | 2 | 8 (8) | 0 | 0.500 | 0.200 | 0.286 | 0.588 | 0.534 | 0 |
| `B2_unshade` | 3 | 2 | 7 (7) | 0 | 0.600 | 0.300 | 0.400 | 0.529 | 0.318 | 0 |
| `B3_greedy_origin5` | 10 | 2 | 0 (0) | 0 | 0.833 | 1.000 | 0.909 | 0.118 | 0.052 | 7 |
| `B4_centris_birthtime` | 10 | 2 | 0 (0) | 0 | 0.833 | 1.000 | 0.909 | 0.118 | 0.047 | 7 |
| `B5_v3_legacy` | 10 | 2 | 0 (0) | 0 | 0.833 | 1.000 | 0.909 | 0.118 | 0.052 | 8 |
| `P1_conservative` | 10 | 2 | 0 (0) | 0 | 0.833 | 1.000 | 0.909 | 0.118 | 0.047 | 7 |
| `P2_multi_version` | 10 | 2 | 0 (0) | 0 | 0.833 | 1.000 | 0.909 | 0.118 | 0.047 | 7 |
| `P3_representative_pedigree` | 10 | 2 | 0 (0) | 0 | 0.833 | 1.000 | 0.909 | 0.118 | 0.047 | 7 |
| `P4_representative_vex` | 10 | 1 | 0 (0) | 0 | 0.909 | 1.000 | 0.952 | 0.059 | 0.079 | 7 |

**So sánh ghép đôi (Paired Intersection + McNemar Exact Test: `P4 v5` vs Baseline trên `TRIVY`):**

| Baseline | Ca chung | Lỗi Baseline (FP/FN) | Lỗi P4 (FP/FN) | Giảm Risk | McNemar (b/c, p-value) |
|---|---:|---:|---:|---:|---:|
| `B0_metadata` | 4 | 2 (2/0) | 1 (1/0) | +0.250 | 9/0 (p=0.003906) |
| `B1_syft` | 4 | 2 (2/0) | 1 (1/0) | +0.250 | 9/0 (p=0.003906) |
| `B2_unshade` | 6 | 2 (2/0) | 1 (1/0) | +0.167 | 8/0 (p=0.007813) |
| `B3_greedy_origin5` | 13 | 2 (2/0) | 1 (1/0) | +0.077 | 1/0 (p=1.0) |
| `B4_centris_birthtime` | 13 | 2 (2/0) | 1 (1/0) | +0.077 | 1/0 (p=1.0) |
| `B5_v3_legacy` | 13 | 2 (2/0) | 1 (1/0) | +0.077 | 1/0 (p=1.0) |
| `P3_representative_pedigree` | 13 | 2 (2/0) | 1 (1/0) | +0.077 | 1/0 (p=1.0) |

### Scanner: `GRYPE`

| Phương pháp | TP | FP | FN (Silent) | Explicit Triage | Precision | Recall | F1 | Error Rate | Zero-Oracle AURC | Spurious Comps |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `B0_metadata` | 2 | 2 | 8 (8) | 0 | 0.500 | 0.200 | 0.286 | 0.588 | 0.534 | 0 |
| `B1_syft` | 2 | 2 | 8 (8) | 0 | 0.500 | 0.200 | 0.286 | 0.588 | 0.534 | 0 |
| `B2_unshade` | 3 | 2 | 7 (7) | 0 | 0.600 | 0.300 | 0.400 | 0.529 | 0.318 | 0 |
| `B3_greedy_origin5` | 10 | 2 | 0 (0) | 0 | 0.833 | 1.000 | 0.909 | 0.118 | 0.052 | 7 |
| `B4_centris_birthtime` | 10 | 2 | 0 (0) | 0 | 0.833 | 1.000 | 0.909 | 0.118 | 0.047 | 7 |
| `B5_v3_legacy` | 10 | 2 | 0 (0) | 0 | 0.833 | 1.000 | 0.909 | 0.118 | 0.052 | 8 |
| `P1_conservative` | 10 | 2 | 0 (0) | 0 | 0.833 | 1.000 | 0.909 | 0.118 | 0.047 | 7 |
| `P2_multi_version` | 10 | 2 | 0 (0) | 0 | 0.833 | 1.000 | 0.909 | 0.118 | 0.047 | 7 |
| `P3_representative_pedigree` | 10 | 2 | 0 (0) | 0 | 0.833 | 1.000 | 0.909 | 0.118 | 0.047 | 7 |
| `P4_representative_vex` | 10 | 1 | 0 (0) | 0 | 0.909 | 1.000 | 0.952 | 0.059 | 0.079 | 7 |

**So sánh ghép đôi (Paired Intersection + McNemar Exact Test: `P4 v5` vs Baseline trên `GRYPE`):**

| Baseline | Ca chung | Lỗi Baseline (FP/FN) | Lỗi P4 (FP/FN) | Giảm Risk | McNemar (b/c, p-value) |
|---|---:|---:|---:|---:|---:|
| `B0_metadata` | 4 | 2 (2/0) | 1 (1/0) | +0.250 | 9/0 (p=0.003906) |
| `B1_syft` | 4 | 2 (2/0) | 1 (1/0) | +0.250 | 9/0 (p=0.003906) |
| `B2_unshade` | 6 | 2 (2/0) | 1 (1/0) | +0.167 | 8/0 (p=0.007813) |
| `B3_greedy_origin5` | 13 | 2 (2/0) | 1 (1/0) | +0.077 | 1/0 (p=1.0) |
| `B4_centris_birthtime` | 13 | 2 (2/0) | 1 (1/0) | +0.077 | 1/0 (p=1.0) |
| `B5_v3_legacy` | 13 | 2 (2/0) | 1 (1/0) | +0.077 | 1/0 (p=1.0) |
| `P3_representative_pedigree` | 13 | 2 (2/0) | 1 (1/0) | +0.077 | 1/0 (p=1.0) |

## 3. Phân tách trung thực theo từng tập độc lập (Disjoint Splits — Strict Zero-Oracle trên `OSV` & `GRYPE`)

Tách riêng **JAR phát hành thật mới (`real_new`)**, **JAR tự build Maven Shade (`synthetic_shade`)**, và **phần trùng tập held-out (`heldout_overlap`)**:

### Split `blind_a_debian` (4 JAR)

| Scanner / Phương pháp | TP | FP | FN (Silent) | Precision | Recall | F1 | Spurious Comps |
|---|---:|---:|---:|---:|---:|---:|---:|
| `OSV` · `B0_metadata` | 2 | 2 | 0 (0) | 0.500 | 1.000 | 0.667 | 0 |
| `OSV` · `B1_syft` | 2 | 2 | 0 (0) | 0.500 | 1.000 | 0.667 | 0 |
| `OSV` · `B3_greedy_origin5` | 2 | 2 | 0 (0) | 0.500 | 1.000 | 0.667 | 0 |
| `OSV` · `B4_centris_birthtime` | 2 | 2 | 0 (0) | 0.500 | 1.000 | 0.667 | 0 |
| `OSV` · `B5_v3_legacy` | 2 | 2 | 0 (0) | 0.500 | 1.000 | 0.667 | 0 |
| `OSV` · `P3_representative_pedigree` | 2 | 2 | 0 (0) | 0.500 | 1.000 | 0.667 | 0 |
| `OSV` · `P4_representative_vex` | 2 | 1 | 0 (0) | 0.667 | 1.000 | 0.800 | 0 |
| `GRYPE` · `B0_metadata` | 2 | 2 | 0 (0) | 0.500 | 1.000 | 0.667 | 0 |
| `GRYPE` · `B1_syft` | 2 | 2 | 0 (0) | 0.500 | 1.000 | 0.667 | 0 |
| `GRYPE` · `B3_greedy_origin5` | 2 | 2 | 0 (0) | 0.500 | 1.000 | 0.667 | 0 |
| `GRYPE` · `B4_centris_birthtime` | 2 | 2 | 0 (0) | 0.500 | 1.000 | 0.667 | 0 |
| `GRYPE` · `B5_v3_legacy` | 2 | 2 | 0 (0) | 0.500 | 1.000 | 0.667 | 0 |
| `GRYPE` · `P3_representative_pedigree` | 2 | 2 | 0 (0) | 0.500 | 1.000 | 0.667 | 0 |
| `GRYPE` · `P4_representative_vex` | 2 | 1 | 0 (0) | 0.667 | 1.000 | 0.800 | 0 |
| `TRIVY` · `B0_metadata` | 2 | 2 | 0 (0) | 0.500 | 1.000 | 0.667 | 0 |
| `TRIVY` · `B1_syft` | 2 | 2 | 0 (0) | 0.500 | 1.000 | 0.667 | 0 |
| `TRIVY` · `B3_greedy_origin5` | 2 | 2 | 0 (0) | 0.500 | 1.000 | 0.667 | 0 |
| `TRIVY` · `B4_centris_birthtime` | 2 | 2 | 0 (0) | 0.500 | 1.000 | 0.667 | 0 |
| `TRIVY` · `B5_v3_legacy` | 2 | 2 | 0 (0) | 0.500 | 1.000 | 0.667 | 0 |
| `TRIVY` · `P3_representative_pedigree` | 2 | 2 | 0 (0) | 0.500 | 1.000 | 0.667 | 0 |
| `TRIVY` · `P4_representative_vex` | 2 | 1 | 0 (0) | 0.667 | 1.000 | 0.800 | 0 |

### Split `blind_b_control` (4 JAR)

| Scanner / Phương pháp | TP | FP | FN (Silent) | Precision | Recall | F1 | Spurious Comps |
|---|---:|---:|---:|---:|---:|---:|---:|
| `OSV` · `B0_metadata` | 0 | 0 | 0 (0) | — | — | — | 0 |
| `OSV` · `B1_syft` | 0 | 0 | 0 (0) | — | — | — | 0 |
| `OSV` · `B3_greedy_origin5` | 0 | 0 | 0 (0) | — | — | — | 0 |
| `OSV` · `B4_centris_birthtime` | 0 | 0 | 0 (0) | — | — | — | 0 |
| `OSV` · `B5_v3_legacy` | 0 | 0 | 0 (0) | — | — | — | 0 |
| `OSV` · `P3_representative_pedigree` | 0 | 0 | 0 (0) | — | — | — | 0 |
| `OSV` · `P4_representative_vex` | 0 | 0 | 0 (0) | — | — | — | 0 |
| `GRYPE` · `B0_metadata` | 0 | 0 | 0 (0) | — | — | — | 0 |
| `GRYPE` · `B1_syft` | 0 | 0 | 0 (0) | — | — | — | 0 |
| `GRYPE` · `B3_greedy_origin5` | 0 | 0 | 0 (0) | — | — | — | 0 |
| `GRYPE` · `B4_centris_birthtime` | 0 | 0 | 0 (0) | — | — | — | 0 |
| `GRYPE` · `B5_v3_legacy` | 0 | 0 | 0 (0) | — | — | — | 0 |
| `GRYPE` · `P3_representative_pedigree` | 0 | 0 | 0 (0) | — | — | — | 0 |
| `GRYPE` · `P4_representative_vex` | 0 | 0 | 0 (0) | — | — | — | 0 |
| `TRIVY` · `B0_metadata` | 0 | 0 | 0 (0) | — | — | — | 0 |
| `TRIVY` · `B1_syft` | 0 | 0 | 0 (0) | — | — | — | 0 |
| `TRIVY` · `B3_greedy_origin5` | 0 | 0 | 0 (0) | — | — | — | 0 |
| `TRIVY` · `B4_centris_birthtime` | 0 | 0 | 0 (0) | — | — | — | 0 |
| `TRIVY` · `B5_v3_legacy` | 0 | 0 | 0 (0) | — | — | — | 0 |
| `TRIVY` · `P3_representative_pedigree` | 0 | 0 | 0 (0) | — | — | — | 0 |
| `TRIVY` · `P4_representative_vex` | 0 | 0 | 0 (0) | — | — | — | 0 |

### Split `blind_b_maven_shaded` (9 JAR)

| Scanner / Phương pháp | TP | FP | FN (Silent) | Precision | Recall | F1 | Spurious Comps |
|---|---:|---:|---:|---:|---:|---:|---:|
| `OSV` · `B0_metadata` | 0 | 0 | 8 (8) | — | 0.000 | 0.000 | 0 |
| `OSV` · `B1_syft` | 0 | 0 | 8 (8) | — | 0.000 | 0.000 | 0 |
| `OSV` · `B3_greedy_origin5` | 8 | 0 | 0 (0) | 1.000 | 1.000 | 1.000 | 7 |
| `OSV` · `B4_centris_birthtime` | 8 | 0 | 0 (0) | 1.000 | 1.000 | 1.000 | 7 |
| `OSV` · `B5_v3_legacy` | 8 | 0 | 0 (0) | 1.000 | 1.000 | 1.000 | 8 |
| `OSV` · `P3_representative_pedigree` | 8 | 0 | 0 (0) | 1.000 | 1.000 | 1.000 | 7 |
| `OSV` · `P4_representative_vex` | 8 | 0 | 0 (0) | 1.000 | 1.000 | 1.000 | 7 |
| `GRYPE` · `B0_metadata` | 0 | 0 | 8 (8) | — | 0.000 | 0.000 | 0 |
| `GRYPE` · `B1_syft` | 0 | 0 | 8 (8) | — | 0.000 | 0.000 | 0 |
| `GRYPE` · `B3_greedy_origin5` | 8 | 0 | 0 (0) | 1.000 | 1.000 | 1.000 | 7 |
| `GRYPE` · `B4_centris_birthtime` | 8 | 0 | 0 (0) | 1.000 | 1.000 | 1.000 | 7 |
| `GRYPE` · `B5_v3_legacy` | 8 | 0 | 0 (0) | 1.000 | 1.000 | 1.000 | 8 |
| `GRYPE` · `P3_representative_pedigree` | 8 | 0 | 0 (0) | 1.000 | 1.000 | 1.000 | 7 |
| `GRYPE` · `P4_representative_vex` | 8 | 0 | 0 (0) | 1.000 | 1.000 | 1.000 | 7 |
| `TRIVY` · `B0_metadata` | 0 | 0 | 8 (8) | — | 0.000 | 0.000 | 0 |
| `TRIVY` · `B1_syft` | 0 | 0 | 8 (8) | — | 0.000 | 0.000 | 0 |
| `TRIVY` · `B3_greedy_origin5` | 8 | 0 | 0 (0) | 1.000 | 1.000 | 1.000 | 7 |
| `TRIVY` · `B4_centris_birthtime` | 8 | 0 | 0 (0) | 1.000 | 1.000 | 1.000 | 7 |
| `TRIVY` · `B5_v3_legacy` | 8 | 0 | 0 (0) | 1.000 | 1.000 | 1.000 | 8 |
| `TRIVY` · `P3_representative_pedigree` | 8 | 0 | 0 (0) | 1.000 | 1.000 | 1.000 | 7 |
| `TRIVY` · `P4_representative_vex` | 8 | 0 | 0 (0) | 1.000 | 1.000 | 1.000 | 7 |

## 4. Scanner Consumption Gap (`P3: pedigree` vs `P4: VEX companion`)

| Scanner | FP với P3 (`pedigree` không VEX) | FP với P4 (`+ VEX`) | FP giảm nhờ VEX | FN (P3 → P4) |
|---|---:|---:|---:|---:|
| `OSV` | 2 | 1 | +1 | 0 → 0 |
| `TRIVY` | 2 | 1 | +1 | 0 → 0 |
| `GRYPE` | 2 | 1 | +1 | 0 → 0 |

## 6. Chi phí thời gian xử lý (ms / JAR, không tính thời gian chạy scanner ngoài)

| Phương pháp | Trung bình (ms) | p95 (ms) |
|---|---:|---:|
| `B0_metadata` | 28.36 | 56.26 |
| `B1_syft` | 1.35 | 2.14 |
| `B2_unshade` | 29.04 | 57.37 |
| `B3_greedy_origin5` | 831.19 | 1405.97 |
| `B4_centris_birthtime` | 830.88 | 1404.26 |
| `B5_v3_legacy` | 833.38 | 1407.1 |
| `P1_conservative` | 833.39 | 1406.16 |
| `P2_multi_version` | 833.39 | 1406.16 |
| `P3_representative_pedigree` | 847.64 | 1435.15 |
| `P4_representative_vex` | 847.64 | 1435.15 |
