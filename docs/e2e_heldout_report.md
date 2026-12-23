# Đánh giá End-to-End Chuẩn v5 (`DEV / LEGACY BENCHMARK`, Zero-Oracle, Zero-Leakage) — Tập `heldout` (30 JAR)

> **Số cũ (bản v5.1).** Kết quả với mã hiện tại: [báo cáo chạy lại](RERUN_AFTER_FIX_2026-12-22.md#added-23-dec-2026-end-to-end-study-with-the-audit-findings-fixed). Cách gọi "Zero-Oracle" dưới đây không đúng: CVE cần kiểm tra được cho công cụ biết trước. "Zero-Leakage" chỉ có nghĩa là không trùng tệp (SHA-256).

- **Profile bytecode:** `norm` (`PyNorm v5` + `Origin-Aware v5` + `PatchEvidence v5`, thuần Python 0 Docker; đối chứng trực tiếp với `Syft`, `Unshade`, `CENTRIS-Java`, `v3 Legacy`).
- **Kiểm định Zero-Leakage SHA-256:** `PASS (0 trùng khớp giữa query và reference DB)` · **Phân tách tập:** `heldout`=30

## 1. Chất lượng khôi phục SBOM & Chống ảo giác (Full-SBOM)

- **Nhận dạng gói phân phối ngoài (thuần nội tại, phân cấp 3 mức):** `12/28` (`42.9%`)
- **Thu hồi thành phần upstream bị nhúng (`/20`):** `B0_metadata` = **5**, `B1_syft` = **5**, `B2_unshade` = **5**, `B3_greedy_origin5` = **12**, `B4_centris_birthtime` = **20**, `B5_v3_legacy` = **20**, `Ours_v5_origin_aware` = **20**
- **Hiệu ứng Wrapper Shadowing cứu được (`Ours v5` vs `Greedy`):** `+8` upstream
- **Quan hệ đủ `GAV gói ngoài → GA upstream`:** `Ours v5` = **8/20** (so với `Greedy` = 8/20)
- **Phiên bản & Lớp tương đương Advisory:** Chốt 1 bản đúng = `15/20`, Có trong tập ứng viên = `20/20`, **Tương đương theo advisory = `20/20`**, Scan-ready rate = `100.0%` (kích thước tập TB = `1.35`)

## 2. Kết quả Strict End-to-End (Zero-Oracle — Hành vi thật của Scanner, KHÔNG che Silent FN)

> **Quy tắc chấm Strict Zero-Oracle:** Nếu một thành phần bị lỗi vắng mặt trong SBOM, scanner ngoài đời trả về 0 cảnh báo → tính thẳng là **FN (`Silent FN`)**, không ẩn vào `in_triage`. Cột `Spurious Comps` đếm tổng số thành phần ảo giác bơm thêm vào SBOM ngoài thành phần hợp lệ.

### Scanner: `OSV`

| Phương pháp | TP | FP | FN (Silent) | Explicit Triage | Precision | Recall | F1 | Error Rate | Zero-Oracle AURC | Spurious Comps |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `B0_metadata` | 4 | 1 | 7 (7) | 0 | 0.800 | 0.364 | 0.500 | 0.267 | 0.190 | 0 |
| `B1_syft` | 4 | 1 | 7 (7) | 0 | 0.800 | 0.364 | 0.500 | 0.267 | 0.190 | 0 |
| `B2_unshade` | 5 | 1 | 6 (6) | 0 | 0.833 | 0.455 | 0.588 | 0.233 | 0.140 | 0 |
| `B3_greedy_origin5` | 9 | 1 | 2 (2) | 0 | 0.900 | 0.818 | 0.857 | 0.100 | 0.117 | 2 |
| `B4_centris_birthtime` | 11 | 2 | 0 (0) | 0 | 0.846 | 1.000 | 0.917 | 0.067 | 0.043 | 15 |
| `B5_v3_legacy` | 11 | 1 | 0 (0) | 0 | 0.917 | 1.000 | 0.957 | 0.033 | 0.024 | 4 |
| `P1_conservative` | 11 | 1 | 0 (0) | 0 | 0.917 | 1.000 | 0.957 | 0.033 | 0.027 | 0 |
| `P2_multi_version` | 11 | 1 | 0 (0) | 0 | 0.917 | 1.000 | 0.957 | 0.033 | 0.027 | 0 |
| `P3_representative_pedigree` | 11 | 1 | 0 (0) | 0 | 0.917 | 1.000 | 0.957 | 0.033 | 0.027 | 0 |
| `P4_representative_vex` | 11 | 0 | 0 (0) | 0 | 1.000 | 1.000 | 1.000 | 0.000 | 0.000 | 0 |

**So sánh ghép đôi (Paired Intersection + McNemar Exact Test: `P4 v5` vs Baseline trên `OSV`):**

| Baseline | Ca chung | Lỗi Baseline (FP/FN) | Lỗi P4 (FP/FN) | Giảm Risk | McNemar (b/c, p-value) |
|---|---:|---:|---:|---:|---:|
| `B0_metadata` | 7 | 1 (1/0) | 0 (0/0) | +0.143 | 8/0 (p=0.007813) |
| `B1_syft` | 7 | 1 (1/0) | 0 (0/0) | +0.143 | 8/0 (p=0.007813) |
| `B2_unshade` | 8 | 1 (1/0) | 0 (0/0) | +0.125 | 7/0 (p=0.015625) |
| `B3_greedy_origin5` | 16 | 1 (1/0) | 0 (0/0) | +0.062 | 3/0 (p=0.25) |
| `B4_centris_birthtime` | 22 | 1 (1/0) | 0 (0/0) | +0.045 | 2/0 (p=0.5) |
| `B5_v3_legacy` | 22 | 1 (1/0) | 0 (0/0) | +0.045 | 1/0 (p=1.0) |
| `P3_representative_pedigree` | 22 | 1 (1/0) | 0 (0/0) | +0.045 | 1/0 (p=1.0) |

### Scanner: `TRIVY`

| Phương pháp | TP | FP | FN (Silent) | Explicit Triage | Precision | Recall | F1 | Error Rate | Zero-Oracle AURC | Spurious Comps |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `B0_metadata` | 4 | 1 | 7 (7) | 0 | 0.800 | 0.364 | 0.500 | 0.267 | 0.190 | 0 |
| `B1_syft` | 4 | 1 | 7 (7) | 0 | 0.800 | 0.364 | 0.500 | 0.267 | 0.190 | 0 |
| `B2_unshade` | 5 | 1 | 6 (6) | 0 | 0.833 | 0.455 | 0.588 | 0.233 | 0.140 | 0 |
| `B3_greedy_origin5` | 9 | 1 | 2 (2) | 0 | 0.900 | 0.818 | 0.857 | 0.100 | 0.117 | 2 |
| `B4_centris_birthtime` | 11 | 2 | 0 (0) | 0 | 0.846 | 1.000 | 0.917 | 0.067 | 0.043 | 15 |
| `B5_v3_legacy` | 11 | 1 | 0 (0) | 0 | 0.917 | 1.000 | 0.957 | 0.033 | 0.024 | 4 |
| `P1_conservative` | 11 | 1 | 0 (0) | 0 | 0.917 | 1.000 | 0.957 | 0.033 | 0.027 | 0 |
| `P2_multi_version` | 11 | 1 | 0 (0) | 0 | 0.917 | 1.000 | 0.957 | 0.033 | 0.027 | 0 |
| `P3_representative_pedigree` | 11 | 1 | 0 (0) | 0 | 0.917 | 1.000 | 0.957 | 0.033 | 0.027 | 0 |
| `P4_representative_vex` | 11 | 0 | 0 (0) | 0 | 1.000 | 1.000 | 1.000 | 0.000 | 0.000 | 0 |

**So sánh ghép đôi (Paired Intersection + McNemar Exact Test: `P4 v5` vs Baseline trên `TRIVY`):**

| Baseline | Ca chung | Lỗi Baseline (FP/FN) | Lỗi P4 (FP/FN) | Giảm Risk | McNemar (b/c, p-value) |
|---|---:|---:|---:|---:|---:|
| `B0_metadata` | 7 | 1 (1/0) | 0 (0/0) | +0.143 | 8/0 (p=0.007813) |
| `B1_syft` | 7 | 1 (1/0) | 0 (0/0) | +0.143 | 8/0 (p=0.007813) |
| `B2_unshade` | 8 | 1 (1/0) | 0 (0/0) | +0.125 | 7/0 (p=0.015625) |
| `B3_greedy_origin5` | 16 | 1 (1/0) | 0 (0/0) | +0.062 | 3/0 (p=0.25) |
| `B4_centris_birthtime` | 22 | 1 (1/0) | 0 (0/0) | +0.045 | 2/0 (p=0.5) |
| `B5_v3_legacy` | 22 | 1 (1/0) | 0 (0/0) | +0.045 | 1/0 (p=1.0) |
| `P3_representative_pedigree` | 22 | 1 (1/0) | 0 (0/0) | +0.045 | 1/0 (p=1.0) |

### Scanner: `GRYPE`

| Phương pháp | TP | FP | FN (Silent) | Explicit Triage | Precision | Recall | F1 | Error Rate | Zero-Oracle AURC | Spurious Comps |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `B0_metadata` | 4 | 1 | 7 (7) | 0 | 0.800 | 0.364 | 0.500 | 0.267 | 0.190 | 0 |
| `B1_syft` | 4 | 1 | 7 (7) | 0 | 0.800 | 0.364 | 0.500 | 0.267 | 0.190 | 0 |
| `B2_unshade` | 5 | 1 | 6 (6) | 0 | 0.833 | 0.455 | 0.588 | 0.233 | 0.140 | 0 |
| `B3_greedy_origin5` | 9 | 1 | 2 (2) | 0 | 0.900 | 0.818 | 0.857 | 0.100 | 0.117 | 2 |
| `B4_centris_birthtime` | 11 | 2 | 0 (0) | 0 | 0.846 | 1.000 | 0.917 | 0.067 | 0.043 | 15 |
| `B5_v3_legacy` | 11 | 1 | 0 (0) | 0 | 0.917 | 1.000 | 0.957 | 0.033 | 0.024 | 4 |
| `P1_conservative` | 11 | 1 | 0 (0) | 0 | 0.917 | 1.000 | 0.957 | 0.033 | 0.027 | 0 |
| `P2_multi_version` | 11 | 1 | 0 (0) | 0 | 0.917 | 1.000 | 0.957 | 0.033 | 0.027 | 0 |
| `P3_representative_pedigree` | 11 | 1 | 0 (0) | 0 | 0.917 | 1.000 | 0.957 | 0.033 | 0.027 | 0 |
| `P4_representative_vex` | 11 | 0 | 0 (0) | 0 | 1.000 | 1.000 | 1.000 | 0.000 | 0.000 | 0 |

**So sánh ghép đôi (Paired Intersection + McNemar Exact Test: `P4 v5` vs Baseline trên `GRYPE`):**

| Baseline | Ca chung | Lỗi Baseline (FP/FN) | Lỗi P4 (FP/FN) | Giảm Risk | McNemar (b/c, p-value) |
|---|---:|---:|---:|---:|---:|
| `B0_metadata` | 7 | 1 (1/0) | 0 (0/0) | +0.143 | 8/0 (p=0.007813) |
| `B1_syft` | 7 | 1 (1/0) | 0 (0/0) | +0.143 | 8/0 (p=0.007813) |
| `B2_unshade` | 8 | 1 (1/0) | 0 (0/0) | +0.125 | 7/0 (p=0.015625) |
| `B3_greedy_origin5` | 16 | 1 (1/0) | 0 (0/0) | +0.062 | 3/0 (p=0.25) |
| `B4_centris_birthtime` | 22 | 1 (1/0) | 0 (0/0) | +0.045 | 2/0 (p=0.5) |
| `B5_v3_legacy` | 22 | 1 (1/0) | 0 (0/0) | +0.045 | 1/0 (p=1.0) |
| `P3_representative_pedigree` | 22 | 1 (1/0) | 0 (0/0) | +0.045 | 1/0 (p=1.0) |

## 4. Scanner Consumption Gap (`P3: pedigree` vs `P4: VEX companion`)

| Scanner | FP với P3 (`pedigree` không VEX) | FP với P4 (`+ VEX`) | FP giảm nhờ VEX | FN (P3 → P4) |
|---|---:|---:|---:|---:|
| `OSV` | 1 | 0 | +1 | 0 → 0 |
| `TRIVY` | 1 | 0 | +1 | 0 → 0 |
| `GRYPE` | 1 | 0 | +1 | 0 → 0 |

## 5. Độ bền khi rút 16 phiên bản upstream đúng khỏi kho (Held-back Sensitivity)

- Chốt duy nhất đúng phiên bản: **`0/20`** (có trong tập ứng viên: `5/20`).
- Tỉ lệ **tương đương theo advisory**: **`18/20`**.

| Scanner (Held-back DB) | TP | FP | FN (Silent) | Precision | Recall | F1 | Zero-Oracle AURC |
|---|---:|---:|---:|---:|---:|---:|---:|
| `OSV` | 11 | 1 | 0 (0) | 0.917 | 1.000 | 0.957 | 0.011 |
| `TRIVY` | 10 | 0 | 1 (0) | 1.000 | 0.909 | 0.952 | 0.011 |
| `GRYPE` | 11 | 1 | 0 (0) | 0.917 | 1.000 | 0.957 | 0.011 |

## 6. Chi phí thời gian xử lý (ms / JAR, không tính thời gian chạy scanner ngoài)

| Phương pháp | Trung bình (ms) | p95 (ms) |
|---|---:|---:|
| `B0_metadata` | 246.53 | 1082.03 |
| `B1_syft` | 1.23 | 2.17 |
| `B2_unshade` | 251.06 | 1106.72 |
| `B3_greedy_origin5` | 7965.82 | 41996.65 |
| `B4_centris_birthtime` | 7956.36 | 41925.47 |
| `B5_v3_legacy` | 8060.2 | 42302.23 |
| `P1_conservative` | 8036.04 | 42143.55 |
| `P2_multi_version` | 8036.04 | 42143.55 |
| `P3_representative_pedigree` | 8441.14 | 43705.76 |
| `P4_representative_vex` | 8441.14 | 43705.76 |
