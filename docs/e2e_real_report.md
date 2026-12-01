# Đánh giá End-to-End Chuẩn (Zero-Oracle, Zero-Leakage) — Tập `real` (79 JAR)

- **Profile bytecode:** `norm` (pure-Python normalized bytecode, không dùng Docker cho lõi `Ours`; `B2_unshade` giữ nguyên hash byte thô của Unshade; `B1_syft` dùng tên file Maven chuẩn).
- **Kiểm định Zero-Leakage SHA-256:** `PASS (0 trùng khớp giữa query và reference DB)` · **Phân tách tập:** `heldout_overlap`=30, `real_new`=35, `synthetic_shade`=14

## 1. Chất lượng khôi phục SBOM & Chống ảo giác (Full-SBOM)

- **Nhận dạng gói phân phối ngoài (thuần nội tại, đã tắt heuristic đoán bừa A3/A4):** `25/69` (`36.2%`)
- **Thu hồi thành phần upstream bị nhúng (`/52`):** `B0_metadata` = **25**, `B1_syft` = **24**, `B2_unshade` = **27**, `B3_greedy_origin5` = **52**, `Ours_scoped_origin5` = **52**
- **Hiệu ứng Wrapper Shadowing cứu được (Per-GA scoped vs Greedy):** `+0` upstream
- **Quan hệ đủ `GAV gói ngoài → GA upstream`:** `Ours` = **15/52** (so với `Greedy` = 15/52)
- **Phiên bản & Lớp tương đương Advisory:** Chốt 1 bản đúng = `41/52`, Có trong tập ứng viên = `52/52`, **Tương đương theo advisory = `52/52`**, Scan-ready rate = `100.0%` (kích thước tập TB = `1.269`)

## 2. Kết quả Strict End-to-End (Zero-Oracle — Hành vi thật của Scanner, KHÔNG che Silent FN)

> **Quy tắc chấm Strict Zero-Oracle:** Nếu một thành phần bị lỗi vắng mặt trong SBOM, scanner ngoài đời trả về 0 cảnh báo → tính thẳng là **FN (`Silent FN`)**, không ẩn vào `in_triage`. Cột `Spurious Comps` đếm tổng số thành phần ảo giác bơm thêm vào SBOM ngoài thành phần hợp lệ.

### Scanner: `OSV`

| Phương pháp | TP | FP | FN (Silent) | Explicit Triage | Precision | Recall | F1 | Error Rate | Zero-Oracle AURC | Spurious Comps |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `B0_metadata` | 20 | 5 | 17 (17) | 0 | 0.800 | 0.540 | 0.645 | 0.279 | 0.188 | 0 |
| `B1_syft` | 19 | 5 | 18 (18) | 0 | 0.792 | 0.513 | 0.623 | 0.291 | 0.196 | 0 |
| `B2_unshade` | 20 | 5 | 17 (17) | 0 | 0.800 | 0.540 | 0.645 | 0.279 | 0.140 | 0 |
| `B3_greedy_origin5` | 37 | 6 | 0 (0) | 0 | 0.861 | 1.000 | 0.925 | 0.076 | 0.059 | 10 |
| `P1_conservative` | 37 | 6 | 0 (0) | 0 | 0.861 | 1.000 | 0.925 | 0.076 | 0.046 | 22 |
| `P2_multi_version` | 37 | 6 | 0 (0) | 0 | 0.861 | 1.000 | 0.925 | 0.076 | 0.046 | 22 |
| `P3_representative_pedigree` | 37 | 6 | 0 (0) | 0 | 0.861 | 1.000 | 0.925 | 0.076 | 0.046 | 22 |
| `P4_representative_vex` | 37 | 0 | 0 (0) | 0 | 1.000 | 1.000 | 1.000 | 0.000 | 0.000 | 22 |

**So sánh ghép đôi (Paired Intersection) trên đúng các ca cả hai cùng kết luận (`P4` vs Baseline trên `OSV`):**

| Baseline | Số ca chung | Lỗi Baseline (FP/FN) | Lỗi P4 (FP/FN) | Giảm Risk |
|---|---:|---:|---:|---:|
| `B0_metadata` | 33 | 5 (5/0) | 0 (0/0) | +0.151 |
| `B1_syft` | 32 | 5 (5/0) | 0 (0/0) | +0.156 |
| `B2_unshade` | 33 | 5 (5/0) | 0 (0/0) | +0.151 |
| `B3_greedy_origin5` | 62 | 6 (6/0) | 0 (0/0) | +0.097 |
| `P3_representative_pedigree` | 65 | 6 (6/0) | 0 (0/0) | +0.092 |

### Scanner: `TRIVY`

| Phương pháp | TP | FP | FN (Silent) | Explicit Triage | Precision | Recall | F1 | Error Rate | Zero-Oracle AURC | Spurious Comps |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `B0_metadata` | 20 | 5 | 17 (17) | 0 | 0.800 | 0.540 | 0.645 | 0.279 | 0.188 | 0 |
| `B1_syft` | 19 | 5 | 18 (18) | 0 | 0.792 | 0.513 | 0.623 | 0.291 | 0.196 | 0 |
| `B2_unshade` | 20 | 5 | 17 (17) | 0 | 0.800 | 0.540 | 0.645 | 0.279 | 0.140 | 0 |
| `B3_greedy_origin5` | 37 | 6 | 0 (0) | 0 | 0.861 | 1.000 | 0.925 | 0.076 | 0.059 | 10 |
| `P1_conservative` | 37 | 6 | 0 (0) | 0 | 0.861 | 1.000 | 0.925 | 0.076 | 0.046 | 22 |
| `P2_multi_version` | 37 | 6 | 0 (0) | 0 | 0.861 | 1.000 | 0.925 | 0.076 | 0.046 | 22 |
| `P3_representative_pedigree` | 37 | 6 | 0 (0) | 0 | 0.861 | 1.000 | 0.925 | 0.076 | 0.046 | 22 |
| `P4_representative_vex` | 34 | 0 | 3 (0) | 0 | 1.000 | 0.919 | 0.958 | 0.038 | 0.279 | 22 |

**So sánh ghép đôi (Paired Intersection) trên đúng các ca cả hai cùng kết luận (`P4` vs Baseline trên `TRIVY`):**

| Baseline | Số ca chung | Lỗi Baseline (FP/FN) | Lỗi P4 (FP/FN) | Giảm Risk |
|---|---:|---:|---:|---:|
| `B0_metadata` | 33 | 5 (5/0) | 3 (0/3) | +0.061 |
| `B1_syft` | 32 | 5 (5/0) | 3 (0/3) | +0.062 |
| `B2_unshade` | 33 | 5 (5/0) | 3 (0/3) | +0.061 |
| `B3_greedy_origin5` | 62 | 6 (6/0) | 3 (0/3) | +0.048 |
| `P3_representative_pedigree` | 65 | 6 (6/0) | 3 (0/3) | +0.046 |

### Scanner: `GRYPE`

| Phương pháp | TP | FP | FN (Silent) | Explicit Triage | Precision | Recall | F1 | Error Rate | Zero-Oracle AURC | Spurious Comps |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `B0_metadata` | 20 | 5 | 17 (17) | 0 | 0.800 | 0.540 | 0.645 | 0.279 | 0.188 | 0 |
| `B1_syft` | 19 | 5 | 18 (18) | 0 | 0.792 | 0.513 | 0.623 | 0.291 | 0.196 | 0 |
| `B2_unshade` | 20 | 5 | 17 (17) | 0 | 0.800 | 0.540 | 0.645 | 0.279 | 0.140 | 0 |
| `B3_greedy_origin5` | 37 | 6 | 0 (0) | 0 | 0.861 | 1.000 | 0.925 | 0.076 | 0.059 | 10 |
| `P1_conservative` | 37 | 6 | 0 (0) | 0 | 0.861 | 1.000 | 0.925 | 0.076 | 0.046 | 22 |
| `P2_multi_version` | 37 | 6 | 0 (0) | 0 | 0.861 | 1.000 | 0.925 | 0.076 | 0.046 | 22 |
| `P3_representative_pedigree` | 37 | 6 | 0 (0) | 0 | 0.861 | 1.000 | 0.925 | 0.076 | 0.046 | 22 |
| `P4_representative_vex` | 37 | 0 | 0 (0) | 0 | 1.000 | 1.000 | 1.000 | 0.000 | 0.000 | 22 |

**So sánh ghép đôi (Paired Intersection) trên đúng các ca cả hai cùng kết luận (`P4` vs Baseline trên `GRYPE`):**

| Baseline | Số ca chung | Lỗi Baseline (FP/FN) | Lỗi P4 (FP/FN) | Giảm Risk |
|---|---:|---:|---:|---:|
| `B0_metadata` | 33 | 5 (5/0) | 0 (0/0) | +0.151 |
| `B1_syft` | 32 | 5 (5/0) | 0 (0/0) | +0.156 |
| `B2_unshade` | 33 | 5 (5/0) | 0 (0/0) | +0.151 |
| `B3_greedy_origin5` | 62 | 6 (6/0) | 0 (0/0) | +0.097 |
| `P3_representative_pedigree` | 65 | 6 (6/0) | 0 (0/0) | +0.092 |

## 3. Phân tách trung thực theo từng tập độc lập (Disjoint Splits — Strict Zero-Oracle trên `OSV` & `GRYPE`)

Tách riêng **JAR phát hành thật mới (`real_new`)**, **JAR tự build Maven Shade (`synthetic_shade`)**, và **phần trùng tập held-out (`heldout_overlap`)**:

### Split `real_new` (35 JAR)

| Scanner / Phương pháp | TP | FP | FN (Silent) | Precision | Recall | F1 | Spurious Comps |
|---|---:|---:|---:|---:|---:|---:|---:|
| `OSV` · `B0_metadata` | 9 | 2 | 10 (10) | 0.818 | 0.474 | 0.600 | 0 |
| `OSV` · `B1_syft` | 8 | 2 | 11 (11) | 0.800 | 0.421 | 0.552 | 0 |
| `OSV` · `B3_greedy_origin5` | 19 | 3 | 0 (0) | 0.864 | 1.000 | 0.927 | 7 |
| `OSV` · `P3_representative_pedigree` | 19 | 3 | 0 (0) | 0.864 | 1.000 | 0.927 | 13 |
| `OSV` · `P4_representative_vex` | 19 | 0 | 0 (0) | 1.000 | 1.000 | 1.000 | 13 |
| `GRYPE` · `B0_metadata` | 9 | 2 | 10 (10) | 0.818 | 0.474 | 0.600 | 0 |
| `GRYPE` · `B1_syft` | 8 | 2 | 11 (11) | 0.800 | 0.421 | 0.552 | 0 |
| `GRYPE` · `B3_greedy_origin5` | 19 | 3 | 0 (0) | 0.864 | 1.000 | 0.927 | 7 |
| `GRYPE` · `P3_representative_pedigree` | 19 | 3 | 0 (0) | 0.864 | 1.000 | 0.927 | 13 |
| `GRYPE` · `P4_representative_vex` | 19 | 0 | 0 (0) | 1.000 | 1.000 | 1.000 | 13 |
| `TRIVY` · `B0_metadata` | 9 | 2 | 10 (10) | 0.818 | 0.474 | 0.600 | 0 |
| `TRIVY` · `B1_syft` | 8 | 2 | 11 (11) | 0.800 | 0.421 | 0.552 | 0 |
| `TRIVY` · `B3_greedy_origin5` | 19 | 3 | 0 (0) | 0.864 | 1.000 | 0.927 | 7 |
| `TRIVY` · `P3_representative_pedigree` | 19 | 3 | 0 (0) | 0.864 | 1.000 | 0.927 | 13 |
| `TRIVY` · `P4_representative_vex` | 17 | 0 | 2 (0) | 1.000 | 0.895 | 0.944 | 13 |

### Split `synthetic_shade` (14 JAR)

| Scanner / Phương pháp | TP | FP | FN (Silent) | Precision | Recall | F1 | Spurious Comps |
|---|---:|---:|---:|---:|---:|---:|---:|
| `OSV` · `B0_metadata` | 7 | 2 | 0 (0) | 0.778 | 1.000 | 0.875 | 0 |
| `OSV` · `B1_syft` | 7 | 2 | 0 (0) | 0.778 | 1.000 | 0.875 | 0 |
| `OSV` · `B3_greedy_origin5` | 7 | 2 | 0 (0) | 0.778 | 1.000 | 0.875 | 1 |
| `OSV` · `P3_representative_pedigree` | 7 | 2 | 0 (0) | 0.778 | 1.000 | 0.875 | 1 |
| `OSV` · `P4_representative_vex` | 7 | 0 | 0 (0) | 1.000 | 1.000 | 1.000 | 1 |
| `GRYPE` · `B0_metadata` | 7 | 2 | 0 (0) | 0.778 | 1.000 | 0.875 | 0 |
| `GRYPE` · `B1_syft` | 7 | 2 | 0 (0) | 0.778 | 1.000 | 0.875 | 0 |
| `GRYPE` · `B3_greedy_origin5` | 7 | 2 | 0 (0) | 0.778 | 1.000 | 0.875 | 1 |
| `GRYPE` · `P3_representative_pedigree` | 7 | 2 | 0 (0) | 0.778 | 1.000 | 0.875 | 1 |
| `GRYPE` · `P4_representative_vex` | 7 | 0 | 0 (0) | 1.000 | 1.000 | 1.000 | 1 |
| `TRIVY` · `B0_metadata` | 7 | 2 | 0 (0) | 0.778 | 1.000 | 0.875 | 0 |
| `TRIVY` · `B1_syft` | 7 | 2 | 0 (0) | 0.778 | 1.000 | 0.875 | 0 |
| `TRIVY` · `B3_greedy_origin5` | 7 | 2 | 0 (0) | 0.778 | 1.000 | 0.875 | 1 |
| `TRIVY` · `P3_representative_pedigree` | 7 | 2 | 0 (0) | 0.778 | 1.000 | 0.875 | 1 |
| `TRIVY` · `P4_representative_vex` | 7 | 0 | 0 (0) | 1.000 | 1.000 | 1.000 | 1 |

### Split `heldout_overlap` (30 JAR)

| Scanner / Phương pháp | TP | FP | FN (Silent) | Precision | Recall | F1 | Spurious Comps |
|---|---:|---:|---:|---:|---:|---:|---:|
| `OSV` · `B0_metadata` | 4 | 1 | 7 (7) | 0.800 | 0.364 | 0.500 | 0 |
| `OSV` · `B1_syft` | 4 | 1 | 7 (7) | 0.800 | 0.364 | 0.500 | 0 |
| `OSV` · `B3_greedy_origin5` | 11 | 1 | 0 (0) | 0.917 | 1.000 | 0.957 | 2 |
| `OSV` · `P3_representative_pedigree` | 11 | 1 | 0 (0) | 0.917 | 1.000 | 0.957 | 8 |
| `OSV` · `P4_representative_vex` | 11 | 0 | 0 (0) | 1.000 | 1.000 | 1.000 | 8 |
| `GRYPE` · `B0_metadata` | 4 | 1 | 7 (7) | 0.800 | 0.364 | 0.500 | 0 |
| `GRYPE` · `B1_syft` | 4 | 1 | 7 (7) | 0.800 | 0.364 | 0.500 | 0 |
| `GRYPE` · `B3_greedy_origin5` | 11 | 1 | 0 (0) | 0.917 | 1.000 | 0.957 | 2 |
| `GRYPE` · `P3_representative_pedigree` | 11 | 1 | 0 (0) | 0.917 | 1.000 | 0.957 | 8 |
| `GRYPE` · `P4_representative_vex` | 11 | 0 | 0 (0) | 1.000 | 1.000 | 1.000 | 8 |
| `TRIVY` · `B0_metadata` | 4 | 1 | 7 (7) | 0.800 | 0.364 | 0.500 | 0 |
| `TRIVY` · `B1_syft` | 4 | 1 | 7 (7) | 0.800 | 0.364 | 0.500 | 0 |
| `TRIVY` · `B3_greedy_origin5` | 11 | 1 | 0 (0) | 0.917 | 1.000 | 0.957 | 2 |
| `TRIVY` · `P3_representative_pedigree` | 11 | 1 | 0 (0) | 0.917 | 1.000 | 0.957 | 8 |
| `TRIVY` · `P4_representative_vex` | 10 | 0 | 1 (0) | 1.000 | 0.909 | 0.952 | 8 |

## 4. Scanner Consumption Gap (`P3: pedigree` vs `P4: VEX companion`)

| Scanner | FP với P3 (`pedigree` không VEX) | FP với P4 (`+ VEX`) | FP giảm nhờ VEX | FN (P3 → P4) |
|---|---:|---:|---:|---:|
| `OSV` | 6 | 0 | +6 | 0 → 0 |
| `TRIVY` | 6 | 0 | +6 | 0 → 3 |
| `GRYPE` | 6 | 0 | +6 | 0 → 0 |

## 6. Chi phí thời gian xử lý (ms / JAR, không tính thời gian chạy scanner ngoài)

| Phương pháp | Trung bình (ms) | p95 (ms) |
|---|---:|---:|
| `B0_metadata` | 111.62 | 662.59 |
| `B1_syft` | 1294.74 | 2432.81 |
| `B2_unshade` | 113.12 | 670.82 |
| `B3_greedy_origin5` | 1002.4 | 9116.93 |
| `P1_conservative` | 1022.29 | 9238.77 |
| `P2_multi_version` | 1022.29 | 9238.77 |
| `P3_representative_pedigree` | 1248.45 | 10407.03 |
| `P4_representative_vex` | 1248.45 | 10407.03 |
