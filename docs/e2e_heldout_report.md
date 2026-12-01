# Đánh giá End-to-End Chuẩn (Zero-Oracle, Zero-Leakage) — Tập `heldout` (30 JAR)

- **Profile bytecode:** `norm` (pure-Python normalized bytecode, không dùng Docker cho lõi `Ours`; `B2_unshade` giữ nguyên hash byte thô của Unshade; `B1_syft` dùng tên file Maven chuẩn).
- **Kiểm định Zero-Leakage SHA-256:** `PASS (0 trùng khớp giữa query và reference DB)` · **Phân tách tập:** `heldout`=30

## 1. Chất lượng khôi phục SBOM & Chống ảo giác (Full-SBOM)

- **Nhận dạng gói phân phối ngoài (thuần nội tại, đã tắt heuristic đoán bừa A3/A4):** `12/28` (`42.9%`)
- **Thu hồi thành phần upstream bị nhúng (`/20`):** `B0_metadata` = **5**, `B1_syft` = **5**, `B2_unshade` = **5**, `B3_greedy_origin5` = **12**, `Ours_scoped_origin5` = **20**
- **Hiệu ứng Wrapper Shadowing cứu được (Per-GA scoped vs Greedy):** `+8` upstream
- **Quan hệ đủ `GAV gói ngoài → GA upstream`:** `Ours` = **8/20** (so với `Greedy` = 8/20)
- **Phiên bản & Lớp tương đương Advisory:** Chốt 1 bản đúng = `16/20`, Có trong tập ứng viên = `20/20`, **Tương đương theo advisory = `20/20`**, Scan-ready rate = `100.0%` (kích thước tập TB = `1.25`)

## 2. Kết quả Strict End-to-End (Zero-Oracle — Hành vi thật của Scanner, KHÔNG che Silent FN)

> **Quy tắc chấm Strict Zero-Oracle:** Nếu một thành phần bị lỗi vắng mặt trong SBOM, scanner ngoài đời trả về 0 cảnh báo → tính thẳng là **FN (`Silent FN`)**, không ẩn vào `in_triage`. Cột `Spurious Comps` đếm tổng số thành phần ảo giác bơm thêm vào SBOM ngoài thành phần hợp lệ.

### Scanner: `OSV`

| Phương pháp | TP | FP | FN (Silent) | Explicit Triage | Precision | Recall | F1 | Error Rate | Zero-Oracle AURC | Spurious Comps |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `B0_metadata` | 4 | 1 | 7 (7) | 0 | 0.800 | 0.364 | 0.500 | 0.267 | 0.190 | 0 |
| `B1_syft` | 4 | 1 | 7 (7) | 0 | 0.800 | 0.364 | 0.500 | 0.267 | 0.190 | 0 |
| `B2_unshade` | 5 | 1 | 6 (6) | 0 | 0.833 | 0.455 | 0.588 | 0.233 | 0.140 | 0 |
| `B3_greedy_origin5` | 9 | 1 | 2 (2) | 0 | 0.900 | 0.818 | 0.857 | 0.100 | 0.081 | 2 |
| `P1_conservative` | 11 | 1 | 0 (0) | 0 | 0.917 | 1.000 | 0.957 | 0.033 | 0.018 | 4 |
| `P2_multi_version` | 11 | 1 | 0 (0) | 0 | 0.917 | 1.000 | 0.957 | 0.033 | 0.018 | 4 |
| `P3_representative_pedigree` | 11 | 1 | 0 (0) | 0 | 0.917 | 1.000 | 0.957 | 0.033 | 0.018 | 4 |
| `P4_representative_vex` | 11 | 0 | 0 (0) | 0 | 1.000 | 1.000 | 1.000 | 0.000 | 0.000 | 4 |

**So sánh ghép đôi (Paired Intersection) trên đúng các ca cả hai cùng kết luận (`P4` vs Baseline trên `OSV`):**

| Baseline | Số ca chung | Lỗi Baseline (FP/FN) | Lỗi P4 (FP/FN) | Giảm Risk |
|---|---:|---:|---:|---:|
| `B0_metadata` | 7 | 1 (1/0) | 0 (0/0) | +0.143 |
| `B1_syft` | 7 | 1 (1/0) | 0 (0/0) | +0.143 |
| `B2_unshade` | 8 | 1 (1/0) | 0 (0/0) | +0.125 |
| `B3_greedy_origin5` | 16 | 1 (1/0) | 0 (0/0) | +0.062 |
| `P3_representative_pedigree` | 22 | 1 (1/0) | 0 (0/0) | +0.045 |

### Scanner: `TRIVY`

| Phương pháp | TP | FP | FN (Silent) | Explicit Triage | Precision | Recall | F1 | Error Rate | Zero-Oracle AURC | Spurious Comps |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `B0_metadata` | 4 | 1 | 7 (7) | 0 | 0.800 | 0.364 | 0.500 | 0.267 | 0.190 | 0 |
| `B1_syft` | 4 | 1 | 7 (7) | 0 | 0.800 | 0.364 | 0.500 | 0.267 | 0.190 | 0 |
| `B2_unshade` | 5 | 1 | 6 (6) | 0 | 0.833 | 0.455 | 0.588 | 0.233 | 0.140 | 0 |
| `B3_greedy_origin5` | 9 | 1 | 2 (2) | 0 | 0.900 | 0.818 | 0.857 | 0.100 | 0.081 | 2 |
| `P1_conservative` | 11 | 1 | 0 (0) | 0 | 0.917 | 1.000 | 0.957 | 0.033 | 0.018 | 4 |
| `P2_multi_version` | 11 | 1 | 0 (0) | 0 | 0.917 | 1.000 | 0.957 | 0.033 | 0.018 | 4 |
| `P3_representative_pedigree` | 11 | 1 | 0 (0) | 0 | 0.917 | 1.000 | 0.957 | 0.033 | 0.018 | 4 |
| `P4_representative_vex` | 11 | 0 | 0 (0) | 0 | 1.000 | 1.000 | 1.000 | 0.000 | 0.000 | 4 |

**So sánh ghép đôi (Paired Intersection) trên đúng các ca cả hai cùng kết luận (`P4` vs Baseline trên `TRIVY`):**

| Baseline | Số ca chung | Lỗi Baseline (FP/FN) | Lỗi P4 (FP/FN) | Giảm Risk |
|---|---:|---:|---:|---:|
| `B0_metadata` | 7 | 1 (1/0) | 0 (0/0) | +0.143 |
| `B1_syft` | 7 | 1 (1/0) | 0 (0/0) | +0.143 |
| `B2_unshade` | 8 | 1 (1/0) | 0 (0/0) | +0.125 |
| `B3_greedy_origin5` | 16 | 1 (1/0) | 0 (0/0) | +0.062 |
| `P3_representative_pedigree` | 22 | 1 (1/0) | 0 (0/0) | +0.045 |

### Scanner: `GRYPE`

| Phương pháp | TP | FP | FN (Silent) | Explicit Triage | Precision | Recall | F1 | Error Rate | Zero-Oracle AURC | Spurious Comps |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `B0_metadata` | 4 | 1 | 7 (7) | 0 | 0.800 | 0.364 | 0.500 | 0.267 | 0.190 | 0 |
| `B1_syft` | 4 | 1 | 7 (7) | 0 | 0.800 | 0.364 | 0.500 | 0.267 | 0.190 | 0 |
| `B2_unshade` | 5 | 1 | 6 (6) | 0 | 0.833 | 0.455 | 0.588 | 0.233 | 0.140 | 0 |
| `B3_greedy_origin5` | 9 | 1 | 2 (2) | 0 | 0.900 | 0.818 | 0.857 | 0.100 | 0.081 | 2 |
| `P1_conservative` | 11 | 1 | 0 (0) | 0 | 0.917 | 1.000 | 0.957 | 0.033 | 0.018 | 4 |
| `P2_multi_version` | 11 | 1 | 0 (0) | 0 | 0.917 | 1.000 | 0.957 | 0.033 | 0.018 | 4 |
| `P3_representative_pedigree` | 11 | 1 | 0 (0) | 0 | 0.917 | 1.000 | 0.957 | 0.033 | 0.018 | 4 |
| `P4_representative_vex` | 11 | 0 | 0 (0) | 0 | 1.000 | 1.000 | 1.000 | 0.000 | 0.000 | 4 |

**So sánh ghép đôi (Paired Intersection) trên đúng các ca cả hai cùng kết luận (`P4` vs Baseline trên `GRYPE`):**

| Baseline | Số ca chung | Lỗi Baseline (FP/FN) | Lỗi P4 (FP/FN) | Giảm Risk |
|---|---:|---:|---:|---:|
| `B0_metadata` | 7 | 1 (1/0) | 0 (0/0) | +0.143 |
| `B1_syft` | 7 | 1 (1/0) | 0 (0/0) | +0.143 |
| `B2_unshade` | 8 | 1 (1/0) | 0 (0/0) | +0.125 |
| `B3_greedy_origin5` | 16 | 1 (1/0) | 0 (0/0) | +0.062 |
| `P3_representative_pedigree` | 22 | 1 (1/0) | 0 (0/0) | +0.045 |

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
| `OSV` | 11 | 0 | 0 (0) | 1.000 | 1.000 | 1.000 | 0.000 |
| `TRIVY` | 10 | 0 | 1 (0) | 1.000 | 0.909 | 0.952 | 0.022 |
| `GRYPE` | 11 | 0 | 0 (0) | 1.000 | 1.000 | 1.000 | 0.000 |

## 6. Chi phí thời gian xử lý (ms / JAR, không tính thời gian chạy scanner ngoài)

| Phương pháp | Trung bình (ms) | p95 (ms) |
|---|---:|---:|
| `B0_metadata` | 137.65 | 670.79 |
| `B1_syft` | 1643.7 | 2445.23 |
| `B2_unshade` | 141.2 | 682.26 |
| `B3_greedy_origin5` | 2394.99 | 11547.64 |
| `P1_conservative` | 2440.17 | 11727.47 |
| `P2_multi_version` | 2440.17 | 11727.47 |
| `P3_representative_pedigree` | 2607.38 | 12661.32 |
| `P4_representative_vex` | 2607.38 | 12661.32 |
