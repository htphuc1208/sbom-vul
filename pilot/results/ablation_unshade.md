# Ablation công bằng với Unshade (107 biến thể không tranh chấp)

Tách bạch 3 yếu tố: **(1) phạm vi thiết kế của Unshade** (`rebundle`, `relocate`, `fixed` — 12 mẫu, 8 dương) vs **ngoài phạm vi** (`95` mẫu), **(2) độ giàu kho tham chiếu** (`OSV-only` vs `Full DB`), và **(3) hai định nghĩa ground truth** (`truth = source` vs `truth = binary`, kèm so sánh ghép đôi trên đúng 102 ca mà cả baseline lẫn `Ours` cùng quyết định).

## 1. Ground truth theo binary (bản vá bị ProGuard xóa `readObject` tính là có lỗi — 73 dương)

| Phương pháp | Kho tham chiếu | Trong phạm vi Unshade (P / R / FP) | Ngoài phạm vi Unshade (P / R / FP / `?`) | Toàn bộ 107 biến thể (P / R / F1 / FP) | Paired Risk vs Ours (trên 102 ca chung) |
|---|---|---:|---:|---:|---:|
| Unshade (exact, byte) | OSV-only DB | 1.00 / 1.00 / 0 | — / 0.00 / 0 / 0 | 1.00 / 0.11 / 0.20 / 0 | 64 lỗi vs 1 (+0.618) |
| Unshade (exact, byte) | Full DB (S1) | 1.00 / 1.00 / 0 | — / 0.00 / 0 / 0 | 1.00 / 0.11 / 0.20 / 0 | 64 lỗi vs 1 (+0.618) |
| Partial (byte) | OSV-only DB | 0.80 / 1.00 / 2 | 0.78 / 0.65 / 12 / 0 | 0.78 / 0.68 / 0.73 / 14 | 36 lỗi vs 1 (+0.343) |
| Partial (byte) | Full DB (S1) | 1.00 / 1.00 / 0 | 0.80 / 0.63 / 10 / 0 | 0.83 / 0.67 / 0.74 / 10 | 33 lỗi vs 1 (+0.314) |
| Pure-Python Norm + scoped (zero Docker) | Full DB (S1) | 1.00 / 1.00 / 0 | 0.85 / 0.85 / 10 / 0 | 0.86 / 0.86 / 0.86 / 10 | 20 lỗi vs 1 (+0.186) |
| jNorm + partial | OSV-only DB | 0.67 / 1.00 / 4 | 0.74 / 0.88 / 20 / 0 | 0.73 / 0.89 / 0.80 / 24 | 28 lỗi vs 1 (+0.265) |
| jNorm + partial | Full DB (S1) | 1.00 / 1.00 / 0 | 0.83 / 0.82 / 11 / 0 | 0.85 / 0.84 / 0.84 / 11 | 21 lỗi vs 1 (+0.196) |
| Ours: jNorm/scoped + Method-VEX | Full DB + Fix Methods | 1.00 / 1.00 / 0 | 1.00 / 0.97 / 0 / 5 | 1.00 / 0.97 / 0.99 / 0 | — |

## 2. Ground truth theo mã nguồn phát hành (không tính bản vá bị ProGuard xóa — 70 dương)

| Phương pháp | Kho tham chiếu | Trong phạm vi Unshade (P / R / FP) | Ngoài phạm vi Unshade (P / R / FP / `?`) | Toàn bộ 107 biến thể (P / R / F1 / FP) | Paired Risk vs Ours (trên 102 ca chung) |
|---|---|---:|---:|---:|---:|
| Unshade (exact, byte) | OSV-only DB | 1.00 / 1.00 / 0 | — / 0.00 / 0 / 0 | 1.00 / 0.11 / 0.21 / 0 | 61 lỗi vs 4 (+0.559) |
| Unshade (exact, byte) | Full DB (S1) | 1.00 / 1.00 / 0 | — / 0.00 / 0 / 0 | 1.00 / 0.11 / 0.21 / 0 | 61 lỗi vs 4 (+0.559) |
| Partial (byte) | OSV-only DB | 0.80 / 1.00 / 2 | 0.76 / 0.66 / 13 / 0 | 0.77 / 0.70 / 0.73 / 15 | 35 lỗi vs 4 (+0.304) |
| Partial (byte) | Full DB (S1) | 1.00 / 1.00 / 0 | 0.80 / 0.66 / 10 / 0 | 0.83 / 0.70 / 0.76 / 10 | 30 lỗi vs 4 (+0.255) |
| Pure-Python Norm + scoped (zero Docker) | Full DB (S1) | 1.00 / 1.00 / 0 | 0.85 / 0.89 / 10 / 0 | 0.86 / 0.90 / 0.88 / 10 | 17 lỗi vs 4 (+0.128) |
| jNorm + partial | OSV-only DB | 0.67 / 1.00 / 4 | 0.73 / 0.90 / 21 / 0 | 0.72 / 0.91 / 0.81 / 25 | 27 lỗi vs 4 (+0.226) |
| jNorm + partial | Full DB (S1) | 1.00 / 1.00 / 0 | 0.83 / 0.85 / 11 / 0 | 0.85 / 0.87 / 0.86 / 11 | 18 lỗi vs 4 (+0.137) |
| Ours: jNorm/scoped + Method-VEX | Full DB + Fix Methods | 1.00 / 1.00 / 0 | 0.95 / 0.97 / 3 / 5 | 0.96 / 0.97 / 0.96 / 3 | — |

**Nhận xét chính:**
- Trên đúng phạm vi thiết kế của Unshade (`rebundle`, `relocate`, `fixed`), Unshade đạt **1,00 / 1,00 (0 FP)** ở cả hai kho.
- Bộ chuẩn hóa thuần Python mới (`Pure-Python Norm + scoped`, **không cần Docker / không cần jNorm**) bám sát `jNorm + partial` trên Full DB mà chạy nhanh hơn ~100 lần.
- So sánh ghép đôi công bằng trên đúng **102 biến thể cùng quyết định** (không để `in_triage` tạo lợi thế ẩn) cho thấy `Method-VEX` vẫn giảm mạnh số lỗi ở cả `truth = binary` lẫn `truth = source` (lưu ý ở `truth = source`, 3 ca ProGuard xóa `readObject` bị tính là FP vì chưa kiểm chứng bằng PoV động).
