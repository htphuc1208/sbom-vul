### Component and version identification

| Variant | n | containment raw (unqual) | containment jNorm (unqual) | Unshade: component / exact version | Raw partial: component / exact version | jNorm+exact: component / exact version | jNorm+partial: component / exact version |
|---|---:|---:|---:|---:|---:|---:|---:|
| rebundle | 5 | 1.00 | 1.00 | 5/5 / 5/5 | 5/5 / 5/5 | 3/5 / 3/5 | 5/5 / 5/5 |
| relocate | 5 | 1.00 | 0.99 | 5/5 / 5/5 | 5/5 / 5/5 | 2/5 / 2/5 | 5/5 / 5/5 |
| minimize | 5 | 0.48 | 0.48 | 0/5 / 0/5 | 4/5 / 4/5 | 0/5 / 0/5 | 4/5 / 4/5 |
| subset75 | 15 | 0.74 | 0.70 | 0/15 / 0/15 | 15/15 / 15/15 | 0/15 / 0/15 | 15/15 / 15/15 |
| subset50 | 15 | 0.50 | 0.45 | 0/15 / 0/15 | 15/15 / 14/15 | 0/15 / 0/15 | 15/15 / 14/15 |
| subset25 | 15 | 0.25 | 0.22 | 0/15 / 0/15 | 15/15 / 14/15 | 0/15 / 0/15 | 15/15 / 14/15 |
| recompile_javac_same | 3 | 0.79 | 0.95 | 0/3 / 0/3 | 3/3 / 3/3 | 0/3 / 0/3 | 3/3 / 3/3 |
| recompile_ecj_same | 3 | 0.30 | 0.43 | 0/3 / 0/3 | 3/3 / 3/3 | 0/3 / 0/3 | 3/3 / 3/3 |
| recompile_javac8 | 5 | 0.16 | 0.90 | 0/5 / 0/5 | 2/5 / 1/5 | 0/5 / 0/5 | 5/5 / 4/5 |
| recompile_javac17 | 4 | 0.00 | 0.83 | 0/4 / 0/4 | 0/4 / 0/4 | 0/4 / 0/4 | 4/4 / 4/4 |
| recompile_ecj8 | 5 | 0.06 | 0.45 | 0/5 / 0/5 | 2/5 / 1/5 | 0/5 / 0/5 | 5/5 / 3/5 |
| relocate_recompile | 5 | 0.16 | 0.88 | 0/5 / 0/5 | 2/5 / 1/5 | 0/5 / 0/5 | 5/5 / 4/5 |
| proguard_shrink | 5 | 0.13 | 0.25 | 0/5 / 0/5 | 2/5 / 2/5 | 0/5 / 0/5 | 3/5 / 3/5 |
| proguard_obf | 5 | 0.00 | 0.00 | 0/5 / 0/5 | 0/5 / 0/5 | 0/5 / 0/5 | 0/5 / 0/5 |
| proguard_opt | 5 | 0.05 | 0.08 | 0/5 / 0/5 | 0/5 / 0/5 | 0/5 / 0/5 | 2/5 / 1/5 |
| backport | 5 | 0.99 | 0.98 | 0/5 / 0/5 | 5/5 / 5/5 | 0/5 / 0/5 | 5/5 / 5/5 |
| fixed | 5 | 1.00 | 1.00 | 5/5 / 5/5 | 5/5 / 5/5 | 5/5 / 5/5 | 5/5 / 5/5 |
| fixed_recompile_javac8 | 5 | 0.33 | 0.91 | 0/5 / 0/5 | 2/5 / 2/5 | 0/5 / 0/5 | 5/5 / 5/5 |
| fixed_recompile_ecj8 | 5 | 0.11 | 0.45 | 0/5 / 0/5 | 2/5 / 2/5 | 0/5 / 0/5 | 5/5 / 5/5 |
| fixed_proguard_shrink | 5 | 0.13 | 0.25 | 0/5 / 0/5 | 2/5 / 2/5 | 0/5 / 0/5 | 3/5 / 3/5 |
| fixed_proguard_obf | 5 | 0.00 | 0.00 | 0/5 / 0/5 | 0/5 / 0/5 | 0/5 / 0/5 | 0/5 / 0/5 |
| fixed_proguard_opt | 5 | 0.06 | 0.09 | 0/5 / 0/5 | 0/5 / 0/5 | 0/5 / 0/5 | 2/5 / 1/5 |

### CVE level (all variants)

| Approach | TP | FN | FP | TN | Precision | Recall | wrong other library |
|---|---:|---:|---:|---:|---:|---:|---:|
| Unshade | 10 | 82 | 0 | 43 | 1.00 | 0.11 | 0/135 |
| Raw partial | 62 | 30 | 13 | 30 | 0.83 | 0.67 | 0/135 |
| jNorm+exact | 5 | 87 | 0 | 43 | 1.00 | 0.05 | 0/135 |
| jNorm+partial | 78 | 14 | 14 | 29 | 0.85 | 0.85 | 0/135 |
| jNorm+partial+patch vote (manual list) | 82 | 10 | 9 | 34 | 0.90 | 0.89 | 0/135 |
| jNorm+partial+patch vote (fix-commit list) | 82 | 10 | 10 | 33 | 0.89 | 0.89 | 0/135 |
