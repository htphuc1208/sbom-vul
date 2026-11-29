# Experiment 3: CVE status from vulnerable-code evidence vs artifact coordinates

Decisions: V = vulnerable, N = not vulnerable, ? = unknown. Disputed CVE (snakeyaml) excluded. precision/recall count '?' as not flagged; the '?' column says how many queries were left undecided.

## pilot variants (truth = source) (107 query/CVE pairs, 70 vulnerable)

| Strategy | TP | FN | FP | TN | ? (vulnerable / not) | precision | recall |
|---|---:|---:|---:|---:|---:|---:|---:|
| coord_raw | 52 | 18 | 10 | 27 | 0 / 0 | 0.84 | 0.74 |
| coord_jnorm | 60 | 10 | 11 | 26 | 0 / 0 | 0.85 | 0.86 |
| class_raw | 46 | 4 | 0 | 25 | 20 / 12 | 1.00 | 0.66 |
| class_jnorm | 53 | 1 | 0 | 25 | 16 / 12 | 1.00 | 0.76 |
| method | 68 | 1 | 3 | 30 | 1 / 4 | 0.96 | 0.97 |
| combined | 68 | 1 | 3 | 30 | 1 / 4 | 0.96 | 0.97 |

## pilot variants (truth = binary: fix stripped by the build counts as vulnerable) (107 query/CVE pairs, 73 vulnerable)

| Strategy | TP | FN | FP | TN | ? (vulnerable / not) | precision | recall |
|---|---:|---:|---:|---:|---:|---:|---:|
| coord_raw | 52 | 21 | 10 | 24 | 0 / 0 | 0.84 | 0.71 |
| coord_jnorm | 60 | 13 | 11 | 23 | 0 / 0 | 0.85 | 0.82 |
| class_raw | 46 | 4 | 0 | 25 | 23 / 9 | 1.00 | 0.63 |
| class_jnorm | 53 | 1 | 0 | 25 | 19 / 9 | 1.00 | 0.73 |
| method | 71 | 1 | 0 | 30 | 1 / 4 | 1.00 | 0.97 |
| combined | 71 | 1 | 0 | 30 | 1 / 4 | 1.00 | 0.97 |

## negatives: shared code (204 query/CVE pairs, 1 vulnerable)

| Strategy | TP | FN | FP | TN | ? (vulnerable / not) | precision | recall |
|---|---:|---:|---:|---:|---:|---:|---:|
| coord_raw | 0 | 1 | 0 | 203 | 0 / 0 | 0.00 | 0.00 |
| coord_jnorm | 1 | 0 | 29 | 174 | 0 / 0 | 0.03 | 1.00 |
| class_raw | 0 | 0 | 0 | 194 | 1 / 9 | 0.00 | 0.00 |
| class_jnorm | 1 | 0 | 0 | 194 | 0 / 9 | 1.00 | 1.00 |
| method | 1 | 0 | 0 | 194 | 0 / 9 | 1.00 | 1.00 |
| combined | 1 | 0 | 0 | 194 | 0 / 9 | 1.00 | 1.00 |

## negatives: fork (80 query/CVE pairs, 2 vulnerable)

| Strategy | TP | FN | FP | TN | ? (vulnerable / not) | precision | recall |
|---|---:|---:|---:|---:|---:|---:|---:|
| coord_raw | 2 | 0 | 0 | 78 | 0 / 0 | 1.00 | 1.00 |
| coord_jnorm | 2 | 0 | 0 | 78 | 0 / 0 | 1.00 | 1.00 |
| class_raw | 0 | 0 | 0 | 78 | 2 / 0 | 0.00 | 0.00 |
| class_jnorm | 2 | 0 | 0 | 78 | 0 / 0 | 1.00 | 1.00 |
| method | 2 | 0 | 0 | 78 | 0 / 0 | 1.00 | 1.00 |
| combined | 2 | 0 | 0 | 78 | 0 / 0 | 1.00 | 1.00 |

## negatives: random (1080 query/CVE pairs, 0 vulnerable)

| Strategy | TP | FN | FP | TN | ? (vulnerable / not) | precision | recall |
|---|---:|---:|---:|---:|---:|---:|---:|
| coord_raw | 0 | 0 | 0 | 1080 | 0 / 0 | 0.00 | 0.00 |
| class_raw | 0 | 0 | 0 | 1080 | 0 / 0 | 0.00 | 0.00 |
| method | 0 | 0 | 0 | 1080 | 0 / 0 | 0.00 | 0.00 |
| combined | 0 | 0 | 0 | 1080 | 0 / 0 | 0.00 | 0.00 |

## clones and bundles (15 query/CVE pairs, 14 vulnerable)

| Strategy | TP | FN | FP | TN | ? (vulnerable / not) | precision | recall |
|---|---:|---:|---:|---:|---:|---:|---:|
| coord_raw | 12 | 2 | 0 | 1 | 0 / 0 | 1.00 | 0.86 |
| coord_jnorm | 12 | 2 | 0 | 0 | 0 / 0 | 1.00 | 0.86 |
| class_raw | 14 | 0 | 0 | 1 | 0 / 0 | 1.00 | 1.00 |
| class_jnorm | 14 | 0 | 0 | 0 | 0 / 0 | 1.00 | 1.00 |
| method | 14 | 0 | 0 | 1 | 0 / 0 | 1.00 | 1.00 |
| combined | 14 | 0 | 0 | 1 | 0 / 0 | 1.00 | 1.00 |

## unknown version (truth = OSV label) (109 query/CVE pairs, 63 vulnerable)

| Strategy | TP | FN | FP | TN | ? (vulnerable / not) | precision | recall |
|---|---:|---:|---:|---:|---:|---:|---:|
| coord_raw | 59 | 4 | 3 | 43 | 0 / 0 | 0.95 | 0.94 |
| coord_jnorm | 59 | 4 | 3 | 43 | 0 / 0 | 0.95 | 0.94 |
| class_raw | 37 | 18 | 1 | 37 | 8 / 8 | 0.97 | 0.59 |
| class_jnorm | 40 | 17 | 2 | 39 | 6 / 5 | 0.95 | 0.63 |
| method | 38 | 17 | 2 | 44 | 8 / 0 | 0.95 | 0.60 |
| combined | 46 | 17 | 2 | 44 | 0 / 0 | 0.96 | 0.73 |

## unknown version (truth = OSV label and fix classes present) (109 query/CVE pairs, 47 vulnerable)

| Strategy | TP | FN | FP | TN | ? (vulnerable / not) | precision | recall |
|---|---:|---:|---:|---:|---:|---:|---:|
| coord_raw | 45 | 2 | 17 | 45 | 0 / 0 | 0.73 | 0.96 |
| coord_jnorm | 45 | 2 | 17 | 45 | 0 / 0 | 0.73 | 0.96 |
| class_raw | 37 | 2 | 1 | 53 | 8 / 8 | 0.97 | 0.79 |
| class_jnorm | 40 | 1 | 2 | 55 | 6 / 5 | 0.95 | 0.85 |
| method | 38 | 1 | 2 | 60 | 8 / 0 | 0.95 | 0.81 |
| combined | 46 | 1 | 2 | 60 | 0 / 0 | 0.96 | 0.98 |

