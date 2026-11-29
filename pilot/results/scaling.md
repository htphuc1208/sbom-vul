# Experiment 1: reference database scaling

Queries: the 135 pilot variants. CVE columns exclude the disputed CVE (snakeyaml).

| Tier | Repr. | Matcher | refs | component found | target unambiguous | exact version | truth in set | mean set size | queries with other components | CVE TP/FN/FP/TN | precision | recall | ms/query |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|
| S1 | raw | unshade | 20 | 15/135 | 15/135 | 15/135 | 15/135 | 1.00 | 0 | 8/65/0/34 | 1.00 | 0.11 | 0.04 |
| S1 | raw | count | 20 | 89/135 | 89/135 | 84/135 | 86/135 | 1.02 | 0 | 49/24/10/24 | 0.83 | 0.67 | 0.05 |
| S1 | raw | idf | 20 | 89/135 | 89/135 | 84/135 | 86/135 | 1.02 | 0 | 49/24/10/24 | 0.83 | 0.67 | 0.06 |
| S1 | raw | twostage | 20 | 89/135 | 89/135 | 84/135 | 86/135 | 1.02 | 0 | 49/24/10/24 | 0.83 | 0.67 | 0.06 |
| S1 | raw | origin | 20 | 89/135 | 89/135 | 84/135 | 86/135 | 1.02 | 0 | 49/24/10/24 | 0.83 | 0.67 | 0.09 |
| S1 | raw | origin5 | 20 | 89/135 | 89/135 | 84/135 | 86/135 | 1.02 | 0 | 49/24/10/24 | 0.83 | 0.67 | 0.09 |
| S1 | jnorm | unshade | 20 | 10/135 | 10/135 | 10/135 | 10/135 | 1.00 | 0 | 3/70/0/34 | 1.00 | 0.04 | 0.05 |
| S1 | jnorm | count | 20 | 114/135 | 114/135 | 106/135 | 109/135 | 1.03 | 0 | 61/12/11/23 | 0.85 | 0.84 | 0.07 |
| S1 | jnorm | idf | 20 | 114/135 | 114/135 | 106/135 | 109/135 | 1.03 | 0 | 61/12/11/23 | 0.85 | 0.84 | 0.09 |
| S1 | jnorm | twostage | 20 | 114/135 | 114/135 | 106/135 | 109/135 | 1.03 | 0 | 61/12/11/23 | 0.85 | 0.84 | 0.09 |
| S1 | jnorm | origin | 20 | 114/135 | 114/135 | 106/135 | 109/135 | 1.03 | 0 | 61/12/11/23 | 0.85 | 0.84 | 0.11 |
| S1 | jnorm | origin5 | 20 | 114/135 | 114/135 | 106/135 | 109/135 | 1.03 | 0 | 61/12/11/23 | 0.85 | 0.84 | 0.12 |
| S2 | raw | unshade | 151 | 15/135 | 15/135 | 15/135 | 15/135 | 1.00 | 0 | 8/65/0/34 | 1.00 | 0.11 | 0.06 |
| S2 | raw | count | 151 | 98/135 | 98/135 | 83/135 | 86/135 | 1.14 | 0 | 49/24/10/24 | 0.83 | 0.67 | 0.07 |
| S2 | raw | idf | 151 | 98/135 | 98/135 | 83/135 | 85/135 | 1.11 | 0 | 49/24/10/24 | 0.83 | 0.67 | 0.1 |
| S2 | raw | twostage | 151 | 98/135 | 98/135 | 83/135 | 86/135 | 1.14 | 0 | 49/24/10/24 | 0.83 | 0.67 | 0.1 |
| S2 | raw | origin | 151 | 98/135 | 98/135 | 83/135 | 86/135 | 1.14 | 0 | 49/24/10/24 | 0.83 | 0.67 | 0.11 |
| S2 | raw | origin5 | 151 | 98/135 | 98/135 | 83/135 | 86/135 | 1.14 | 0 | 49/24/10/24 | 0.83 | 0.67 | 0.12 |
| S2 | jnorm | unshade | 151 | 10/135 | 10/135 | 10/135 | 10/135 | 1.00 | 0 | 3/70/0/34 | 1.00 | 0.04 | 0.11 |
| S2 | jnorm | count | 151 | 114/135 | 114/135 | 105/135 | 108/135 | 1.06 | 0 | 61/12/11/23 | 0.85 | 0.84 | 0.12 |
| S2 | jnorm | idf | 151 | 114/135 | 114/135 | 105/135 | 108/135 | 1.06 | 0 | 61/12/11/23 | 0.85 | 0.84 | 0.23 |
| S2 | jnorm | twostage | 151 | 114/135 | 114/135 | 105/135 | 108/135 | 1.06 | 0 | 61/12/11/23 | 0.85 | 0.84 | 0.21 |
| S2 | jnorm | origin | 151 | 114/135 | 114/135 | 105/135 | 108/135 | 1.06 | 0 | 61/12/11/23 | 0.85 | 0.84 | 0.17 |
| S2 | jnorm | origin5 | 151 | 114/135 | 114/135 | 105/135 | 108/135 | 1.06 | 0 | 61/12/11/23 | 0.85 | 0.84 | 0.19 |
| S3 | raw | unshade | 855 | 15/135 | 13/135 | 15/135 | 15/135 | 1.00 | 2 | 8/65/0/34 | 1.00 | 0.11 | 0.14 |
| S3 | raw | count | 855 | 95/135 | 50/135 | 83/135 | 86/135 | 1.15 | 48 | 52/21/10/24 | 0.84 | 0.71 | 0.09 |
| S3 | raw | idf | 855 | 95/135 | 50/135 | 83/135 | 85/135 | 1.12 | 48 | 52/21/10/24 | 0.84 | 0.71 | 0.16 |
| S3 | raw | twostage | 855 | 95/135 | 50/135 | 83/135 | 86/135 | 1.15 | 48 | 52/21/10/24 | 0.84 | 0.71 | 0.14 |
| S3 | raw | origin | 855 | 95/135 | 95/135 | 83/135 | 86/135 | 1.15 | 3 | 52/21/10/24 | 0.84 | 0.71 | 0.18 |
| S3 | raw | origin5 | 855 | 95/135 | 95/135 | 83/135 | 86/135 | 1.15 | 3 | 52/21/10/24 | 0.84 | 0.71 | 0.19 |
| S3 | jnorm | unshade | 839 | 10/135 | 10/135 | 10/135 | 10/135 | 1.00 | 0 | 3/70/0/34 | 1.00 | 0.04 | 0.21 |
| S3 | jnorm | count | 839 | 98/135 | 70/135 | 89/135 | 92/135 | 1.07 | 43 | 60/13/11/23 | 0.85 | 0.82 | 0.17 |
| S3 | jnorm | idf | 839 | 98/135 | 70/135 | 89/135 | 92/135 | 1.07 | 43 | 60/13/11/23 | 0.85 | 0.82 | 0.28 |
| S3 | jnorm | twostage | 839 | 98/135 | 70/135 | 89/135 | 92/135 | 1.07 | 43 | 60/13/11/23 | 0.85 | 0.82 | 0.34 |
| S3 | jnorm | origin | 839 | 98/135 | 98/135 | 89/135 | 92/135 | 1.07 | 15 | 60/13/11/23 | 0.85 | 0.82 | 0.3 |
| S3 | jnorm | origin5 | 839 | 113/135 | 113/135 | 104/135 | 107/135 | 1.06 | 0 | 60/13/11/23 | 0.85 | 0.82 | 0.35 |

## Exact-version failures: irreducible or not

Oracle = exact untransformed classes of the truth version that are present in the query, ranked against all versions of the library in the tier.

| Tier | Repr. | Matcher | exact | failed, oracle also ambiguous (irreducible) | failed, oracle distinguishes (reducible) | of which component not found |
|---|---|---|---:|---:|---:|---:|
| S1 | raw | count | 84/135 | 3 | 48 | 45 |
| S1 | raw | origin | 84/135 | 3 | 48 | 45 |
| S1 | raw | origin5 | 84/135 | 3 | 48 | 45 |
| S1 | jnorm | count | 106/135 | 3 | 26 | 20 |
| S1 | jnorm | origin | 106/135 | 3 | 26 | 20 |
| S1 | jnorm | origin5 | 106/135 | 3 | 26 | 20 |
| S2 | raw | count | 83/135 | 3 | 49 | 36 |
| S2 | raw | origin | 83/135 | 3 | 49 | 36 |
| S2 | raw | origin5 | 83/135 | 3 | 49 | 36 |
| S2 | jnorm | count | 105/135 | 3 | 27 | 20 |
| S2 | jnorm | origin | 105/135 | 3 | 27 | 20 |
| S2 | jnorm | origin5 | 105/135 | 3 | 27 | 20 |
| S3 | raw | count | 83/135 | 3 | 49 | 39 |
| S3 | raw | origin | 83/135 | 3 | 49 | 39 |
| S3 | raw | origin5 | 83/135 | 3 | 49 | 39 |
| S3 | jnorm | count | 89/135 | 3 | 43 | 36 |
| S3 | jnorm | origin | 89/135 | 3 | 43 | 36 |
| S3 | jnorm | origin5 | 104/135 | 3 | 28 | 21 |

## Other components reported at S3 (count matcher, both representations)

- `com.guicedee.services:commons-text`: 35 queries
- `com.liferay:com.liferay.sass.compiler.jsass`: 28 queries
- `org.apache.servicemix.bundles:org.apache.servicemix.bundles.commons-collections`: 23 queries
- `com.diamondq.common:common-thirdparty.jcasbin`: 12 queries
- `com.virjar:ratel-api`: 3 queries
