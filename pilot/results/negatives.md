# Experiment 2: negatives, unknown versions, unseen origin check

## 2a Negatives (S3 database; own component left out for shared-code and fork queries)

| Category | Repr. | Matcher | queries | target falsely reported | CVE flagged | fork reported as original | positives found |
|---|---|---|---:|---:|---:|---:|---:|
| fork, own library absent | jnorm | count | 20 | 0 | 2 | 0 | 0/0 |
| fork, own library absent | jnorm | origin | 20 | 0 | 2 | 0 | 0/0 |
| fork, own library absent | jnorm | origin5 | 20 | 0 | 2 | 0 | 0/0 |
| fork, own library absent | jnorm | unshade | 20 | 0 | 2 | 0 | 0/0 |
| fork, own library absent | raw | count | 20 | 0 | 2 | 0 | 0/0 |
| fork, own library absent | raw | origin | 20 | 0 | 2 | 0 | 0/0 |
| fork, own library absent | raw | origin5 | 20 | 0 | 2 | 0 | 0/0 |
| fork, own library absent | raw | unshade | 20 | 0 | 2 | 0 | 0/0 |
| random | raw | count | 270 | 0 | 0 | 0 | 0/0 |
| random | raw | origin | 270 | 0 | 0 | 0 | 0/0 |
| random | raw | origin5 | 270 | 0 | 0 | 0 | 0/0 |
| random | raw | unshade | 270 | 0 | 0 | 0 | 0/0 |
| shared code, other versions of own library present | jnorm | count | 51 | 0 | 0 | 0 | 0/0 |
| shared code, other versions of own library present | jnorm | origin | 51 | 0 | 0 | 0 | 0/0 |
| shared code, other versions of own library present | jnorm | origin5 | 51 | 0 | 0 | 0 | 0/0 |
| shared code, other versions of own library present | jnorm | unshade | 51 | 0 | 0 | 0 | 0/0 |
| shared code, other versions of own library present | raw | count | 51 | 1 | 0 | 0 | 0/0 |
| shared code, other versions of own library present | raw | origin | 51 | 1 | 0 | 0 | 0/0 |
| shared code, other versions of own library present | raw | origin5 | 51 | 1 | 0 | 0 | 0/0 |
| shared code, other versions of own library present | raw | unshade | 51 | 0 | 0 | 0 | 0/0 |
| shared code, own library absent | jnorm | count | 51 | 13 | 30 | 0 | 0/0 |
| shared code, own library absent | jnorm | origin | 51 | 13 | 30 | 0 | 0/0 |
| shared code, own library absent | jnorm | origin5 | 51 | 13 | 30 | 0 | 0/0 |
| shared code, own library absent | jnorm | unshade | 51 | 0 | 0 | 0 | 0/0 |
| shared code, own library absent | raw | count | 51 | 5 | 0 | 0 | 0/0 |
| shared code, own library absent | raw | origin | 51 | 5 | 0 | 0 | 0/0 |
| shared code, own library absent | raw | origin5 | 51 | 5 | 0 | 0 | 0/0 |
| shared code, own library absent | raw | unshade | 51 | 0 | 0 | 0 | 0/0 |

## 2b Every release as query (S2 database)

certain = a single version AND no class in the library's packages (as found in the query) has a fingerprint outside that version.

strict = certain AND the chosen release is matched completely. within other release = every class of the query also occurs, byte-identical, in another release that is in the database (indistinguishable from it).

| Case | Repr. | Matcher | queries | found | exact | truth in set | mean set | certain | certain and wrong | of which within other release | strict | strict and wrong | CVE wrong (any-rule) |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| known version, 100% of classes | jnorm | count | 151 | 151 | 143 | 151 | 1.05 | 143 | 0 | 0 | 143 | 0 | 1 |
| known version, 100% of classes | jnorm | origin5 | 151 | 151 | 143 | 151 | 1.05 | 143 | 0 | 0 | 143 | 0 | 1 |
| known version, 100% of classes | raw | count | 151 | 151 | 145 | 151 | 1.04 | 145 | 0 | 0 | 145 | 0 | 1 |
| known version, 100% of classes | raw | origin5 | 151 | 151 | 145 | 151 | 1.04 | 145 | 0 | 0 | 145 | 0 | 1 |
| known version, 25% of classes | jnorm | count | 151 | 150 | 124 | 150 | 1.19 | 124 | 0 | 0 | 0 | 0 | 2 |
| known version, 25% of classes | jnorm | origin5 | 151 | 150 | 124 | 150 | 1.19 | 124 | 0 | 0 | 0 | 0 | 2 |
| known version, 25% of classes | raw | count | 151 | 150 | 127 | 150 | 1.16 | 127 | 0 | 0 | 0 | 0 | 2 |
| known version, 25% of classes | raw | origin5 | 151 | 150 | 127 | 150 | 1.16 | 127 | 0 | 0 | 0 | 0 | 2 |
| known version, 50% of classes | jnorm | count | 151 | 151 | 141 | 151 | 1.07 | 141 | 0 | 0 | 0 | 0 | 1 |
| known version, 50% of classes | jnorm | origin5 | 151 | 151 | 141 | 151 | 1.07 | 141 | 0 | 0 | 0 | 0 | 1 |
| known version, 50% of classes | raw | count | 151 | 151 | 143 | 151 | 1.05 | 143 | 0 | 0 | 0 | 0 | 1 |
| known version, 50% of classes | raw | origin5 | 151 | 151 | 143 | 151 | 1.05 | 143 | 0 | 0 | 0 | 0 | 1 |
| unknown version, 100% of classes | jnorm | count | 151 | 150 | 0 | 0 | 1.09 | 8 | 8 | 8 | 8 | 8 | 12 |
| unknown version, 100% of classes | jnorm | origin5 | 151 | 150 | 0 | 0 | 1.09 | 8 | 8 | 8 | 8 | 8 | 12 |
| unknown version, 100% of classes | raw | count | 151 | 148 | 0 | 0 | 1.08 | 6 | 6 | 6 | 6 | 6 | 12 |
| unknown version, 100% of classes | raw | origin5 | 151 | 148 | 0 | 0 | 1.08 | 6 | 6 | 6 | 6 | 6 | 12 |
| unknown version, 25% of classes | jnorm | count | 151 | 147 | 0 | 0 | 1.23 | 27 | 27 | 23 | 0 | 0 | 15 |
| unknown version, 25% of classes | jnorm | origin5 | 151 | 147 | 0 | 0 | 1.23 | 27 | 27 | 23 | 0 | 0 | 15 |
| unknown version, 25% of classes | raw | count | 151 | 140 | 0 | 0 | 1.18 | 23 | 23 | 22 | 0 | 0 | 17 |
| unknown version, 25% of classes | raw | origin5 | 151 | 140 | 0 | 0 | 1.18 | 23 | 23 | 22 | 0 | 0 | 17 |
| unknown version, 50% of classes | jnorm | count | 151 | 149 | 0 | 0 | 1.15 | 11 | 11 | 10 | 0 | 0 | 12 |
| unknown version, 50% of classes | jnorm | origin5 | 151 | 149 | 0 | 0 | 1.15 | 11 | 11 | 10 | 0 | 0 | 12 |
| unknown version, 50% of classes | raw | count | 151 | 146 | 0 | 0 | 1.10 | 9 | 9 | 8 | 0 | 0 | 14 |
| unknown version, 50% of classes | raw | origin5 | 151 | 146 | 0 | 0 | 1.10 | 9 | 9 | 8 | 0 | 0 | 14 |

## 2c Unseen origin check: random Apache ServiceMix bundles vs the upstream they wrap (raw)

| Query | Matcher | pairs | upstream (correct) | bundle | tie | neither |
|---|---|---:|---:|---:|---:|---:|
| 100% of upstream classes | count | 60 | 7 | 0 | 53 | 0 |
| 100% of upstream classes | origin | 60 | 58 | 1 | 1 | 0 |
| 100% of upstream classes | origin5 | 60 | 58 | 1 | 1 | 0 |
| 25% of upstream classes | count | 60 | 8 | 0 | 48 | 4 |
| 25% of upstream classes | origin | 60 | 54 | 1 | 1 | 4 |
| 25% of upstream classes | origin5 | 60 | 54 | 1 | 1 | 4 |
| 50% of upstream classes | count | 60 | 9 | 0 | 49 | 2 |
| 50% of upstream classes | origin | 60 | 56 | 1 | 1 | 2 |
| 50% of upstream classes | origin5 | 60 | 56 | 1 | 1 | 2 |

origin5 not choosing the upstream (upstream artifact, bundle, share of upstream classes byte-identical in bundle):

- `ca.uhn.hapi.fhir:hapi-fhir-structures-r4:8.2.0` / `org.apache.servicemix.bundles.hapi-fhir-structures-r4` (0.889)
- `net.sf.jopt-simple:jopt-simple:4.9` / `org.apache.servicemix.bundles.jopt-simple` (1.0)
- `net.sf.kosmosfs:kfs:0.3` / `org.apache.servicemix.bundles.kfs` (1.0)
- `org.antlr:ST4:4.3.4` / `org.apache.servicemix.bundles.stringtemplate` (1.0)
- `org.springframework.security:spring-security-data:6.5.1` / `org.apache.servicemix.bundles.spring-security-data` (1.0)
- `xmlpull:xmlpull:1.1.3.4a` / `org.apache.servicemix.bundles.xmlpull` (1.0)

## 2d Synthetic multi-component queries (raw, 50% of each component)

| Case | Matcher | queries | components found | extra components per query |
|---|---|---:|---:|---:|
| 2 components | count | 37 | 74/74 | 0.16 |
| 2 components | origin5 | 37 | 74/74 | 0.00 |
| 3 components | count | 63 | 189/189 | 0.03 |
| 3 components | origin5 | 63 | 188/189 | 0.02 |
