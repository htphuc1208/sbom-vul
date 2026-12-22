# Large-Scale In-the-Wild Empirical Census & Production Evaluation (`v5.1` Frozen)

> **Auto-generated with zero hand-copied numbers** from locked JSON outputs under `pilot/results/` on `2026-12-17 20:14 UTC`.
> **Frozen Core SHA-256 Bundle (`v5.1.2`):** `ad13abbebcffffcdfe1e079162b334997cb6c68686924220552eb43bdd1caefd` (`13` files verified via `pilot/freeze_v5.py --tag v5.1.2 --verify`; **11/11 core algorithmic modules** remain byte-identical to the pre-census `v5.1` freeze `ee93c99ffc1b6e00`, with non-algorithmic wrapper fixes only in `cli.py` and `scanners.py`).

## Executive Summary

| Study / Benchmark | Real-World Scale | Key Headline Finding (`v5.1` Frozen) | Statistical Rigor / Baselines |
|---|---|---|---|
| **Production Watchlist DB** | **2,212 OSV GAs** / **4,985 real JARs** (199.76 MB SQLite v2) | Cold open **15.2 ms**, Peak `VmHWM` **64.66 MB**; Clean-500 unseen raw hit rate **11.9%** (51/427) | Wilson 95% CI [9.2%, 15.4%] |
| **Study 1: 1,000-CVE On-Demand Census** | **1,000 unseen OSV Maven CVEs** (750 GAs, 0 Dev/Blind-C overlap) | End-to-end resolved **165/1000 (16.5%)**, conditional on commit **28.0%**; unseen adjacent decided Prec **94.6%**, Rec **97.9%**, Acc **96.2%** | Wilson 95% CI [93.3%, 97.9%] over 306 unseen JARs |
| **Study 2: Auto-Harvested Debian Backports** | **34 pairs (68 real JARs)** across **20 Debian packages** (zero cherry-picking) | Zero-curation `v5.1` decided Prec **100.0%**, Rec **100.0%**; eliminated **9/12 (75.0%)** post-patch FPs on auto-resolved CVEs | McNemar vs OSV-Scanner `p=0.0039`, Trivy `p=0.0039`, Grype `p=0.0039` |
| **Study 3: Maven Central Uber-JAR Census** | **246 real published uber/shaded JARs** (2020–2026) | **33.3%** (82/246) embed hidden shaded deps (461 comps); **22 silent bytecode-proven CVEs** missed by Trivy+Grype+OSV | Stratified 50-finding audit precision **100.0%** (95% CI [92.9%, 100.0%]) |
| **Study 4: 21 Official Java Docker Images** | **21 production images**, **4,289 unique JARs** (2,220,682 classes) | **2641 hidden shaded comps** (2313 invisible image-wide), **20 non-sibling silent CVEs** (**12** relocated shaded + **8** unrelocated/missing-POM; +1 cross-classifier sibling); Alert fatigue: **6.9%** cleared | Head-to-head vs Trivy + Grype + OSV-Scanner on identical pulled digests |
| **Study 5: Full Vul4J SOTA (x4 Conditions)** | **42 unseen Vul4J CVEs** (311 binaries incl. **ProGuard 7.10.0**) | Overall Acc **88.8%** vs Jaralyzer-CPG **80.7%**, PPT4J **55.0%**, jNorm **70.4%** | McNemar exact `p=4.17e-07` vs Jaralyzer, `p=0.00e+00` vs PPT4J |

---

## 1. Production Watchlist DB & 500-JAR Clean FP Stress Test

![Production Watchlist DB Scale and Latency](figures/fig4_prod_watchlist_scale.svg)

- **Artifact:** `.studio-data/runtime/references/norm_watchlist_prod.db` (`199.76 MB` SQLite v2 disk-backed B-tree)
- **Coverage:** `2,212` distinct OSV Maven GAs across `4,985` real Maven Central JARs (`908,339` unique origin-attributed normalized class hashes, `1,554,958` index rows).
- **Isolated Fresh-Process Runtime (`VmHWM`):** Cold DB open `15.2 ms`, RSS after open `25.63 MB`, Peak RSS `64.66 MB`.
- **Query Speed:** Small JAR median `5.62 ms` (P95 `7.26 ms`); Fat JAR (`>5 MB`) median `46.72 ms` (P95 `50.53 ms`).
- **500 Unseen Clean Maven Central JARs FP Stress Test & Watchlist Construction Ablation:**
  - **Watchlist v1 (`1,800` OSV-only GAs / `4,547` JARs):** `43/500` raw hits (`8.6%`, Wilson 95% CI `[6.5%, 11.4%]`). Manual audit of all 43 hits found **0 random hash collisions**: ~15 were genuine undiscovered shaded/repackaged OSV dependencies inside standard JARs (e.g., `io.prometheus` shading `protobuf`, `org.weakref:jmxutils` shading `guava`, `parquet` shading `libthrift`), ~16 were official coordinate renames/forks (`javax.* <-> jakarta.*`, `cglib <-> cglib-nodep`, `caucho:hessian <-> sofa:hessian`), and ~12 (`2.4%`) were **reverse-shadowing FPs** caused when an unindexed clean upstream library (`janino`, `vavr`, `asm`, `commons-codec`) was embedded inside an indexed OSV fat-JAR.
  - **Watchlist v2 (`2,212` GAs = `1,812` OSV + `400` POM-graph clean upstream hubs / `4,985` JARs):** `51/427` raw hits (`11.9%`, Wilson 95% CI `[9.2%, 15.4%]`), where `17` are newly exposed relocated/shaded dependencies (e.g. ASM/SLF4J/Commons-Codec) while stripping reverse-shadowed hashes out of downstream OSV fat-JARs.

---

## 2. Study 1 — 1,000 Strictly Unseen OSV Maven CVEs On-Demand Census

![Study 1 On-Demand 1000-CVE Funnel](figures/fig1_ondemand_1000_funnel.svg)

Sampled `N=1000` strictly unseen fixed-version Maven advisories (`750` distinct GAs) from all `6,107` fixed-version Maven OSV entries (excluding all `240` Dev + Blind-C advisories, and **NOT** pre-filtered to GitHub-commit-only).

### Pipeline Funnel & Multi-Channel Commit Discovery Lift

| Funnel Stage / Failure Reason | Count | Share of 1,000 |
|---|---:|---:|
| Total sampled fixed-version OSV Maven CVEs | 1000 | 100.0% |
| Direct OSV commit/PR/GitBox reference | 584 | 58.4% |
| Multi-channel extra commits gained (GHSA/NVD API) | +5 | 0.5% |
| **Synthesized discriminative bytecode form (`resolved`)** | **165** | **16.5%** (95% CI [14.3%, 18.9%]) |
| Conditional resolution rate given any commit ref | 165/589 | **28.0%** (95% CI [24.5%, 31.8%]) |
| Status `no_fix_commit` | 411 | 41.1% |
| Status `non_method_patch` | 181 | 18.1% |
| Status `resolved` | 166 | 16.6% |
| Status `jar_download_failed` | 162 | 16.2% |
| Status `no_version_pair` | 43 | 4.3% |
| Status `no_discriminative_signature` | 37 | 3.7% |

**Commit channels (resolved):** `{"osv_direct": 164, "nvd_api": 1}`

**Unseen Adjacent Release Generalization (`306` strictly unseen older vulnerable & newer fixed JARs):**
- Older affected releases `< v_vuln`: TP=`141`, FN=`3`, Abstain=`6` (out of `150`).
- Newer fixed releases `> v_fixed`: TN=`138`, FP=`8`, Abstain=`10` (out of `156`).
- Decided Coverage **94.8%**, Decided Precision **94.6%** ([89.8%, 97.2%]), Decided Recall **97.9%** ([94.0%, 99.3%]), Decided F1 **96.2%**, Decided Accuracy **96.2%** ([93.3%, 97.9%]).
- Per-CVE wall latency: median `4244.8 ms`, P90 `27333.6 ms`, P95 `42784.8 ms`.

---

## 3. Study 2 — Auto-Harvested Debian Java DSA/DLA Security Backport Census

Automatically harvested **`34` verified Debian backport pairs (`68` real JARs)** across **`20` distinct Debian Java source packages** and **`25` Maven GAs** from live `security-tracker.debian.org` + `snapshot.debian.org` (releases: `{"bookworm": 30, "trixie": 4}`, zero Dev/Blind-v5 overlap, verified `sha256(pre) != sha256(post)` and identical upstream Maven version metadata).

- **Zero-Curation On-Demand Auto-Resolution:** `12/34` (35.3%) resolved automatically with zero curated seed forms.
- **Bytecode Proof Accuracy (`v5.1`):** Pre-patch TP=`8`, FN=`0`, Abstain=`26` | Post-patch TN (FP eliminated)=`9`, FP=`0`, Abstain=`25`.
- **Decided Precision:** **100.0%** ([67.6%, 100.0%]) | **Decided Recall:** **100.0%** ([67.6%, 100.0%]) | **Post-patch FP elimination on resolved:** **75.0%** ([46.8%, 91.1%]).

| Metadata Scanner | Pre-Patch TP | Post-Patch FP (Noise!) | Post-Patch FPs Eliminated by `v5.1` (Overall / Resolved) | McNemar Exact `p` vs `v5.1` |
|---|---:|---:|---:|---:|
| `osv` | 27/34 | 27/34 (79.4%) | 9 (33.3% / 90.0%) | `0.0039` (wins 9 vs 0) |
| `trivy` | 27/34 | 27/34 (79.4%) | 9 (33.3% / 90.0%) | `0.0039` (wins 9 vs 0) |
| `grype` | 27/34 | 27/34 (79.4%) | 9 (33.3% / 90.0%) | `0.0039` (wins 9 vs 0) |

> Phạm vi đo: bảng trên là scanner quét SBOM CycloneDX do công cụ dựng (P1; khi JAR không có `pom.properties` thì lấy GA/version từ metadata Debian). Khi scanner tự đọc JAR rời (`pilot/results/direct_audit_report_numbers.json` → `backport.jar_only`), số cặp còn cảnh báo là Trivy 24/34, OSV-Scanner 24/34, Grype 27/34, trước và sau vá như nhau. `12/34` là số cặp tự dựng được chữ ký method, không phải kết quả scanner.

---

## 4. Study 3 — In-the-Wild Maven Central Uber / Shaded / Fat JAR Census (2020–2026)

Scanned **`246` real published Maven Central uber/shaded/fat JARs** (disjoint from all Dev/Blind artifacts) against `norm_watchlist_prod.db` + `Trivy` + `Grype` + `OSV-Scanner`:

- **Hidden Shaded Dependency Prevalence:** `82/246` (**33.3%**, Wilson 95% CI [27.7%, 39.4%]) contain at least one hidden shaded dependency missing from `META-INF/maven/.../pom.properties` (`461` total hidden components across `209` distinct upstream GAs, including `371` package-relocated components).
- **Silent Hidden Vulnerable CVEs (Missed by Trivy + Grype + OSV-Scanner):** Out of `159` candidate hidden CVEs verified by `v5.1` bytecode proof, **`24`** were confirmed `affected`, and **`22`** (across `10` distinct published JARs and `15` distinct CVEs) were completely missed by ALL THREE scanners (`Trivy`, `Grype`, `OSV-Scanner`). Meanwhile, `v5.1` cleared `11` hidden candidate CVEs as patched/not-present and abstained on `124`.
- **Reachability of Silent Confirmed CVEs:** `{"REACHABLE": 13, "LIBRARY_API_EXPOSED": 7, "REACHABLE_REFLECTION": 2}`.
- **Stratified 50-Finding Independent Precision Audit:** `50/50` (**100.0%**, Wilson 95% CI [92.9%, 100.0%]) independently confirmed via embedded POM/package/bytecode evidence.

| Ecosystem Domain | Uber-JARs Scanned | JARs w/ Hidden Deps | Hidden Comps | Silent Confirmed CVEs |
|---|---:|---:|---:|---:|
| `BigData_Streaming` | 35 | 23 (65.7%) | 220 | **6** |
| `Cloud_RPC_DB` | 12 | 3 (25.0%) | 16 | **0** |
| `DevTools_CLI_Agents` | 86 | 24 (27.9%) | 51 | **1** |
| `Enterprise_Web_Sec` | 80 | 24 (30.0%) | 155 | **15** |
| `OSGi_Bundles` | 33 | 8 (24.2%) | 19 | **0** |

---

## 5. Study 4 — In-the-Wild Audit of Official Production Java Docker Images

![Study 4 Official Java Docker Images Audit](figures/fig2_docker_22_wild_scan.svg)

Audited **`21` official production Java Docker images** (`223` OCI layers, `131` whiteout-deleted stale JARs honored, **`4,289` unique Java archives**, **`2,220,682` JVM classes parsed**).

### Part A: Silent Hidden Shaded Blind Spots (Missed by Trivy + Grype + OSV-Scanner)
- `20/21` images contain hidden shaded components (`2641` archive-hidden; `2313` completely absent from ALL `pom.properties` anywhere in the image across `20` images).
- **`21` strictly CVE-level silent bytecode-proven `affected` findings** (`30` total `(GA, CVE)` pairs) across `7` official images were missed by Trivy + Grype + OSV-Scanner — decomposed transparently into 3 categories:
  1. **Package-Relocated Shaded Dependencies (`12` silent CVEs / `12` `(GA, CVE)` pairs — core shading blind spots):** e.g., `jetty:12` shading `xalan` under `org/eclipse/tags/shaded` & `com/oracle/wls/shaded`, `apache/flink:1.20` double-shading `jackson`, `gradle:8` shading `jline-reader` under `org/jetbrains/kotlin`, `webgoat` shading `handlebars`/`httpclient5`/`httpcore5-h2` under `wiremock`.
  2. **Unrelocated Bundled / Missing-`pom.properties` Archives (`8` silent CVEs / `11` `(GA, CVE)` pairs):** e.g., `flink-dist` bundling `lz4-java`, `StateMachineExample.jar` bundling `kafka-clients`, `gson-2.2.4.jar`, `junrar-7.5.3.jar`, `opentelemetry-api-1.44.1.jar`.
  3. **Cross-Classifier / Sibling-Artifact Variant Matches (`1` silent CVE / `7` `(GA, CVE)` pairs — separated for transparency):** same upstream bytecode published under sibling Maven coordinates (`bcprov-jdk15on` ↔ `bcprov-jdk14` `CVE-2025-8885`, `bcpkix-jdk18on` ↔ `bcpkix-*`, `protobuf-java` ↔ `protobuf-javalite`); NOT counted as shaded dependencies.

### Part B: Real Alert Fatigue Reduction on Trivy & Grype Java Alerts
- Evaluated `333` real Java Maven CVE alerts fired by Trivy/Grype across the `21` official images (`204` decided by `v5.1`, `129` abstained):
  - **Confirmed `affected` + Reachable / API-Exposed (High Priority):** `93`
  - **Confirmed `affected` + `UNREACHABLE` (Dead Code):** `0`
  - **Cleared `not_affected` / `resolved_with_pedigree` (Pure FP Eliminated):** `14` (**6.9%** of decided alerts)
  - **Combined Non-Actionable Reduction (Cleared + Unreachable / Decided):** **6.9%**

| Official Image | Domain | Unique JARs | Trivy / Grype / OSV | Hidden (Arc / Img) | Silent Confirmed CVEs | Fatigue Cleared / Unreach / Eval |
|---|---|---:|---:|---:|---:|---:|
| `maven:3.9.11-eclipse-temurin-17` | Build_Tool | 53 | 2 / 2 / 4 | 9 / 9 | **0** | 0 / 0 / 2 |
| `gradle:8-jdk17` | Build_Tool | 311 | 1 / 1 / 2 | 54 / 52 | **1** | 0 / 0 / 1 |
| `tomcat:10.1-jdk17` | App_Server | 42 | 0 / 0 / 0 | 27 / 27 | **0** | 0 / 0 / 0 |
| `jetty:12-jdk17` | App_Server | 207 | 0 / 0 / 0 | 90 / 72 | **3** | 0 / 0 / 0 |
| `zookeeper:3.9` | Coordination | 44 | 15 / 15 / 30 | 7 / 7 | **0** | 0 / 0 / 15 |
| `jenkins/jenkins:lts-jdk17` | CI_CD | 3 | 65 / 65 / 139 | 63 / 63 | **0** | 0 / 0 / 25 |
| `apache/kafka:3.9.0` | Streaming | 121 | 60 / 59 / 125 | 39 / 35 | **0** | 1 / 0 / 25 |
| `apache/flink:1.20-java17` | BigData | 60 | 5 / 5 / 10 | 373 / 369 | **9** | 0 / 0 / 5 |
| `apache/spark:3.5.4-java17` | BigData | 256 | 139 / 146 / 292 | 84 / 74 | **1** | 2 / 0 / 25 |
| `solr:9.7` | Search | 397 | 143 / 149 / 304 | 121 / 104 | **3** | 5 / 0 / 25 |
| `cassandra:5.0` | Database | 99 | 42 / 42 / 84 | 26 / 20 | **0** | 0 / 0 / 25 |
| `apache/activemq-classic:6.1.4` | Messaging | 132 | 104 / 104 / 246 | 59 / 57 | **0** | 0 / 0 / 25 |
| `apache/nifi:2.0.0` | Data_Pipeline | 203 | 199 / 199 / 408 | 475 / 425 | **0** | 0 / 0 / 25 |
| `apache/druid:31.0.1` | Analytics_DB | 647 | 219 / 226 / 461 | 244 / 185 | **0** | 3 / 0 / 25 |
| `quay.io/keycloak/keycloak:26.0` | IAM_Security | 421 | 187 / 187 / 412 | 92 / 85 | **0** | 0 / 0 / 25 |
| `sonarqube:community` | Code_Quality | 191 | 9 / 9 / 18 | 258 / 241 | **0** | 2 / 0 / 9 |
| `trinodb/trino:467` | Query_Engine | 869 | 139 / 139 / 280 | 380 / 251 | **1** | 0 / 0 / 25 |
| `neo4j:5-community` | Graph_DB | 228 | 1 / 1 / 4 | 38 / 35 | **0** | 0 / 0 / 1 |
| `metabase/metabase:latest` | BI_Analytics | 1 | 1 / 1 / 2 | 0 / 0 | **0** | 0 / 0 / 0 |
| `dependencytrack/apiserver:4.12.2` | AppSec_SBOM | 2 | 48 / 48 / 99 | 83 / 83 | **0** | 0 / 0 / 25 |
| `webgoat/webgoat:latest` | AppSec_Target | 2 | 55 / 88 / 127 | 119 / 119 | **3** | 1 / 0 / 25 |

---

## 6. Study 5 — Full Vul4J Head-to-Head SOTA Benchmark Across 4 Binary Conditions

![Study 5 Full Vul4J 4-Condition SOTA Benchmark](figures/fig3_vul4j_4cond_sota.svg)

Evaluated **ALL `42` strictly unseen Vul4J CVEs** across `29` Maven GAs (`311` unseen release binaries across `C1_standard`, `C2_debug_stripped`, `C3_shaded_relocated`, and `C4_proguard_opt` [ProGuard 7.10.0 `-optimizationpasses 2`, `59` succeeded, `25` skipped]).

| Condition | Method | Coverage | Overall Acc (95% CI) | Decided Acc | Prec | Recall (All) | F1 (All) | Median ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `C1_standard` | **Ours_v5.1** | 92.9% | 89.3% [80.9%, 94.3%] | 96.2% | 95.1% | 92.9% | 94.0% | 8.64 |
| `C1_standard` | Jaralyzer_CPG_ICSE2026 | 82.1% | 79.8% [70.0%, 87.0%] | 97.1% | 97.1% | 81.0% | 88.3% | 2758.72 |
| `C1_standard` | PPT4J_ICSE2024 | 100.0% | 84.5% [75.3%, 90.7%] | 84.5% | 80.8% | 90.5% | 85.4% | 2855.36 |
| `C1_standard` | jNorm_MethodHash | 75.0% | 73.8% [63.5%, 82.0%] | 98.4% | 96.9% | 73.8% | 83.8% | 2758.72 |
| `C2_debug_stripped` | **Ours_v5.1** | 92.9% | 89.3% [80.9%, 94.3%] | 96.2% | 95.1% | 92.9% | 94.0% | 8.21 |
| `C2_debug_stripped` | Jaralyzer_CPG_ICSE2026 | 83.3% | 81.0% [71.3%, 87.9%] | 97.1% | 97.1% | 81.0% | 88.3% | 2705.39 |
| `C2_debug_stripped` | PPT4J_ICSE2024 | 23.8% | 11.9% [6.6%, 20.5%] | 50.0% | 50.0% | 21.4% | 30.0% | 2562.63 |
| `C2_debug_stripped` | jNorm_MethodHash | 76.2% | 75.0% [64.8%, 83.0%] | 98.4% | 97.0% | 76.2% | 85.3% | 2705.39 |
| `C3_shaded_relocated` | **Ours_v5.1** | 92.9% | 89.3% [80.9%, 94.3%] | 96.2% | 95.1% | 92.9% | 94.0% | 8.45 |
| `C3_shaded_relocated` | Jaralyzer_CPG_ICSE2026 | 83.3% | 81.0% [71.3%, 87.9%] | 97.1% | 97.1% | 81.0% | 88.3% | 2595.02 |
| `C3_shaded_relocated` | PPT4J_ICSE2024 | 100.0% | 50.0% [39.5%, 60.5%] | 50.0% | 50.0% | 85.7% | 63.2% | 2559.72 |
| `C3_shaded_relocated` | jNorm_MethodHash | 72.6% | 71.4% [61.0%, 80.0%] | 98.4% | 96.8% | 71.4% | 82.2% | 2595.02 |
| `C4_proguard_opt` | **Ours_v5.1** | 91.5% | 86.4% [75.5%, 93.0%] | 94.4% | 93.1% | 90.0% | 91.5% | 7.54 |
| `C4_proguard_opt` | Jaralyzer_CPG_ICSE2026 | 84.8% | 81.4% [69.6%, 89.3%] | 96.0% | 96.2% | 83.3% | 89.3% | 2661.85 |
| `C4_proguard_opt` | PPT4J_ICSE2024 | 100.0% | 81.4% [69.6%, 89.3%] | 81.4% | 77.1% | 90.0% | 83.1% | 3044.26 |
| `C4_proguard_opt` | jNorm_MethodHash | 59.3% | 57.6% [44.9%, 69.4%] | 97.1% | 94.4% | 56.7% | 70.8% | 2661.85 |
| `ALL_CONDITIONS` | **Ours_v5.1** | 92.6% | 88.8% [84.8%, 91.8%] | 95.8% | 94.7% | 92.3% | 93.5% | 8.26 |
| `ALL_CONDITIONS` | Jaralyzer_CPG_ICSE2026 | 83.3% | 80.7% [76.0%, 84.7%] | 96.9% | 97.0% | 81.4% | 88.5% | 2698.49 |
| `ALL_CONDITIONS` | PPT4J_ICSE2024 | 79.4% | 55.0% [49.4%, 60.4%] | 69.2% | 63.9% | 70.5% | 67.1% | 2673.66 |
| `ALL_CONDITIONS` | jNorm_MethodHash | 71.7% | 70.4% [65.1%, 75.2%] | 98.2% | 96.5% | 70.5% | 81.5% | 2698.49 |

### Exact Two-Sided McNemar Significance Tests (`Ours_v5.1` vs SOTA Baselines on `ALL_CONDITIONS`)

| Comparison | Overall Wins (`Ours` vs `Base`) | Exact `p`-value (Overall) | Decided Wins (`Ours` vs `Base`) | Exact `p`-value (Decided) |
|---|---:|---:|---:|---:|
| `Ours_v5.1_vs_PPT4J_ICSE2024` | 119 vs 14 | `0.00e+00` | 62 vs 3 | `2.48e-15` |
| `Ours_v5.1_vs_Jaralyzer_CPG_ICSE2026` | 26 vs 1 | `4.17e-07` | 0 vs 0 | `1.0000` |
| `Ours_v5.1_vs_jNorm_MethodHash` | 57 vs 0 | `0.00e+00` | 0 vs 0 | `1.0000` |

---

## 7. Honest Limitations & Threat-to-Validity Summary

1. **Commit-Reference Bottleneck (Study 1):** On-demand bytecode proof synthesis requires a resolvable fix commit/PR/GitBox patch touching Java method bytecode; advisories lacking commit links or modifying only non-Java config/XML/pom files cleanly abstain (`in_triage`) rather than guessing.
2. **Unauthenticated External API Rate Limits:** Without a `GITHUB_TOKEN`, GitHub REST API (`api.github.com/advisories`) caps unauthenticated calls at 60/hr and NVD API v2.0 throttles burst requests; running with `GITHUB_TOKEN` unlocks higher multi-channel commit recovery.
3. **Watchlist Scope vs Reverse-Shadowing:** Shaded-component recovery (`hunt` / `scan-image`) discovers dependencies indexed in `norm_watchlist_prod.db` (`2,212` GAs); unindexed clean upstreams embedded inside indexed OSV fat-JARs can cause reverse-shadowing FPs (~2.4% on clean controls), mitigated by indexing high-in-degree ecosystem hubs.
4. **Per-Archive vs Whole-Container Reachability (Study 4):** Single-JAR CHA reachability accurately traces call chains inside Spring Boot / shaded fat-JARs (`13/22` REACHABLE in Study 3), while multi-JAR `/lib/*.jar` container classpaths conservatively emit `LIBRARY_API_EXPOSED` (0 `UNREACHABLE` in Study 4) rather than unsafely clearing cross-JAR library APIs.
5. **Direct Verification Caveat (Study 3 Dossier):** Independent `zipfile` + JVM classfile verification confirmed all `22/22` Study 3 silent findings exist as hidden bytecode inside the published JARs, with `21/22` (`95.5%`) showing pure `N vulnerable, 0 fixed` matches and `1/22` (`org.apache.ratis:ratis-thirdparty-misc:1.1.1 -> io.netty:netty-all CVE-2019-16869`) showing a mixed triplet vote (`1 vulnerable, 6 fixed`, explicitly flagged as borderline modern-Netty drift in the dossier).
6. **ProGuard Obfuscation vs Optimization:** Study 5 `C4_proguard_opt` benchmarks ProGuard bytecode optimization (`-dontshrink -dontobfuscate`); under aggressive identifier obfuscation (`-obfuscate`), our statistical binomial obfuscation detector triggers conservative abstention (`in_triage`) to prevent false-negative clears.
