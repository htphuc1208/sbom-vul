# Re-run of the published studies after fixing the known defects

Run on 2026-12-22, with later runs on 2026-12-23. The published end-to-end and census files in `pilot/results/` were not changed; the re-run outputs are in `pilot/results/after_fix/` (`old`, `new` for Round 1, `fix2` for Round 2, `audit` for the current code).

**For the current code, quote the [last run](#added-23-dec-2026-end-to-end-study-with-the-audit-findings-fixed).** The older rounds below show how each fix changed the numbers.

**All of these sets are development data.** The defects were found and fixed while looking at them, so they cannot replace a new frozen test.

The first day had two rounds. **Round 1** fixed D1 and D2 and re-ran every affected study; it exposed four more defects. **Round 2** fixed those four and re-ran only the studies they can change.

## Round 2: all known defects fixed

| ID | Defect | Fix |
|---|---|---|
| D2b | A missing class counted as proof of safety without checking the installed version | The official release of the installed version must contain the class. If that release cannot be read, *needs review* |
| D3 | References mixed build variants (`.jre8` with `.jre11`, `-jre` with `-android`) | References are paired within one variant, and another build of the fixed release is never used as the vulnerable one |
| D4 | The Docker study judged a JAR holding another version of the library | The JAR must hold the alerted version; if none does, the alert is left out |
| D5 | A download that was cut off was kept as complete | Size and ZIP structure are checked, with retries. A damaged cached JAR is replaced |

D4 was wider than Round 1 reported: **37 of 333 Docker alerts** had examined another version, not only 5.

| Study | Measure | Published | Round 1 | Round 2 |
|---|---|---:|---:|---:|
| Docker alerts | confirmed / cleared / review | 190/14/129 | 212/9/112 | **229/0/103** |
| Docker hidden, 407 | confirmed / cleared / review | 66/39/302 | 81/33/293 | **83/33/291** |
| | confirmed and missed by all scanners | 21 | 23 | **24** |
| Uber-JARs, 159 checks | confirmed / cleared / review | 24/11/124 | 28/8/123 | **33/12/114** |
| | confirmed and missed by all 3 scanners | 22 | 26 | **31** |
| Blind 120-CVE | accuracy when decided | 96.1% | 96.1% | 96.1% (73/76) |
| Red Hat trial, 173 rows | verdicts changed | - | - | 0 |

Docker alerts total 332 in Round 2: no JAR in the SonarQube image declares `log4j-api 2.25.4` or carries it in its file name, so that alert is left out.

**What happened to the 9 alerts Round 1 still cleared**

| Alert | Round 2 |
|---|---|
| Solr Guava 30.1.1, CVE-2023-2976 and CVE-2020-8908 | affected |
| Solr jackson-core 2.17.2, CVE-2026-89407 | affected |
| Keycloak and dependency-track mssql-jdbc 12.8.1, CVE-2025-59250 | affected |
| SonarQube jakarta.mail 2.0.1, CVE-2025-7962 | affected |
| Kafka netty-common 4.1.111, CVE-2025-25193 | needs review |
| WebGoat XStream 1.4.5, CVE-2017-7957 | needs review |
| SonarQube log4j-api 2.25.4, CVE-2026-49844 | left out |

**Consequence for the thesis:** on these official images the tool removes **no** scanner alert. What it supports there is confirmation (229 of 332 alerts, 69%) and finding hidden vulnerable libraries (24). Evidence for removing alerts has to come from vendor builds such as Red Hat.

Most of the gain in confirmed cases comes from one advisory, Guava CVE-2026-102554: its fix is listed as `33.7.2`, which exists on Maven only as `33.7.2-jre` and `33.7.2-android`. Before D3 was fixed, no signature could be built for it.

**One of the 3 blind-benchmark errors is an error in the advisory.** GHSA-xfg6-62px-cxc2 (PostgreSQL) names 42.2.8 as fixed. In 42.2.8 and 42.2.9 the patched method is identical to vulnerable 42.2.7, while 42.2.28 is identical to the patched 42.3.9. The tool's *affected* is right. The table keeps the published label.

**Why the other studies were not repeated:** for every CVE in the 1,000-CVE, 120-CVE and Debian studies that has a signature, the old and new code choose the same references, and these studies run with the class-absence rule off. The end-to-end and method studies pass no installed version, and that path is unchanged.

**Not checked by hand:** the 33 hidden Docker findings and 12 uber-JAR findings still cleared.

## Added 23 Dec 2026: four more defects (D6-D9)

The exploit-backed labels exposed four more defects after Round 2; they are described in [the thesis guide](RND_GUIDE_THESIS.md#11-defects-in-the-method). Only two studies were run again with all of D1-D9 fixed:

| Study | Result |
|---|---|
| Red Hat trial, 173 rows | 3 verdicts changed. `httpclient5 5.5.2.redhat-00002` goes from *patched* to *needs review* (D9). `undertow-core 2.2.13.SP2-redhat-00001` / CVE-2021-3859 and `hibernate-reactive-core 3.1.12.Final-redhat-00001` go from *needs review* to *patched* (D7). The total on the 28 verified backports stays 17 |
| Exploit labels, 82 development CVEs | CVEs with an answer: 41 before D6-D8, 50 after. D9 changed none of the 364 answers |

**The other studies on this page were not repeated.** D6 and D9 can only move cases to *needs review*. D7 and D8 can add signatures, so coverage there may now be higher.

## Added later on 23 Dec 2026: patch finding (D10-D16)

Seven more defects, all in finding the fix or reading weak evidence, are described in [the thesis guide](RND_GUIDE_THESIS.md#11-defects-in-the-method). Run again with all of D1-D16 fixed:

| Study | Result |
|---|---|
| Exploit labels, 82 development CVEs | CVEs with an answer: 50 before, **64** after. Undisputed releases answered: 182 before, **237** after, all correct. Two correct "safe" answers (`log4j-core` 2.3.2 and 2.24.1) are now *needs review* |
| Red Hat trial, 173 rows | [12 verdicts changed](../pilot/results/redhat_tool_trial_patch_finding.csv). The 28 verified backports: 20 recognised (17 before), 4 wrongly *affected* (unchanged), 4 *needs review*. On 57 vulnerable builds: 47 confirmed (43 before), 10 *needs review*, **0 cleared**. Two correct *affected* answers outside those 85 became *needs review* |
| Vul4J, 311 files | No verdict changed. The patch is given there, so only the verdict rules are tested |

**The other studies on this page were not repeated.** Their coverage would probably be higher now, because more fixes are found. D16 can move a *vulnerable* answer to *needs review* there.

## Added 23 Dec 2026: end-to-end study with the audit findings fixed

The [pipeline audit](PIPELINE_CORRECTNESS_AUDIT.md) found further defects. F-01 to F-05, F-14, F-15 and F-20 were fixed, which makes the "safe" rules stricter. These studies were run again with that code (all real scanner runs repeated: OSV-Scanner, Trivy and Grype):

| Set (final output, the same on all three scanners unless named) | Measure | Published | Round 1 | Current code |
|---|---|---:|---:|---:|
| **79 development JARs** (37 vulnerable, 42 clean) | TP/FP/FN/TN/review | 37/0/0/42/0 | 37/0/0/38/4 | **37/0/0/34/8** |
| **30 JARs** (part of the 79, with their own reference database) | TP/FP/FN/TN/review | 11/0/0/19/0 | 11/0/0/19/0 | **11/0/0/19/0** |
| The same 30, with the real versions removed from the database | OSV-Scanner and Grype | 11/1/0/18/0 | 11/1/0/18/0 | **11/1/0/18/0** |
| | Trivy | 10/0/1/19/0 | 11/0/0/19/0 | **11/0/0/19/0** |
| **17 blind JARs** (10 vulnerable, 7 clean) | TP/FP/FN/TN/review | 10/1/0/6/0 | 10/1/0/6/0 | **10/1/0/5/1** |
| Hidden libraries recovered | 79 JARs / 17 JARs | 52/52, 9/9 | 52/52, 9/9 | 52/52, 9/9 |

- **No vulnerable JAR is called safe**, and none is missed.
- **Fewer clean JARs are confirmed.** Four more of the 79 go to *needs review*: the patched Debian builds of `commons-collections` and `protobuf`, a Tika JAR, and `shade_io_2_6_min_unused`. On the 17 blind JARs it is the patched Debian build of `commons-fileupload`.
- **The VEX files now remove fewer wrong alerts.** On the 79 JARs, an SBOM without separate VEX files leaves 6 wrong alerts. VEX removes 3 of them (`jackson-databind`, `commons-io` and `gson` from Debian); the other 3 stay visible, marked for review. Before the audit fixes it removed 5. On the 17 blind JARs it now removes neither of the 2 wrong alerts: one is marked for review, the other is still reported as vulnerable.
- *Needs review* is not counted as a false alarm in the table, so "0 false alarms" on the 79 JARs does not mean that no alert is left.

**Significance on the 17 blind JARs** (McNemar, two-sided; one JAR is left out because the tool now gives no verdict on it): against Syft 8 to 0, p = 0.0078; against Unshade 7 to 0, p = 0.016; against the CENTRIS-style baseline 0 to 0, p = 1.0. Before: 0.0039, 0.0078 and 1.0.

**What this study does not show.** The CVE to check is given to the tool, and the reference database nearly always holds the real version. It measures the verdict and the exported SBOM and VEX, not whether the tool finds the CVE by itself (audit finding F-10). Apart from the test with versions removed, the three scanners agree on every JAR, so they are not three independent confirmations. All three sets have been used for fixing defects.

### Other studies with the same code

| Study | Measure | Last quoted | Current code |
|---|---|---:|---:|
| Method, 107 variants | TP/FP/FN/TN/review | 72/0/0/26/9 | **72/0/0/16/19** |
| Exploit labels, 82 development CVEs | CVEs with a signature | 64 | **64** |
| | undisputed releases answered, correct | 237/342, 237 | **231/342, 230** |
| | vulnerable releases called safe | 0/113 | **0/115** |
| Red Hat, 28 verified backports | patched / wrongly affected / review | 20/4/4 | **17/2/9** |
| Red Hat, 57 vulnerable builds | confirmed / cleared / review | 47/0/10 | **49/0/8** |
| Debian, 34 pairs | pairs with a signature | 17 | **25** |
| | vulnerable JARs: confirmed / called safe / review | 13/0/21 | **20/0/14** |
| | patched JARs: recognised / wrongly affected / review | 13/0/21 | **13/1/20** |
| Uber-JARs, 159 checks | confirmed / cleared / review | 33/12/114 | **38/8/113** |
| | confirmed and missed by all 3 scanners | 31 | **34** |
| Docker alerts, 332 | confirmed / cleared / review | 229/0/103 | **234/0/98** |
| Docker hidden, 407 | confirmed / cleared / review | 83/33/291 | **97/10/300** |
| | confirmed and missed by all scanners | 24 | **31** |

- **Debian** gains from the better patch finding (D10-D16) and from reading every fix commit. Four pairs are newly recognised as patched and four earlier ones now need review, among them `commons-lang3 3.17.0-1+deb13u1`, which the slides used as an example. The false alarm is `jetty9 9.4.50-4+deb12u2` / CVE-2023-36478: 7 methods equal the fixed release and 1 equals the vulnerable one.
- **Uber-JARs and Docker:** the 34 uber-JAR findings are 30 different pairs of JAR and CVE, because `protobuf-java` and `protobuf-javalite` share code. The candidate CVEs are those of the published run. F-06, fixed after these runs, makes `scan-image` list more of them, so a new scan would find more to check.
- **Repeated once** after the first pass, because some patch downloads fail the first time: Debian did not change, one uber-JAR check went from *needs review* to *patched* (`nacos-client 3.3.1`, `protobuf-java` / CVE-2024-7254); no Docker verdict changed.
- **Not repeated:** the 1,000-CVE and the two 120-CVE studies. Their numbers belong to Round 1.

Per-case files: `pilot/results/after_fix/audit/`, [Red Hat](../pilot/results/redhat_tool_trial_after_audit.csv), [exploit labels](../pilot/results/exploit_eval_dev.csv).

## How to read the Round 1 columns

| Column | Meaning |
|---|---|
| Published | Numbers already in the reports |
| Old | The committed code, run again today |
| New (Round 1) | The code with D1 and D2 fixed, run today on the same inputs and the same OSV snapshot |

**The effect of the fix is New minus Old, not New minus Published.** Many downloads failed in the original run. In the 1,000-CVE study, 37 of the 47 extra signatures come from downloads that now work, and 10 from the fix.

## Round 1 results

| Study | Measure | Published | Old | New |
|---|---|---:|---:|---:|
| 1,000 CVEs | usable signatures | 165 | 201 | 211 |
| | accuracy when decided | 96.2% (279/290) | 96.7% (350/362) | 97.3% (354/364) |
| | decided / tested | 290/306 | 362/383 | 364/390 |
| | errors left after excluding wrong test labels | 5 | 5 | 5 |
| 120-CVE benchmark | usable signatures | 43 | 46 | 48 |
| | accuracy when decided | 94.9% (75/79) | 95.5% (84/88) | 97.6% (83/85) |
| Blind 120-CVE | usable signatures | 39 | 41 | 45 |
| | accuracy when decided | 96.1% (73/76) | 96.2% (77/80) | 96.1% (73/76) |
| | needs review | 1/77 | 1/81 | 5/81 |
| Debian, 34 pairs | patched, cleared | 9 | 14 | 13 |
| | vulnerable, confirmed | 8 | 13 | 13 |
| | wrong verdicts | 0 | 0 | 0 |
| Uber-JARs, 159 checks | confirmed / cleared / review | 24/11/124 | 29/17/113 | 28/8/123 |
| | confirmed and missed by all 3 scanners | 22 | 27 | 26 |
| Docker alerts, 333 | confirmed / cleared / review | 190/14/129 | 200/14/119 | 212/9/112 |
| Docker hidden, 407 | confirmed / cleared / review | 66/39/302 | 70/45/292 | 81/33/293 |
| | confirmed and missed by all scanners | 21 | 23 | 23 |

TP/FP/FN/TN for the labelled sets (last figure = needs review, where the study reports it):

| Study | Published | Old | New |
|---|---:|---:|---:|
| End to end, 30 held-out JARs | 11/0/0/19 | same | same |
| End to end, 30 held-out, exact versions removed (OSV) | 11/1/0/18 | same | same |
| End to end, 17 blind JARs | 10/1/0/6 | same | same |
| End to end, 79 JARs (OSV, Trivy and Grype alike) | 37/0/0/42/0 | same | 37/0/0/38/4 |
| Method, 107 variants | 72/0/0/26/9 | same | same |
| Method, unseen versions | 42/4/0/37/0 | 44/4/0/40/1 | 45/2/0/38/3 |
| Method, 79 JARs | 37/0/0/42/0 | same | 37/0/0/32/10 |

## What Round 1 changed

- **More signatures, slightly better or equal accuracy.** No study lost accuracy by more than 0.2 points against the old code.
- **More cautious.** Fewer cases are called safe. On the 79 JARs, 10 clean controls move from *clean* to *needs review* at method level, and 4 of them also end to end. Nine do not contain the library at all (Tika, Flink, Hadoop). The tenth, `shade_text_1_9_min_unused`, holds a stripped part of Commons Text 1.9. It goes to review only because the evaluation script does not pass the library version; with `1.9` supplied, as Studio and the CLI do, it is cleared correctly.
- **One correct answer lost on Debian:** http2-hpack / CVE-2023-36478 moves from *cleared* to *needs review*.
- **End to end:** no decision changed on the held-out and blind sets. On the 79 JARs only the 4 cases above changed, and the libraries recovered stay at 52.

## Problems Round 1 exposed (1-4 are fixed in Round 2)

1. **The D2 fix is incomplete.** R4 now checks that some vulnerable release of the branch contained the class. It does not check the *installed* version. Still wrongly called safe: Kafka `netty-common 4.1.111` / CVE-2025-25193 (the JAR is identical to the official vulnerable release) and WebGoat `XStream 1.4.5` / CVE-2017-7957.
2. **Build variants are mixed.** `mssql-jdbc 12.8.1` / CVE-2025-59250 was compared with `12.8.2.jre8`, a fixed release, as the "vulnerable" reference (Keycloak and dependency-track).
3. **The Docker study sometimes examined the wrong JAR.** It picks a JAR by library name, not version. This affects 5 cleared alerts (37 alerts in total): Guava (2) and jackson-core on Solr, jakarta.mail and log4j-api on SonarQube.
4. **A truncated download is accepted as complete.** In the original cache, `activemq-core 5.7.0` and one patch file were cut off.
5. **Some test labels are wrong.** For example ActiveMQ 5.17.0, Opencast 8.0 and MariaDB 3.4.0 were tested as "fixed", but the advisory lists them as vulnerable. `pilot/rerun_label_audit.py` lists every case.

**Problems 1-3 cover all 9 Docker alerts that are still "cleared", so none of them holds up. Do not use the published "14 alerts cleared" figure.** Round 2 confirms this.

## Limits of the comparison

- `bytecode.py` is the same in Old and New but differs from the v5.1 freeze. That accounts for the change in cross-JDK class invariance from 82.6% (published) to 81.4% (both re-runs).
- Studies that built signatures were repeated until verdicts stopped changing. The only downloads still arriving at the end were rate-limited GitHub and NVD advisory lookups.
- The 120-CVE benchmarks were pinned to the CVEs in the published files, because the sampling no longer draws the same ones.
- The Vul4J studies were not repeated: they run with R4 off and are given their reference JARs, so neither defect touches them.

## Reproduce

```bash
.studio-venv/bin/python pilot/rerun_after_fix.py new s1
```

Replace `new` with `old` for the committed code, `fix2` for Round 2 or `audit` for the current code, and `s1` with another study name (listed at the top of the script). Each name is a folder with a copy of the code in `pilot/work/rerun_after_fix/`. Compare with `pilot/rerun_compare.py` (add `--fix2` for Round 2 or `--audit` for the current code). The JAR chosen for each corrected Docker alert is in `pilot/results/after_fix/fix2/s4_jar_choice.json`. The sandboxes in `pilot/work/rerun_after_fix/` are not in git.
