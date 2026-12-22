# Re-run of the published studies after fixing the known defects

Run on 2026-12-22. The published files in `pilot/results/` were not changed; the re-run outputs are in `pilot/results/after_fix/` (`old`, `new` for Round 1, `fix2` for Round 2).

**All of these sets are development data.** The defects were found and fixed while looking at them, so they cannot replace a new frozen test.

The work had two rounds. **Round 1** fixed D1 and D2 and re-ran every affected study; it exposed four more defects. **Round 2** fixed those four and re-ran only the studies they can change. **Quote Round 2 where it exists**, and Round 1 for the rest.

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
| 1,000 CVEs | usable signatures | 165 | 202 | 212 |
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

Replace `new` with `old` for the committed code or `fix2` for Round 2, and `s1` with another study name (listed at the top of the script). Compare with `pilot/rerun_compare.py` (add `--fix2` for Round 2). The JAR chosen for each corrected Docker alert is in `pilot/results/after_fix/fix2/s4_jar_choice.json`. The sandboxes in `pilot/work/rerun_after_fix/` are not in git.
