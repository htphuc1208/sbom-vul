# R&D guide: rebuilding this project as a graduation thesis

Written 2026-12-22, last updated 2026-12-23. Work through the stages in order. Each stage ends at a **gate**: do not start the next one until the gate passes.

Evidence used here: the reports in `docs/`, the raw files in `pilot/results/`, and a new exploratory trial of your tool on Red Hat builds (`pilot/redhat_tool_trial.py`, run 2026-12-22), and one frozen test on exploit-backed labels ([section 4.4](#44-main-test-exploit-backed-labels)).

---

## 0. The thesis in one page

**Claim to defend**

> A version number does not prove which code is inside a JAR. For Java artifacts separated from their package manager, a tool that reads bytecode, and refuses to answer when evidence is missing, finds vulnerable libraries that metadata scanners miss and removes alerts they raise wrongly.

**Working title:** *Evidence-based SBOM recovery and vulnerability verification for Java binaries*
(Khôi phục SBOM và xác minh lỗ hổng dựa trên bằng chứng bytecode cho phần mềm Java)

**The two failures**

| Failure | Example | Strongest evidence you own |
|---|---|---|
| **Hidden:** the library is there, the scanner cannot see it | Netty inside `flink-shaded-netty` | 162 embedded components without Maven metadata; Syft, Trivy and OSV-Scanner identified 0 |
| **Mislabelled:** the library is patched, the scanner still alerts | `netty-codec-http2 4.1.121.Final-redhat-00003` | 28 bytecode-verified Red Hat backports; Trivy, Grype and OSV-Scanner alerted on all 28 |

**Contributions, stated at the size the evidence supports**

1. **Measurement.** Where Java scanners fail and where they do not, including a negative result: with intact Debian package data, Trivy and Grype were right on 34/34 pairs.
2. **Method.** Patch signatures built automatically from the release pair around a fix, without compiling source, giving a three-state verdict: *affected*, *patched*, *needs review*.
3. **System.** Every verdict traces back to classes, methods and hashes, and is exported as SBOM + VEX that existing scanners accept.

Do not claim that hashing, normalization, origin matching or call-graph analysis are new. They come from Unshade, jNorm, CENTRIS, Jaralyzer and CHA. Your own table in [khao_sat_pipeline_tai_su_dung.md](khao_sat_pipeline_tai_su_dung.md) already separates borrowed from original; put it in the thesis.

---

## 1. Fix these before showing any number

These are the points a careful committee member could use to discredit the whole thesis.

### 1.1 Defects in the method

**Status (23 Dec 2026): D1-D16 are fixed in code**, with regression tests in [test_branch_and_absence_rules.py](../studio/tests/test_branch_and_absence_rules.py) (D1-D9) and [test_patch_finding.py](../studio/tests/test_patch_finding.py) (D10-D16). A later [audit of the whole pipeline](PIPELINE_CORRECTNESS_AUDIT.md) found more; its findings F-01 to F-06, F-14, F-15 and F-20 are fixed too ([below](#audit-of-the-whole-pipeline)). Which results belong to which code:

| Result | Code with these defects fixed |
|---|---|
| Main test and the comparison with Jaralyzer | D1-D8 (commit `2c49b09`) |
| Exploit-label development set, Red Hat, Debian, uber-JARs, Docker, the three end-to-end sets, 107 method variants | D1-D16 and the audit findings, except F-06. That one was fixed later, changes only how `scan-image` and Studio look up CVEs, and moves none of these verdicts |
| Vul4J | D1-D16 (no verdict changed) |
| Every other study, see [the re-run report](RERUN_AFTER_FIX_2026-12-22.md) | D1-D5 |

**D1 and D2** are described in the last table of this section, as the code was before the first fix. Re-running after them exposed four more defects:

| ID | Defect | Evidence | Fix |
|---|---|---|---|
| **D2b** | R4 checked that *some* vulnerable release of the branch had the class, not the installed version | Kafka `netty-common 4.1.111` / CVE-2025-25193 and WebGoat `XStream 1.4.5` / CVE-2017-7957 were wrongly called safe | The installed version's own official JAR must contain the class; if it cannot be read, *needs review* |
| **D3** | Build variants were mixed when choosing references | `mssql-jdbc 12.8.1` was compared with the fixed `12.8.2.jre8` as "vulnerable" | References are paired within one variant |
| **D4** | The Docker study picked a JAR by name, not version | 37 of 333 alerts examined another version | The JAR must hold the alerted version |
| **D5** | A truncated download was accepted as a complete JAR | `activemq-core 5.7.0` in the original cache | Size and ZIP structure are checked |

With these fixed, the Docker study clears **no** alert: 229 of 332 are confirmed and 103 need review (current code: 234 and 98). The published "14 cleared" were all wrong or unproven, so remove that figure everywhere.

The exploit-backed labels then exposed four more. D6-D8 came from the development part, D9 from the main test itself:

| ID | Defect | Evidence | Fix |
|---|---|---|---|
| **D6** | A release that became vulnerable again after an earlier fix was cleared, because that earlier fix is in it | `XStream 1.4.10` / CVE-2013-7285 | *Needs review* (rule R6) |
| **D7** | Version names in an advisory were not matched to the names Maven uses | The fix `4.1.44` is published as `4.1.44.Final` | Names are mapped before looking for the release |
| **D8** | Fix commits recorded only in SAP Project KB were reported as "no fix commit" | - | Project KB is searched too. Cite Ponta et al., MSR 2019 |
| **D9** | The class fallback (rule R3) cleared a JAR because one small class equalled the fixed release, although the class with the flaw matched nothing | `spring-web 3.2.6` / CVE-2018-11039, a wrong "safe" | R3 clears only if every class the fix changed that is in the JAR is shown to be fixed; otherwise *needs review* |

D6-D8 raised the development CVEs with an answer from 41 to 50 of 82. D9 changed no development answer. It can only turn "safe" into *needs review*, so it also costs some correct answers, such as one Red Hat build ([section 4.1](#41-what-the-red-hat-trial-already-tells-you)).

The main test and Jaralyzer both showed that the tool's weak point is **finding the patch**. The cause of every missing signature in the 82 development CVEs was therefore looked up, which gave seven more defects:

| ID | Defect | Evidence | Fix |
|---|---|---|---|
| **D10** | An advisory that names only another module of the project gave no version range | CVE-2016-4465 names `struts2-core`; the flaw is in `xwork-core` | The range of a sibling module is used if this library also published the fixed version. The report says so |
| **D11** | Only the first commit was tried, and other sources only when the advisory had none | `commons-beanutils` / CVE-2019-10086 | Commits are tried one after another: OSV, GitHub, NVD, Project KB, then the Debian security tracker (new) |
| **D12** | For a pull request, method names were read from the patch's section headers, which name the method *above* the change | `json-smart` / CVE-2021-27568: `extractStringTrim` instead of `extractFloat` | The whole files before and after are compared |
| **D13** | Code in an anonymous class was looked for in the outer class | `spring-integration-zip` / CVE-2018-1261 | Such classes are numbered as `javac` does. They count only by exact match, and a shifted number is no difference |
| **D14** | Using another variable or primitive type was taken for a rename | `commons-compress` / CVE-2018-1324 (`int` to `long`) | Both count as a change; a consistent rename still does not |
| **D15** | A link comparing two whole releases was used like a fix commit | `netty-all` / CVE-2019-20445: a false alarm, seen during this work | Used only when nothing else exists |
| **D16** | A JAR was called vulnerable because one method *resembled* the vulnerable release, although another had the fix | `log4j-core 2.24.1` / CVE-2021-44228, seen during this work | *Needs review*, unless the JAR holds several copies of a class |

**Effect on the development set** ([per case](../pilot/results/exploit_eval_dev.csv), [summary](../pilot/results/exploit_eval_dev.json)):

| | D1-D9 fixed | D1-D16 fixed | Audit findings fixed too (current) |
|---|---:|---:|---:|
| CVEs with a signature | 50/82 (61.0%) | 64/82 (78.0%) | **64/82 (78.0%)** |
| Undisputed releases answered | 182/342 (53.2%) | 237/342 (69.3%) | **231/342 (67.5%)** |
| Correct when answered | 182/182 | 237/237 | **230/231** |
| Vulnerable releases called safe | 0 | 0 | **0/115** |
| Correct, without the releases that built the signature | 92/92 | 114/114 | 107/108 |

- The 15 newly covered library/CVE pairs come from D10 (5), the Debian tracker (4), D12 (2), D14 (2), D11 (1) and D13 (1).
- **Cost:** `log4j-core` 2.3.2 and 2.24.1 were correctly called safe and are now *needs review* (D16). The audit fixes cost nine more correct "safe" answers net (124 to 115) and brought one false alarm: `jackson-databind 2.17.0` / CVE-2020-36518, where a rewritten class still *resembles* the old code.
- Three disputed releases are still answered against their label, as before.
- **Do not present these numbers as a test result.** The fixes were designed on these CVEs. How far they carry over is unknown until the reserve is run.
- **Closed by the audit fixes:** until then, the first commit that gave a signature was used alone, so a JAR with only that part of a fix could be called patched. Now every commit named by the source is read, and a partly fixed JAR is *needs review*.
- **Still open:** only the first source that gives a signature is used. If another source names a further commit, the tool does not see it.
- 18 CVEs are still without a signature: for 13 no public source names the fix commit (4 of them XStream 2021), for 3 the listed commits change no Java method, and for 2 the listed releases do not differ in the changed code.

#### Audit of the whole pipeline

The [audit report](PIPELINE_CORRECTNESS_AUDIT.md) (in Vietnamese) lists 20 findings. Fixed so far:

| Finding | Before | Now |
|---|---|---|
| **F-01** | One verdict per library name went into the VEX file, so a patched copy could hide a vulnerable one | One verdict per name and version; the worst copy decides |
| **F-02** | A damaged or unread part of a JAR was skipped silently | Nothing is called safe when a part was not read |
| **F-03** | A missing class could mean "safe" (rule R4) even when the version was only a guess | *Needs review*. Only `verify --allow-absence-clear`, with a stated version, turns R4 on |
| **F-04** | One method equal to the fixed release was enough for "safe" (rule R2) | Every class the fix changed must be present, and every method of the signature must match |
| **F-05** | Only the first fix commit was read | All of them, as described above |
| **F-14, F-15** | A backport was exported as "protected at runtime"; review notes were attached by CVE alone | It is exported as fixed; notes belong to one library and CVE |
| **F-20** | Trivy dropped alerts at random when the SBOM named the same package twice | The package is named once |

**What this cost** (no vulnerable case is called safe in any row, before or after):

| Data | Measure | D1-D16 | Audit findings fixed too |
|---|---|---:|---:|
| 28 verified Red Hat backports | patched / wrongly affected / review | 20/4/4 | **17/2/9** |
| 107 controlled variants | clean / review, of 35 | 24/11 | **16/19** |
| 79 development JARs, end to end | clean / review, of 42 | 38/4 (scanned with D1-D2 fixed) | **34/8** |
| 17 blind JARs, end to end | clean / wrongly affected / review, of 7 | 6/1/0 | **5/1/1** |

**F-06** was fixed after the runs above. `scan-image` looked up only the CVEs of the best-matching version, so it missed most real ones when the reference database lacks the installed version. It now looks up every CVE of a recognised library, most likely first. On 406 JARs of that kind, recall of the CVE list went from 42% to 88%, at the price of more cases to review. The final rule was chosen after seeing that sample, so it is development data.

Studio had the same gap and now uses the same lookup and rules. On four real JARs run offline with OSV-Scanner only, no earlier alert was lost, and the new ones go to *needs review* (for example `wiremock-standalone 3.13.2`: 18 alerts before, 61 after). CVEs that are unlikely for the guessed version are listed apart and are not exported.

**Still open:** the other findings the report lists as not fixed.

**First two defects**

| ID | Defect | Evidence | Required action |
|---|---|---|---|
| **D1** | Only the first OSV `affected` entry is read (`select_branch_boundary_pairs` in `ondemand.py`; the two advisory-listing functions had the same bug), so other release branches are ignored | 2,230 of 6,129 fixed Maven advisories (36%) have several entries for one library. All 166 resolved CVEs in the 1,000-CVE study used one branch | Merge all entries for the library, then rebuild affected results |
| **D2** | Rule R4 says *not affected* when the patched class is absent (`method_evidence.py`), even if that branch never had the class | Wrong "safe" verdict on MariaDB 3.5.3 / CVE-2026-55858: the signature came from 2.7.x classes that do not exist in 3.x | Return *needs review* unless the same-branch **vulnerable** reference JAR contains the class |

D2 matters most, because a wrong "safe" verdict hides a real vulnerability. It also affects a published figure: **9 of the 14 alerts "cleared" in the Docker study rest on R4**. Two more, Guava 30.1.1 on Solr, came from examining a different JAR (D4).

Merging branches does **not** fix D2. I tested D1's fix in memory and the MariaDB error remained.

**What was re-run**

- **D1:** every study that builds signatures automatically: the 1,000-CVE, Debian, uber-JAR and Docker studies.
- **D2:** the uber-JAR, Docker and end-to-end runs, the method-evidence evaluation, and Studio itself. The Vul4J, Debian and 1,000-CVE studies ran with R4 switched off, so D2 does not touch them.

### 1.2 Claims to correct

| Current claim | What the evidence shows | Write instead |
|---|---|---|
| Independent audit, 50/50 correct; described elsewhere as a manual check | It is an automatic rule. Its POM and path checks accepted a deliberately wrong library in 416 of 1,000 random trials (42%) | Remove until people have labelled the sample (Stage 3) |
| Beats Jaralyzer, p = 4.17e-7 | That counts 311 binaries as independent, but they are variants of 42 CVEs. Per CVE: 7 wins, 1 loss, 34 ties, **p = 0.07**. The authors' own tool was then run. It is ahead on the development CVEs, 13 to 2 (p = 0.007), and on the main test, **10 to 0** of 22 CVEs (p = 0.002), both before D10-D16 | "On 22 unseen CVEs that both tools cover, Jaralyzer gave more correct answers on 10 and our tool on none". See [the comparison](JARALYZER_COMPARISON.md) |
| More accurate than the state of the art | When a verdict is given: yours 95.8%, Jaralyzer-style 96.9%, jNorm 98.2%. Your advantage is answering more often (92.6% vs 83.3% and 71.7%), **but only on Vul4J, where the patch is given**. On the main test the real Jaralyzer answers 83% of the shared releases and yours 29% | "Fewer answers: 22 of 22 correct, against 57 of 62 for Jaralyzer". Do not add "safer": the difference in wrong answers is not significant (p = 0.25) |
| Compared with Jaralyzer | The baseline is your reimplementation (`JaralyzerCpgBench.java`) | "Jaralyzer-style reimplementation" for the old numbers. **Done 22-23 Dec 2026:** the authors' release was run on development CVEs, then once on the main test |
| 42 unseen Vul4J CVEs | 30 were already evaluated before v5.1 was frozen; 12 were new | Report 30 and 12 separately |
| About 325x faster | Your 8.3 ms covers the verdict only. Baseline times include JVM work, and jNorm and Jaralyzer share one timer. Building a signature takes a median of 4.2 s | Report signature-building and checking time separately, for every tool |
| 79 real JARs, F1 = 1.000 | 14 are synthetic and 30 are the earlier held-out set; it is development data | "Development set: 65 released and 14 synthetic JARs" |
| End-to-end test with "zero oracle" | The CVE to look for is given to the tool, and its reference database nearly always holds the real version (F-10). The three scanners give identical results, so they are not three confirmations | "Given the CVE, the exported SBOM and VEX make three scanners report it correctly". Say that finding the CVE is not tested |
| Algorithm frozen before testing | The v5.1.2 check fails, the frozen `bytecode.py` is not in git, and code and results arrived in one commit | Say it only for the exploit-label test, whose code is commit `2c49b09` (section 4.4). Never for v5.1.2 |
| Docker study: 14 alerts (6.9%) cleared | With every defect fixed, none is cleared: 234 confirmed, 98 need review | "On official images the tool confirms 70% of alerts and removes none"; use Red Hat builds for alert removal |
| Scanners are wrong on Debian backports | Only when the JAR is separated from its package data | Lead with Red Hat; keep Debian as the negative result |

Also explain why recovery on the 79-JAR set is 52/52 in the end-to-end report but 49/52 in the matcher ablation.

**Gate 1 (code half passed):** D1-D16 and the audit findings listed above are fixed with regression tests. The rows above are corrected in the overview, README and slides (last on 23 Dec 2026).

---

## 2. Stage 1: Problem

**Hypothesis H1.** Scanners that rely on metadata fail in both ways on real released artifacts.

**Do**

1. Define the scope: Java JAR/WAR files examined without trustworthy package-manager data. Exclude renamed (obfuscated) code, native code and runtime-generated classes.
2. Describe the user: a security engineer who receives a JAR or image and must decide whether an alert is real.
3. Present both failures with one example each: Flink/Netty and Red Hat Netty.
4. Report the boundary: the Debian 34/34 result, and that in the random Red Hat sample 57 of 58 decidable alerts were **correct** ([label review](KET_QUA_RED_HAT_3_BUOC.md)). The 58 under-represent Keycloak, which Red Hat often patches: over all 186 cases with a JAR, wrong alerts are between 2% (proven in code) and 10% (every unclear case counted as wrong). The need is to separate a minority of wrong alerts, not to mute vendor builds.
5. Credit prior work: Unshade already showed hidden vulnerable libraries are common (899 of 1,808 projects). Your addition is the vendor-backport measurement and its boundary.

**Deliverable:** Chapter 1 and one figure showing both failures.
**Risk:** the 514-JAR set deliberately favours shaded JARs, so 162 is not a Maven Central rate.
**Gate 2: already met** by [kiem_chung_scanner_2026-12-20.md](kiem_chung_scanner_2026-12-20.md). Reuse it.

---

## 3. Stage 2: Solution

**Design principle:** a wrong "safe" is worse than "needs review". Every rule must follow from it.

```text
JAR -> 1. Read and normalize bytecode
    -> 2. Identify libraries            -> component + candidate versions
    -> 3. Check each CVE by method      -> affected | patched | needs review
    -> 4. Export SBOM + VEX + evidence  -> Trivy, Grype, OSV-Scanner
```

| Part | Requirement | Alternative to justify against |
|---|---|---|
| Normalization | Same source built by another JDK should match; a security patch must not disappear | Raw hash, jNorm |
| Identification | Tolerate renamed packages and removed classes; keep a set of versions on ties | Unshade exact match, CENTRIS-style |
| Verdict | Compare with vulnerable **and** fixed references from the same branch | Version range, jNorm hash, Jaralyzer-style |
| Abstention | Missing, mixed or cross-branch evidence gives *needs review* | Always answering |
| Export | Separate VEX per scanner, because scanners ignored patch data inside the SBOM | SBOM only |

**Do**

1. D1-D16 and the serious audit findings are fixed (section 1.1). F-07 to F-13 and F-16 to F-19 are open. The nine curated signatures were rebuilt on 22 Dec 2026 and now carry the proof rule R4 needs. Old and new files gave identical verdicts on 398 local JAR checks. Any other `method_forms.json` built before the fix still lacks that proof. Since the audit, R4 clears nothing unless `--allow-absence-clear` is given.
2. Write the verdict rules as a decision table: input evidence, verdict, reason.
3. ~~Investigate mixed evidence.~~ **Done.** `jackson-databind 2.12.7.redhat-00003` / CVE-2022-42003 matched vulnerable and fixed methods and was called *affected*, although Red Hat says fixed. It holds 3 of the 6 upstream commits. Bytecode cannot tell whether the missing ones belong to the fix, so the answer is now *needs review*.
4. Add versions to the reference database. On the Flink example, most Netty modules were assigned a wrong version because it held only 1-3 versions of each.
5. Stop adding features. Reachability stays secondary: it marked no confirmed Docker alert as unreachable.

**Deliverable:** Chapter 3, the decision table, and one regression test per rule.
**Gate 3:** no rule returns *patched* or *not affected* without positive same-branch evidence, and all tests pass.
**Status:** all tests pass. D9 closed the gap in rule R3, and the audit fixes closed the one in rule R2, which did not check that every changed class is in the JAR. A JAR that holds only some of the fix commits is *needs review*; exact matches on both sides within one commit are still called *affected*.

---

## 4. Stage 3: Experiments

### 4.1 What the Red Hat trial already tells you

The three scanners alerted on all 28 verified backports. Your tool, as shipped:

| Set | Cases | Correct | Wrong | Needs review |
|---|---:|---:|---:|---:|
| Verified backports (should be *patched*) | 28 | **18** | 3 | 7 |
| Red Hat says still affected | 37 | 21 | **1** | 15 |
| Random sample, patched classes unchanged (should be *affected*) | 50 | 33 | 0 | 17 |

With D1 and D2 fixed, these become 17/4/7, 23/**0**/14 and 36/0/14 (correct/wrong/review). The wrong "safe" verdict is gone. One backport moved from *patched* to *needs review* (`httpcore5-h2`), and one from *needs review* to a wrong *affected* (Undertow / CVE-2025-12543, 11 vulnerable and 6 fixed methods). Both belong in the mixed-evidence work of Stage 2.

**With D1-D9 fixed (all 173 rows run again, 23 Dec 2026)** the three rows are still 17/4/7, 23/**0**/14 and 36/0/14, but two backports changed places:

- *Lost:* `httpclient5 5.5.2.redhat-00002` / CVE-2026-64607 goes from *patched* to *needs review*. This is the cost of D9.
- *Gained:* `undertow-core 2.2.13.SP2-redhat-00001` / CVE-2021-3859 goes from *needs review* to *patched*, because D7 now finds the fixed release `2.2.15.Final`.

**With D1-D16 fixed (all 173 rows again, [per case](../pilot/results/redhat_tool_trial_patch_finding.csv))** the rows become **20/4/4**, 21/**0**/16 and 40/0/10. These cases were not used to design D10-D15 (only D16 was checked against them), so they are some evidence that the better patch finding also helps elsewhere:

- *Gained:* three real backports are now recognised (`undertow-core 2.2.23.SP2` / CVE-2022-4492, `netty-codec-http2 4.1.121` / CVE-2025-55163, `jakarta.el 3.0.3` / CVE-2021-28170), and four more vulnerable builds in the random sample are confirmed.
- *Lost:* two ActiveMQ 5.11 builds (CVE-2026-49434), correctly called *affected* before, are now *needs review*. This is the cost of D16.
- Still no vulnerable build is cleared.

**With the audit findings fixed too (all 173 rows again, [per case](../pilot/results/redhat_tool_trial_after_audit.csv))** the rows are **17/2/9**, 23/**0**/14 and 42/0/8. **Quote these**, because they belong to the current code. 13 answers changed:

- *Lost:* three real backports go from *patched* to *needs review* (`undertow-core 2.2.23.SP2` / CVE-2022-4492 and CVE-2023-1108, `vertx-grpc-server 4.5.7` / CVE-2024-8391). In the Undertow builds Red Hat took only a part of the upstream pull request.
- *Gained:* two wrong *affected* answers on backports are now *needs review* (`jackson-databind 2.12.7` / CVE-2022-42003, `undertow-core 2.3.20.SP4` / CVE-2025-12543), and four more vulnerable builds are confirmed.
- Outside these sets, three *patched* answers became *needs review*, and one *needs review* became *affected* (`vertx-core 4.5.22` / CVE-2026-1002, which Red Hat lists as fixed). No vulnerable build is cleared.

**Decision: go.** This is your most convincing experiment, but it is still a pilot:

- Most successes are one library. With the current code, 9 of the 17 are Undertow, and the 17 cover only 7 libraries (as shipped: 9 of 18, 8 libraries).
- **Settled labels (22 Dec 2026).** All 8 "changed" cases in the random sample were re-read against the CVE's own fix: only 1 is a real backport (`camel-sql`), so the old labelling rule was wrong on 7 of 8. With those labels the current code scores 49 *affected*, 8 *needs review* and **0 cleared** on 57 vulnerable cases, and 18 cleared, 2 *affected*, 9 *needs review* on 29 patched cases (D1-D16: 47/10/0 and 21/4/4; D1-D9: 43/14/0 and 18/4/7). The reading was done by an AI assistant: open these 8 cases yourself before writing "manually verified".
- "Verified" labels come from a bytecode comparison related to your method. Red Hat's own statement is the independent label. Against it, on all 76 available "fixed" builds, the shipped tool cleared 30, called 10 affected and left 36 for review. The current code: 30, 12 and 34.
- You have now seen these cases. They are **development data** and cannot be the final test.

### 4.2 Research questions

| RQ | Question | Baselines | Primary measure |
|---|---|---|---|
| **RQ1** | Does it recover hidden libraries without adding false ones? | Syft, Unshade, CENTRIS-style | Recall and precision per JAR |
| **RQ2** | Does it separate patched from vulnerable code? | Trivy/Grype/OSV, jNorm hash, Jaralyzer-style, PPT4J | **False-safe rate**, then coverage and accuracy |
| **RQ3** | Do real scanners give better results with its output? | Scanner alone; SBOM without VEX | Alerts correctly added and removed |
| **RQ4** | What limits coverage, and what does it cost? | - | Share resolved, reasons for failure, time by phase |

**Naming versions.** Studio shows the version a JAR declares ahead of the matcher's own guess. Never use versions shown in Studio to describe the matcher's accuracy.

**RQ1 needs work.** Against simple partial matching your advantage is unproven: on the 17 blind JARs, your method and the CENTRIS-style baseline both recovered 9/9 libraries and both added 7 false components. They agree on all 16 JARs that your method decides; the other one is *needs review* (p = 1.0).

### 4.3 Protocol

1. **Write the plan first:** questions, measures, exclusions and tests, in one committed file.
2. **Freeze:** clean commit, pushed tag, recorded hashes of code and reference database.
3. **Then collect the test set,** excluding every library-CVE pair used so far:
   - *Patched or not:* new vendor builds, limited per library so none dominates.
   - *Hidden libraries:* shaded JARs whose build files declare what they bundle, giving labels independent of your matcher.
4. **Label by hand** whatever has no exploit run behind it. Two people label separately without seeing the tool's answer. Report Cohen's kappa and settle disagreements in writing.
5. **Run once.** Publish failures. If you change code afterwards, that set becomes development data. *This has now happened to the main test.*
6. **Test per CVE or per library,** never per file variant.

**Sample size**

- To claim a false-safe rate below 5% (95% confidence) with zero errors, you need about **60** truly vulnerable cases that receive a verdict. Below 1% needs about 300.
- For p < 0.05 in a paired test, you need at least **6** disagreements, all in your favour.
- About a third of vulnerable cases went to review in the trial, so collect at least 90-100 to get 60 verdicts.

**Ablations, one at a time:** no normalization; no origin rules; no abstention; one branch vs all branches.

**Deliverable:** Chapter 4, one script per table, and a failure analysis.

**Gate 4**

| Result | Action |
|---|---|
| Zero false-safe in at least 60 decided vulnerable cases, and more true backports cleared than any scanner | Claim holds; write it up |
| Any false-safe | Find the rule at fault, fix it, collect a **new** test set |
| Safe, but answers under half the cases | Claim "safe but limited" and make RQ4 the main discussion |
| RQ1 no better than CENTRIS-style | Present recovery as an engineering component; make RQ2 the contribution |

### 4.4 Main test: exploit-backed labels

**Run once, on 22 Dec 2026, with the code of commit `2c49b09`.** The tool had never judged any of its 102 CVEs before.

- **Labels.** They come from a published dataset, not from this project. Its authors ran real exploits against many versions of each library: *Assessing the Cross-Version Applicability of Java Library Vulnerability Exploits*, ASE 2026, [doi:10.5281/zenodo.21702313](https://doi.org/10.5281/zenodo.21702313), CC-BY-4.0.
- **Split.** By CVE: 82 for development, 102 for the main test, 38 in reserve. Development CVEs are those already named in this project.
- **Freeze.** Code, cases, OSV snapshot and reading rules were [hashed first](../pilot/results/exploit_eval_freeze.json). The run was repeated twice only because GitHub requests had failed; the files of every attempt are kept.

| Measure | Result | 95% interval |
|---|---:|---:|
| CVEs with an answer | 55/102 (53.9%) | 44.3-63.3% |
| **Vulnerable, but called safe** | **0/37** | 0-9.4% |
| The same, counting the Spring case below | **1/38 (2.6%)** | 0.5-13.5% |
| Not vulnerable, but called vulnerable | 1/52 (1.9%) | 0.3-10.1% |
| Releases decided, for CVEs with a signature | 89/113 (78.8%) | 70.3-85.3% |
| Releases decided, all undisputed cases | 193/409 (47.2%) | 42.4-52.0% |

All rows except the first and last count only *independent* releases, meaning those the signature was not built from. The Spring row adds one disputed case.

**Always report these with the numbers**

1. **One real wrong "safe".** `spring-web 3.2.6` / CVE-2018-11039 is in the disputed group, because the sources disagree about it. The bytecode shows that it is vulnerable. The cause was D9.
2. **The target was missed.** The plan asked for 60 CVEs with an answer; there are 55.
3. **The numbers belong to the frozen code only.** D9-D16 and the audit findings were fixed after seeing this result. Do not write that the fixed version passed this test.

**Why 47 CVEs got no answer:** no fix commit found (20), no usable version pair (11), the fix changes no method (10), no distinguishing method (3), JAR unavailable (2), no advisory (1).

**Failures to discuss**

- **False alarm:** `armeria 0.98.5` / CVE-2021-43795 is older than the flaw, but 7 of its methods equal the vulnerable release. Comparing methods alone cannot tell these apart.
- **Disputed cases:** 23 are reported separately until two people have read them. Among them, `bsh 2.0b6` / CVE-2016-2510 was also called safe against its label. The advisory names 2.0b6 as the fix, so the label is probably wrong. `delight-nashorn-sandbox 0.1.5` / CVE-2021-40660 was called vulnerable against its label, and the GitHub advisory agrees with the tool.

**What Gate 4 says now:** the row "any false-safe" applies. The rule was found and fixed, so what is missing is a new test set. The reserve (38 CVEs from only 6 library groups) is still unseen, but it is weak evidence on its own. Use it once, after a second freeze, when no more rule changes are planned. It is also the only unseen data for the better patch finding (D10-D16) and the stricter "safe" rules from the audit.

Files: [per-case answers](../pilot/results/exploit_eval_test_main.csv), [summary](../pilot/results/exploit_eval_test_main.json), [label rules and hashes](../pilot/results/exploit_labels_lock.json).

---

## 5. Stage 4: Application

**Hypothesis H4.** A reviewer can trace a verdict back to its evidence without the author's help.

**Do**

1. Keep the three pages: runs, new analysis, results. Add no dashboards.
2. Use three demo cases:
   - Hidden and vulnerable: Flink/Netty. The scanners go from silent to alerting.
   - Patched: a Red Hat build that the re-frozen version clears, for example a Quarkus or Undertow case. The alert disappears.
   - *Needs review*: show the tool refusing to guess. This is the most persuasive one.
3. Run a small usability check: 3-5 classmates explain one verdict using only the screen. Record success and time.
4. Package it: Docker Compose, an offline demo dataset, API documentation and an install guide. Your supervisor's checklist also asks for a deployment (C.5), a user guide (R.4) and a demo video (P.1).

**Gate 5:** a clean machine reproduces all three cases offline from the written instructions.

---

## 6. Stage 5: Report

Write in this order: experiments, method, problem, related work, conclusion, abstract.

| Chapter | Content | Main source |
|---|---|---|
| 1. Introduction | Two failures, scope, claim, contributions | Scanner verification report |
| 2. Background | SBOM, VEX, shading, backports; comparison table | Survey of core papers |
| 3. Method | Four steps, decision table, abstention | Methodology report |
| 4. Evaluation | RQ1-RQ4, failures, threats to validity | New frozen test |
| 5. System | Architecture, evidence trail, demo cases | Handover document |
| 6. Conclusion | Answers, limits, future work | - |

**Rules**

- Every number names its dataset, unit, tool version and source file.
- Always report coverage beside accuracy.
- Label development and test results differently.
- State the largest limit plainly: signatures were built automatically for 21.1% of 1,000 sampled CVEs (16.5% in the published run, where many downloads had failed).

**Gate 6:** someone else can regenerate every table from the repository.

---

## 7. Stage 6: Defense

**Story:** a scanner says "safe" about Flink and is wrong; it says "vulnerable" about a Red Hat build and is wrong. Both come from trusting a label. We read the code, and say so when we cannot tell.

| Likely question | Answer |
|---|---|
| What is new? Unshade and Jaralyzer exist. | Unshade needs an exact class match and does not check patches. Jaralyzer checks patches but produces no SBOM/VEX. We build signatures from release pairs without compiling, abstain when unsure, and feed existing scanners. |
| Don't scanners already handle backports? | Yes, with intact Debian package data: 34/34. Not for vendor Maven builds: 28/28 false alerts. |
| Are you more accurate than Jaralyzer? | No. We ran the authors' tool once on 22 unseen CVEs, and it gave more correct answers on 10 of them; ours on none. Its patches were collected by hand, while ours are found automatically, and we had no signature for 9 of the 22. When our tool did answer, it was right 22 times out of 22 (Jaralyzer: 57 of 62), but that sample is too small to claim that it is safer. |
| 21% coverage is low. | Yes. In the published run (16.5%), 41% of advisories had no fix commit and 18% changed no Java method. Those cases go to review instead of being guessed. |
| What if the tool wrongly says "safe"? | That is our primary measure. In the frozen test it happened in 1 of 38 decided vulnerable releases (Spring, 95% interval 0.5-13.5%). We traced it to one rule and restricted that rule. The fixed version still needs a new test set. |
| How do you know the labels are right? | In the main test, from exploits that other researchers ran, not from us. For Red Hat, from vendor statements and code reading by an AI assistant. *(Add two independent human readers before saying more: 23 disputed cases are waiting.)* |

**Gate 7:** two timed rehearsals, one with someone told to attack the results.

---

## 8. Order of work

| # | Task | Depends on |
|---|---|---|
| 1 | ~~Fix D1-D16 and audit findings F-01 to F-06, with regression tests~~ **Done**. Left: decide which of the open audit findings (F-07 to F-13, F-16 to F-19) to fix before the freeze | - |
| 2 | ~~Correct the claims in section 1.2: overview, README, video script, slides~~ **Done** | - |
| 3 | ~~Re-run every study that used on-demand signatures~~ **Done** for D1-D5. With the current code: the development labels, Red Hat, Debian, uber-JARs, Docker, the end-to-end sets and the 107 variants. Not repeated: the 1,000-CVE and 120-CVE studies | 1 |
| 4 | ~~Commit the evaluation plan and the freeze~~ **Done** for the main test (commit `2c49b09`, no tag). Freeze again, with a tag, before the reserve | 1, 3 |
| 5 | ~~Build the exploit-backed test set~~ **Done.** Left: two people read the 23 disputed cases; collect new cases | 4 |
| 6 | ~~Run once; analyse failures~~ **Done** for the main test (section 4.4). Left: one run on unseen data with the fixed code | 5 |
| 7 | Prepare the demo cases and packaging | 1 |
| 8 | Write, starting with the experiments chapter | 6 |
| 9 | Slides and rehearsals | 8 |

**Schedule check.** The supervisor's guide lists project defenses on 4-17 January 2027 and graduation defenses on 18-24 January 2027. If you defend this term, do tasks 1-4, run a smaller labelled test, and present RQ1 as preliminary. If your graduation thesis is next term, use the full plan.

**Cut first if time runs short:** reachability, obfuscation, more Docker images, UI features.
**Never cut:** the claim corrections, the frozen test, the failure analysis.

---

## Appendix: reproduce the Red Hat trial

It needs the cached JARs in `pilot/work/redhat/jars` and network access.

```bash
.venv/bin/python pilot/redhat_tool_trial.py
```

Per-case results: [before the fixes](../pilot/results/redhat_tool_trial.csv), [D1 fixed in memory only](../pilot/results/redhat_tool_trial_merged.csv), [D1 and D2 fixed](../pilot/results/redhat_tool_trial_after_fix.csv), [D1-D5 fixed](../pilot/results/redhat_tool_trial_after_fix2.csv), [D1-D9 fixed](../pilot/results/redhat_tool_trial_after_d9.csv), [D1-D16 fixed](../pilot/results/redhat_tool_trial_patch_finding.csv) and [audit findings fixed too](../pilot/results/redhat_tool_trial_after_audit.csv). Give each new run its own name with `--label`, for example `--label after_d9`; without it the script overwrites the `after_fix` file. The trial changes nothing in `sbom_recovery/`.

## Appendix: reproduce the exploit-label results

The first command runs the development cases, the second checks that the label tables are unchanged. The main test refuses a second run, so use its saved files.

```bash
.studio-venv/bin/python pilot/eval_exploit_cases.py dev
```

```bash
python3 pilot/build_exploit_labels.py check
```
