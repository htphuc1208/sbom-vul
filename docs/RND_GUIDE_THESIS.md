# R&D guide: rebuilding this project as a graduation thesis

Written 2026-12-22. Work through the stages in order. Each stage ends at a **gate**: do not start the next one until the gate passes.

Evidence used here: the reports in `docs/`, the raw files in `pilot/results/`, and a new exploratory trial of your tool on Red Hat builds (`pilot/redhat_tool_trial.py`, run 2026-12-22).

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

**Status (22 Dec 2026): all known defects are fixed in code**, with regression tests in [test_branch_and_absence_rules.py](../studio/tests/test_branch_and_absence_rules.py), and the affected studies were run again: see [the re-run report](RERUN_AFTER_FIX_2026-12-22.md). The next table describes the code before the first fix.

Re-running after D1 and D2 exposed four more defects, now fixed too:

| ID | Defect | Evidence | Fix |
|---|---|---|---|
| **D2b** | R4 checked that *some* vulnerable release of the branch had the class, not the installed version | Kafka `netty-common 4.1.111` / CVE-2025-25193 and WebGoat `XStream 1.4.5` / CVE-2017-7957 were wrongly called safe | The installed version's own official JAR must contain the class; if it cannot be read, *needs review* |
| **D3** | Build variants were mixed when choosing references | `mssql-jdbc 12.8.1` was compared with the fixed `12.8.2.jre8` as "vulnerable" | References are paired within one variant |
| **D4** | The Docker study picked a JAR by name, not version | 37 of 333 alerts examined another version | The JAR must hold the alerted version |
| **D5** | A truncated download was accepted as a complete JAR | `activemq-core 5.7.0` in the original cache | Size and ZIP structure are checked |

With these fixed, the Docker study clears **no** alert: 229 of 332 are confirmed and 103 need review. The published "14 cleared" were all wrong or unproven, so remove that figure everywhere.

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
| Beats Jaralyzer, p = 4.17e-7 | That counts 311 binaries as independent, but they are variants of 42 CVEs. Per CVE: 7 wins, 1 loss, 34 ties, **p = 0.07** | "Higher coverage; the difference is not significant per CVE" |
| More accurate than the state of the art | When a verdict is given: yours 95.8%, Jaralyzer-style 96.9%, jNorm 98.2%. Your advantage is answering more often (92.6% vs 83.3% and 71.7%) | "Higher coverage at comparable accuracy" |
| Compared with Jaralyzer | The baseline is your reimplementation (`JaralyzerCpgBench.java`) | "Jaralyzer-style reimplementation", or run the authors' tool |
| 42 unseen Vul4J CVEs | 30 were already evaluated before v5.1 was frozen; 12 were new | Report 30 and 12 separately |
| About 325x faster | Your 8.3 ms covers the verdict only. Baseline times include JVM work, and jNorm and Jaralyzer share one timer. Building a signature takes a median of 4.2 s | Report signature-building and checking time separately, for every tool |
| 79 real JARs, F1 = 1.000 | 14 are synthetic and 30 are the earlier held-out set; it is development data | "Development set: 65 released and 14 synthetic JARs" |
| Algorithm frozen before testing | The v5.1.2 check fails, the frozen `bytecode.py` is not in git, and code and results arrived in one commit | Re-freeze with a pushed git tag before the new test |
| Docker study: 14 alerts (6.9%) cleared | With every defect fixed, none is cleared: 229 confirmed, 103 need review | "On official images the tool confirms 69% of alerts and removes none"; use Red Hat builds for alert removal |
| Scanners are wrong on Debian backports | Only when the JAR is separated from its package data | Lead with Red Hat; keep Debian as the negative result |

Also explain why recovery on the 79-JAR set is 52/52 in the end-to-end report but 49/52 in the matcher ablation.

**Gate 1 (code half passed):** D1-D5 are fixed with regression tests. The rows above are corrected in the overview, README, video script and slides (2026-12-22).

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

1. All known defects are fixed (section 1.1). The nine curated signatures were rebuilt on 22 Dec 2026 and now carry the proof rule R4 needs. Old and new files gave identical verdicts on 398 local JAR checks. Any other `method_forms.json` built before the fix still lacks that proof, so R4 answers *needs review* for it.
2. Write the verdict rules as a decision table: input evidence, verdict, reason.
3. Investigate mixed evidence. `jackson-databind 2.12.7.redhat-00003` / CVE-2022-42003 matched 2 vulnerable and 5 fixed methods and was called *affected*, although Red Hat says fixed. Find out whether the patch is partial or the rule is too strict.
4. Add versions to the reference database. On the Flink example, most Netty modules were assigned a wrong version because it held only 1-3 versions of each.
5. Stop adding features. Reachability stays secondary: it marked no confirmed Docker alert as unreachable.

**Deliverable:** Chapter 3, the decision table, and one regression test per rule.
**Gate 3:** no rule returns *patched* or *not affected* without positive same-branch evidence, and all tests pass.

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

**Decision: go.** This is your most convincing experiment, but it is still a pilot:

- 9 of the 18 successes are one library (Undertow); the 18 cover 8 libraries.
- **Settled labels (22 Dec 2026).** All 8 "changed" cases in the random sample were re-read against the CVE's own fix: only 1 is a real backport (`camel-sql`), so the old labelling rule was wrong on 7 of 8. With those labels the fixed tool scores 43 *affected*, 14 *needs review* and **0 cleared** on 57 vulnerable cases, and 18 cleared, 4 *affected*, 7 *needs review* on 29 patched cases. The reading was done by an AI assistant: open these 8 cases yourself before writing "manually verified".
- "Verified" labels come from a bytecode comparison related to your method. Red Hat's own statement is the independent label. Against it, on all 76 available "fixed" builds, the shipped tool cleared 30, called 10 affected and left 36 for review.
- You have now seen these cases. They are **development data** and cannot be the final test.

### 4.2 Research questions

| RQ | Question | Baselines | Primary measure |
|---|---|---|---|
| **RQ1** | Does it recover hidden libraries without adding false ones? | Syft, Unshade, CENTRIS-style | Recall and precision per JAR |
| **RQ2** | Does it separate patched from vulnerable code? | Trivy/Grype/OSV, jNorm hash, Jaralyzer-style, PPT4J | **False-safe rate**, then coverage and accuracy |
| **RQ3** | Do real scanners give better results with its output? | Scanner alone; SBOM without VEX | Alerts correctly added and removed |
| **RQ4** | What limits coverage, and what does it cost? | - | Share resolved, reasons for failure, time by phase |

**Naming versions.** Studio shows the version a JAR declares ahead of the matcher's own guess. Never use versions shown in Studio to describe the matcher's accuracy.

**RQ1 needs work.** Against simple partial matching your advantage is unproven: on the 17 blind JARs, your method and the CENTRIS-style baseline both recovered 9/9 libraries, both added 7 false components, and differed on one verdict (p = 1.0).

### 4.3 Protocol

1. **Write the plan first:** questions, measures, exclusions and tests, in one committed file.
2. **Freeze:** clean commit, pushed tag, recorded hashes of code and reference database.
3. **Then collect the test set,** excluding every library-CVE pair used so far:
   - *Patched or not:* new vendor builds, limited per library so none dominates.
   - *Hidden libraries:* shaded JARs whose build files declare what they bundle, giving labels independent of your matcher.
4. **Label by hand.** Two people label separately without seeing the tool's answer. Report Cohen's kappa and settle disagreements in writing.
5. **Run once.** Publish failures. If you change code afterwards, that set becomes development data.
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
- State the largest limit plainly: signatures were built automatically for 21.2% of 1,000 sampled CVEs (16.5% in the published run, where many downloads had failed).

**Gate 6:** someone else can regenerate every table from the repository.

---

## 7. Stage 6: Defense

**Story:** a scanner says "safe" about Flink and is wrong; it says "vulnerable" about a Red Hat build and is wrong. Both come from trusting a label. We read the code, and say so when we cannot tell.

| Likely question | Answer |
|---|---|
| What is new? Unshade and Jaralyzer exist. | Unshade needs an exact class match and does not check patches. Jaralyzer checks patches but produces no SBOM/VEX. We build signatures from release pairs without compiling, abstain when unsure, and feed existing scanners. |
| Don't scanners already handle backports? | Yes, with intact Debian package data: 34/34. Not for vendor Maven builds: 28/28 false alerts. |
| Are you more accurate than Jaralyzer? | Not shown. Accuracy is similar; we answer more often. The baseline is our reimplementation, and the difference per CVE is not significant. |
| 21% coverage is low. | Yes. In the published run (16.5%), 41% of advisories had no fix commit and 18% changed no Java method. Those cases go to review instead of being guessed. |
| What if the tool wrongly says "safe"? | That is our primary measure. We found such errors, traced them to a rule and restricted that rule. *(Then give the new frozen test's result.)* |
| How do you know the labels are right? | Vendor statements plus two independent human labels, with agreement reported. *(True only after Stage 3.)* |

**Gate 7:** two timed rehearsals, one with someone told to attack the results.

---

## 8. Order of work

| # | Task | Depends on |
|---|---|---|
| 1 | ~~Fix D1-D5, with regression tests~~ **Done** | - |
| 2 | ~~Correct the claims in section 1.2: overview, README, video script, slides~~ **Done** | - |
| 3 | ~~Re-run every study that used on-demand signatures~~ **Done** | 1 |
| 4 | Commit the evaluation plan; tag and push the freeze | 1, 3 |
| 5 | Collect and label the new test set | 4 |
| 6 | Run once; analyse failures | 5 |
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

Per-case results: [before the fixes](../pilot/results/redhat_tool_trial.csv), [D1 fixed in memory only](../pilot/results/redhat_tool_trial_merged.csv) and [both fixes](../pilot/results/redhat_tool_trial_after_fix.csv). The script now writes the last one; the first two are kept for comparison. The trial changes nothing in `sbom_recovery/`.
