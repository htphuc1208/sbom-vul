# Comparison with the authors' Jaralyzer (22-23 Dec 2026)

**Result: this tool does not beat Jaralyzer, and one run on the main test confirms it.** Jaralyzer gives correct answers on more CVEs because it answers far more cases: its knowledge base is built from fix commits that SAP researchers collected by hand. This tool answers fewer cases. It made no wrong decision on the shared CVEs, but the test is too small to prove that it is safer.

## Main test: one run on unseen CVEs

| 22 CVEs, 75 releases | This tool | Jaralyzer |
|---|---:|---:|
| Answered | 22 (29.3%) | **62 (82.7%)** |
| Correct when answered | **22/22** | 57/62 = 91.9% |
| Called safe but vulnerable | 0 | 0 |
| False alarm | 0 | 5, on 3 CVEs |

| Per CVE | This tool better | Jaralyzer better | Tie | p |
|---|---:|---:|---:|---:|
| **Correct answers (primary)** | 0 | **10** | 12 | **0.002** |
| Correct answers, where this tool has a signature (13 CVEs) | 0 | 2 | 11 | 0.5 |
| Correct answers, with this tool's reference releases | 0 | 8 | 14 | 0.008 |
| Fewer wrong answers | 3 | 0 | 19 | 0.25 |

- **The gap is in finding patches, as on the development data.** This tool had no signature for 9 of the 22 CVEs: no usable version pair (7), no distinguishing method (1), patch outside a method (1). Jaralyzer did better on 8 of those 9.
- **Neither tool called a vulnerable release safe** in these 75 releases. The difference in wrong answers comes only from false alarms and is not significant.
- **The released program does worse than this table.** It would have crashed on 11 of the 98 JARs with default options, and on 44 when repackaging mode is also run. Counting every answer lost to a crash in either mode, it answers 32 of 75, all correct, and the per-CVE difference disappears (5 to 7, p = 0.77).
- Three disputed releases are kept apart: Jaralyzer answered all three as labelled, this tool one.

**How the run was protected.** This tool's answers are the saved ones of the engine frozen on 22 Dec at 15:33 (commit `2c49b09`), not of any later version. The reading rules and file hashes were [registered](../pilot/results/jaralyzer_official_test_main_registered.json) at 23:55, before the scan. Jaralyzer was scanned once, without errors, and the script refuses a second scan. The 38 reserve CVEs were removed from its database and are still locked. This tool's own main-test result was already known; Jaralyzer's was not.

The sections below describe the earlier **development data**. For that run, all locked test CVEs were removed from Jaralyzer's database.

## After the comparison: better patch finding (23 Dec 2026, development data only)

**Every other number on this page belongs to the tool before this change.** The comparison showed that this tool loses because it finds too few patches, so that part was improved ([D10-D16](RND_GUIDE_THESIS.md#11-defects-in-the-method)). The same 35 development CVEs, with Jaralyzer's saved answers:

| 102 releases | Answered | Correct when answered | Per CVE against Jaralyzer: better / worse / tie | p |
|---|---:|---:|---:|---:|
| This tool, as compared below | 50 (49.0%) | 50/50 | 2 / 13 / 20 | 0.007 |
| This tool, improved (D10-D16) | 72 (70.6%) | 72/72 | 3 / 6 / 26 | 0.51 |
| This tool, [audit findings](PIPELINE_CORRECTNESS_AUDIT.md) fixed too (current code) | 68 (66.7%) | 67/68 | 3 / 10 / 22 | 0.09 |
| Jaralyzer | 85 (83.3%) | 78/85 | | |

- **This does not show that the tool caught up.** It was improved on these very CVEs, and Jaralyzer was not. The main-test result, 0 to 10, stands.
- **The stricter rules of the current code cost answers.** It says "safe" only when the whole fix is present, so four releases fewer are answered and it falls further behind on this count.
- 13 of the 102 releases now build a signature themselves. Without them the current code answers 55 of 89, 54 correctly, and the count is 2 / 10 / 23 (p = 0.04). With D10-D16 only: 59 of 89, all correct, 2 / 6 / 27.
- The main test cannot be repeated for the new version, because its answers have been seen. Only the 38 reserve CVEs could show a real gain, and few of them may be in Jaralyzer's database.

## What was run

- The authors' release [v0.0.1](https://github.com/stschott/jaralyzer/releases/tag/v0.0.1), with matching checksums and no network access, on 348 JARs.
- Its own reading rule: the default scan decides; repackaging mode counts only when the default scan does not report the CVE. "Undecided" and "not reported" are *no answer*.
- One change. The released program **crashes when any CVE comes out undecided** and then prints no report. The runner turns that crash into *no answer*. It gives the same answers as the untouched program on all 16 JARs checked.

Without that change, the released program would have crashed on 86 of the 348 JARs with default options, and on 194 with repackaging mode.

## Development results on CVEs that both tools can cover

| Data | Tool | Answered | Correct when answered | Called safe but vulnerable | False alarm |
|---|---|---:|---:|---:|---:|
| **Vul4J**, 29 CVEs, 216 files | this tool | 194 (89.8%) | 95.9% | 4 | 4 |
| | Jaralyzer | 166 (76.9%) | 92.2% | 8 | 5 |
| **Exploit labels**, 35 CVEs, 102 releases | this tool | 50 (49.0%) | **50/50** | 0 | 0 |
| | Jaralyzer | **85 (83.3%)** | 78/85 = 91.8% | 1 | 6 |

Correct answers per CVE (exact two-sided sign test):

| Comparison | This tool better | Jaralyzer better | Tie | p |
|---|---:|---:|---:|---:|
| Vul4J, unmodified JARs only | 6 | 1 | 22 | 0.125 |
| Vul4J, all four file variants | 8 | 1 | 20 | 0.039 |
| Vul4J, without 4 CVEs whose patched class is not in the tested JAR | 5 | 1 | 19 | 0.22 |
| **Exploit labels** | 2 | **13** | 20 | **0.007** |
| Exploit labels, only CVEs for which this tool has a signature | 2 | 4 | 20 | 0.69 |

Counting *wrong* answers instead, on the exploit labels: Jaralyzer was wrong on 6 CVEs and this tool on none (p = 0.031).

## Why the two datasets disagree

- **Vul4J favours this tool.** It receives the correct patch from the benchmark, while Jaralyzer uses its own database. For three Struts CVEs the class Jaralyzer looks for is in `xwork-core`, not in the `struts2-core` JAR that was tested.
- **Exploit labels test the whole pipeline.** This tool must find the fix itself. It could not build a signature for 9 of the 35 CVEs: no usable version pair (5), no distinguishing method (3), patch outside a method (1). Jaralyzer did better on all 9. (One of the 9 has a signature for one of its two libraries.)

So the gap comes from **finding patches, not from comparing bytecode**.

## Coverage

| CVEs | In Jaralyzer's knowledge base |
|---|---:|
| Vul4J | 29 of 42 |
| Exploit labels, development part | 35 of 82 |
| Exploit labels, main test | 22 of 102 |

Its knowledge base holds 661 CVEs, and the authors have not published the tool that extends it. Over all 82 development CVEs, this tool answers 92 of 250 releases and Jaralyzer 85 of 250.

## The reimplementation used before

On the same 216 files, `JaralyzerCpgBench.java` answers about as often as the real tool (78.2% and 76.9%). When both answer, they agree on 142 of 146. They give the same result, counting *no answer*, on only 169 of 216 (78%). Keep calling it "Jaralyzer-style". Replacing its 50% voting threshold with the authors' rule did not bring it closer (159 of 216).

## What can be claimed

| Do not write | Write |
|---|---|
| "Beats Jaralyzer" | "On 22 unseen CVEs that both tools cover, Jaralyzer gave more correct answers on 10 and our tool on none (p = 0.002)" |
| "Higher coverage at comparable accuracy" | "Jaralyzer answered 83% of these releases and our tool 29%. All 22 of our answers were correct; Jaralyzer had 5 false alarms in 62" |
| "Safer than Jaralyzer" | "Our tool made fewer wrong decisions, but on the main test the difference is not significant (p = 0.25)" |
| "As accurate as Jaralyzer when both have a signature" | "Where our tool has a signature we found no significant difference. The sample is too small to show that they are equal" |
| "Compared with Jaralyzer" for the old numbers | "Compared with a Jaralyzer-style reimplementation" |

## Limits

- Small samples: 0 wrong in 22 still allows a true error rate of up to about 13%, and 0 in 50 up to 7%.
- Over the whole main test (102 CVEs) this tool is not free of errors: 1 false alarm in 89 decided independent releases, and 1 vulnerable release called safe among the disputed ones.
- The labels come from the published exploit tests. Jaralyzer's 5 false alarms were not checked by hand.
- Several comparisons were made on development data, so those p-values are indications. Only the primary main-test row is a confirmation.
- Releases that built this tool's own signatures are left out of the exploit-label rows. Counting them does not change the per-CVE result (2 to 13).
- 11 disputed releases with conflicting sources are left out.

## Reproduce

Download the two release files into `pilot/work/tools/jaralyzer/` (database unpacked into `kb/`). It needs Java 17 and the JARs cached by the two earlier studies.

```bash
JAVA_HOME=/path/to/jdk-17 .venv/bin/python pilot/eval_jaralyzer_official.py
```

The main-test numbers can be recomputed from the saved scan, but not scanned again:

```bash
.venv/bin/python pilot/eval_jaralyzer_test_main.py score
```

Main test: [per-case answers](../pilot/results/jaralyzer_official_test_main.csv) and [summary](../pilot/results/jaralyzer_official_test_main.json). Development data, per-case answers: [jaralyzer_official_dev.csv](../pilot/results/jaralyzer_official_dev.csv). Summary: [jaralyzer_official_dev.json](../pilot/results/jaralyzer_official_dev.json).
