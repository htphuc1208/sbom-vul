"""Break one rule at a time in a copy of the tree; the new tests must notice each."""
import shutil, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
SRC, PY = Path("/tmp/sbom_fix"), "/home/phucht/project/recovery_sbom2/.studio-venv/bin/python"
M = [
 ("studio/recovery.py", 'match["version_bounds"] = comp.version_bounds', 'pass', "bounds not stored"),
 ("studio/domain.py", '    if not is_guess(proposal):\n        return None\n', '', "stated version treated as a guess"),
 ("studio/recovery.py", '"library" if reviewed and found_by == "neighbours" else found_by', 'found_by', "reviewer's choice ignored"),
 ("studio/recovery.py", '"likely": [] if reviewed else likely', '"likely": likely', "likely versions kept after a review (equivalent for tier library)"),
 ("studio/recovery.py", '''            if {cve, adv.get("id"), *(adv.get("aliases") or [])} & reported.get(ga, set()):
                continue
''', '', "scanner alerts looked up twice"),
 ("studio/recovery.py", '    ranked.sort(key=lambda row: ("version", "neighbours", "library").index(row["found_by"]))\n', '    ranked.reverse()\n', "limit cuts the likeliest"),
 ("studio/recovery.py", '''            if (ga, form.cve) in others:
                continue  # needs the stricter rules for a guessed version, below
''', '', "curated forms skip the rules"),
 ("studio/recovery.py", 'and (ga, cve) not in curated:', 'and True:', "limit applies to curated"),
 ("studio/recovery.py", 'if row and not row["compare"]', 'if row and False', "limit ignored"),
 ("studio/recovery.py", 'found_by=row["found_by"] if row else "version",', '', "tier not passed on"),
 ("studio/triage.py", 'return verdict.get("found_by") == "library" and verdict.get("state") != "affected"', 'return verdict.get("found_by") == "library"', "proven far flaw hidden"),
 ("studio/triage.py", 'return verdict.get("found_by") == "library" and verdict.get("state") != "affected"', 'return False', "unlikely CVEs become alerts"),
 ("studio/triage.py", ' or (v.get("found_by") and v["state"] not in CLEARED)', '', "undecided guesses hidden"),
 ("studio/triage.py", ' or (v.get("found_by") and v["state"] not in CLEARED)', ' or v.get("found_by")', "cleared guesses listed"),
 ("studio/triage.py", '''            elif verdict["found_by"] != "version":
                continue''', '''            elif False:
                continue''', "alerts stay after the version is stated"),
 ("studio/triage.py", 'if v["state"] not in CLEARED and by_ga.get(v["ga"], {}).get("guess") and', 'if v["state"] not in CLEARED and', "apart list survives a review"),
 ("studio/triage.py", '+= verdict["found_by"] != "version"', '+= 1', "guess_alerts counts the wrong ones (only version tier differs)"),
 ("studio/triage.py", 'sum(lib["guess"] and lib["ga"] not in (payload.get("looked_up") or []) for lib in libraries)', '0', "missing lookup not reported"),
 ("studio/server.py", 'engine_state, guessed.get(ga))', 'engine_state)', "cache ignores the lookup"),
 ("studio/server.py", '*(payload.get("other_cves") or [])]\n', ']\n', "apart list lost when cached"),
 ("studio/server.py", 'vex_evidence = [v for v in vex_evidence if not triage.is_unlikely(v)]', 'vex_evidence', "unlikely CVEs exported"),
 ("studio/server.py", 'if guess_alerts.get(item.proposal) and not note.strip():', 'if False:', "no reason needed"),
 ("studio/server.py", 'and domain.chosen_candidates(p, decisions, preview=True)\n            }', '\n            }', "rejected library looked up"),
]
def run(n_m):
    n, (file, old, new, what) = n_m
    d = Path(f"/tmp/sbom_fix_data/mut/{n}"); shutil.rmtree(d, ignore_errors=True)
    shutil.copytree(SRC, d, ignore=shutil.ignore_patterns(".git", "pilot", "docs", "__pycache__", "*.pdf", "node_modules"))
    s = (d/file).read_text(); assert old in s, what
    (d/file).write_text(s.replace(old, new))
    r = subprocess.run([PY, "-m", "unittest", "studio.tests.test_guessed_version", "studio.tests.test_triage"], cwd=d, capture_output=True, text=True)
    shutil.rmtree(d)
    failed = [l.split()[1] for l in r.stderr.splitlines() if l.startswith(("FAIL:", "ERROR:"))]
    return f"{'caught ' if r.returncode else 'MISSED '} {what}  {failed[:3]}"
with ThreadPoolExecutor(4) as ex:
    for line in ex.map(run, [(i,x) for i,x in enumerate(M) if len(sys.argv)<2 or str(i) in sys.argv[1:]]): print(line)
