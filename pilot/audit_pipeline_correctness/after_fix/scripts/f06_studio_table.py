"""Studio before and after the fix on four real JARs (offline, OSV-Scanner only, advisory file without the locked test CVEs)."""
import json
from pathlib import Path
D=Path("/tmp/sbom_fix_data/st_cmp"); J=lambda f: json.load(open(f))
print(f"{'JAR':48} {'alerts':>13} {'fix':>7} {'review':>9} {'new: proven':>12} {'new: undecided':>15} {'apart':>6} {'old alerts lost/changed':>24}")
for f in sorted(D.glob("basehead__*.json")):
    a,b=J(f)["view"],J(D/f.name.replace("basehead","recovery_sbom2"))["view"]
    A={x["id"]:(x["group"],x["reason_code"]) for x in a["alerts"]}; B={x["id"]:(x["group"],x["reason_code"]) for x in b["alerts"]}
    new=[x for x in b["alerts"] if x["id"] not in A]; s,t=a["summary"],b["summary"]
    print(f"{f.name[10:-9]:48} {s['open']:>5} -> {t['open']:<4} {s['fix']:>2}->{t['fix']:<2} {s['review']:>4}->{t['review']:<3} {sum(x['reason_code']=='bytecode_only' for x in new):>10} {sum(x['reason_code']=='guessed_version' for x in new):>13} {t['other']:>9} {sum(A[k]!=B.get(k) for k in A):>14}")
