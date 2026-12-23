import json, sys
sys.path.insert(0,"/tmp/sbom_fix")
from pathlib import Path
from sbom_recovery.ondemand import OSVCatalog, advisory_affects_version
cat=OSVCatalog(Path("/tmp/sbom_fix_data/f06/osv/all.zip"),online=False)
for tree in ("recovery_sbom2","sbom_fix"):
    v=json.load(open(f"/tmp/sbom_fix_data/out/st_{tree}_org.wiremock__wiremock-standalone__3.13.2.jar.json"))["view"]
    al={(a["ga"],a["cve"]):(a["group"],a["reason_code"]) for a in v["alerts"]}; ot={(o["ga"],c["cve"]) for o in v.get("other",[]) for c in o["cves"]}
    for ga in ("com.fasterxml.jackson.core:jackson-databind","com.fasterxml.jackson.core:jackson-core"):
        real={next((x for x in a.get("aliases",[]) if x.startswith("CVE")),a["id"]) for a in cat.get_advisories_for_ga(ga) if not a.get("withdrawn") and advisory_affects_version(a,ga,"2.20.1")}
        hit=[al[ga,c] for c in real if (ga,c) in al]
        print(tree,ga.split(":")[1],"real",len(real),"alerts",len(hit),"apart",sum((ga,c) in ot for c in real),sorted(hit))
