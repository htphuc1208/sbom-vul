"""Do Studio and scan-image list the same CVEs with the same verdict and tier?"""
import json, glob, sys
from collections import Counter
for name in ("org.wiremock__wiremock-standalone__3.13.2","org.apache.shiro__shiro-all__1.13.0","org.apache.activemq__activemq-all__6.4.0"):
    f=[x for x in glob.glob(f"/tmp/sbom_fix_data/f06/uber/{name}/after/out/proof-report.json") ]
    if not f: print("no scan-image result", name); continue
    r=json.load(open(f[0])); key=lambda o:(o["ga"],o["cve"])
    si={key(o):(o["found_by"],o["state"]) for k in ("verified_cve_findings","unlikely_cves","verified_cves") for o in r.get(k,[])}
    d=json.load(open(f"/tmp/sbom_fix_data/out/st_sbom_fix_{name}.jar.json")); p=d["payload"]
    st={key(o):(o.get("found_by","version"),o["state"]) for o in [*p["vex_evidence"],*p["other_cves"]]}
    libs={l["ga"]:l["status"] for l in d["view"]["libraries"] if l["guess"]}
    si={k:v for k,v in si.items() if k[0] in libs}; st={k:v for k,v in st.items() if k[0] in libs}
    print(name,"scan-image",len(si),"studio",len(st),"same",sum(si[k]==st.get(k) for k in si),"only scan-image",len(si.keys()-st.keys()),"only studio",len(st.keys()-si.keys()))
    print("   differ:",Counter((si[k],st[k]) for k in si.keys()&st.keys() if si[k]!=st[k]), [k for k in si.keys()^st.keys()][:6])
