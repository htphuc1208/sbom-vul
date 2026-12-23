"""Run Studio's analysis on one JAR without the web server; code from the tree in argv[1]. OSV-Scanner only, offline."""
import json, os, sys, time
from pathlib import Path
tree, jar, out = sys.argv[1], Path(sys.argv[2]).resolve(), sys.argv[3]
os.environ["SBOM_STUDIO_DATA"] = "/tmp/sbom_fix_data/studio_ws"
sys.path.insert(0, tree); os.chdir(tree)
from studio import server, triage
import shutil
server.initialize()
snap = server.freeze_snapshot(server.current_snapshot()) or server.current_snapshot()
name = f"probe-{jar.name}"
(server.DATA/"uploads").mkdir(exist_ok=True); shutil.copyfile(jar, server.DATA/"uploads"/name)
config = {"inputs":{"jar":{"file":name,"name":jar.name}},"mode":"artifact-only","workflow":"recover","engine":"norm","policy":"review",
          "emission_policy":"P4_representative_vex","scanners":["osv"],"registry":False,"references":None,"snapshot":snap}
t=time.time(); payload = server.prepare({"config":config,"project_name":"p","release_name":"r","id":"x"}); t1=time.time()
server.evaluate(payload, {}, snap, config=config); t2=time.time()
view = triage.build_view(payload, {}, config)
json.dump({"payload":payload,"view":view,"config":config}, open(out,"w"), default=str)
s=view["summary"]; print(jar.name, "prepare %.1fs evaluate %.1fs"%(t1-t,t2-t1), json.dumps(s))
from collections import Counter
print(Counter((a["group"],a["reason_code"]) for a in view["alerts"]), "scan_error", view["scan_error"])
