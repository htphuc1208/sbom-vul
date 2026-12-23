"""Read the versions that Jackson and Jetty state inside wiremock-standalone 3.13.2 and compare the new alerts with OSV."""
import json, re, sys, zipfile
from pathlib import Path
sys.path.insert(0, '/tmp/sbom_fix')
from sbom_recovery.ondemand import OSVCatalog, advisory_affects_version
B = Path('/tmp/sbom_fix_data/f06/uber/org.wiremock__wiremock-standalone__3.13.2'); z = zipfile.ZipFile(next((B/'root').glob('*.jar')))
said = {}
for n in z.namelist():
    if n.endswith('PackageVersion.class') and 'jackson' in n: said[n] = sorted({m.decode() for m in re.findall(rb'\d+\.\d+\.\d+(?:[.-]\w+)?', z.read(n))})
    if n.endswith(('jetty/version/build.properties', 'org/eclipse/jetty/util/Jetty.class')): said[n] = re.findall(rb'1[0-9]\.\d+\.\d+', z.read(n))[:3]
for n, v in said.items(): print(n, v)
true = {'com.fasterxml.jackson.core:jackson-core': next(v[0] for n, v in said.items() if 'jackson/core' in n), 'com.fasterxml.jackson.core:jackson-databind': next(v[0] for n, v in said.items() if 'jackson/databind' in n)}
C = OSVCatalog(Path('/tmp/sbom_fix_data/f06/osv/all.zip'), online=False); b, a = [json.load(open(B/m/'out/image-audit-report.json')) for m in ('before', 'after')]
old = {(v['ga'], v['cve']): v['state'] for v in b['verified_cves']}
for ga, ver in true.items():
    adv = {next((x for x in d.get('aliases') or [] if x.startswith('CVE-')), d['id']): d for d in C.get_advisories_for_ga(ga) if not d.get('withdrawn')}
    real = {c for c, d in adv.items() if advisory_affects_version(d, ga, ver)}
    now = {v['cve']: v for v in [*a['verified_cves'], *a['unlikely_cves']] if v['ga'] == ga}
    print(f'\n{ga}: real version {ver}, best match', next((v['candidate_versions'] for v in now.values()), None), '| real CVEs', len(real), '| listed before', len({c for g, c in old if g == ga} & real), '| listed after', len({c for c, v in now.items()} & real))
    print('   affected and really affected:', sorted(c for c, v in now.items() if v['state'] == 'affected' and c in real)); print('   affected but not in OSV for this version:', sorted(c for c, v in now.items() if v['state'] == 'affected' and c not in real))
    print('   before, affected:', sorted(c for (g, c), s in old.items() if g == ga and s == 'affected')); print('   really affected but cleared:', sorted(c for c, v in now.items() if v['state'] in ('resolved_with_pedigree', 'not_affected') and c in real))
