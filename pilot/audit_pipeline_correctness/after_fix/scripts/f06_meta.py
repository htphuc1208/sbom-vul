"""Fetch the published version list (maven-metadata.xml) of every sampled library, as scan-image does online."""
import glob, json, sys; from pathlib import Path; from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, '/tmp/sbom_fix'); from sbom_recovery.ondemand import _fetch_maven_versions as f
gas = sorted({r['ga'] for p in glob.glob('/tmp/sbom_fix_data/f06/match_*.json') for r in json.load(open(p))}); C = Path('/tmp/sbom_fix_data/f06/cache')
with ThreadPoolExecutor(8) as ex: got = list(ex.map(lambda g: len(f(g, C)), gas))
print('libraries', len(gas), 'with a version list', sum(map(bool, got)), 'without', [g for g, n in zip(gas, got) if not n][:10])
