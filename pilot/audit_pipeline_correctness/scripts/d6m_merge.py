"""Merge the JARs whose version is missing from the DB from both runs (one row per library+version)."""
import json,glob
rows={(r['ga'],r['v']):r for f in glob.glob('/tmp/sbom_audit/d6_[0-9].json')+glob.glob('/tmp/sbom_audit/d6m_[0-9].json') for r in json.load(open(f))['rows'] if 'err' not in r and not r['indb']}
json.dump(dict(rows=list(rows.values())),open('/tmp/sbom_audit/d6m_all.json','w')); print('JARs',len(rows))
