"""In cached real signatures: how often is a touched method raw-different but norm-equal, and how many touched methods share one CVE."""
import sqlite3,json,glob,collections,shutil,os
lock=set(json.load(open('/home/phucht/project/recovery_sbom2/pilot/results/exploit_labels_lock.json'))['test_cves'])
R='/home/phucht/project/recovery_sbom2/'
os.makedirs('/tmp/sbom_audit/db',exist_ok=True)
for db in [R+'.studio-data/runtime/ondemand-cache/forms_cache.db']+glob.glob(R+'pilot/work/*/forms_cache.db')+glob.glob(R+'pilot/work/*/*/forms_cache.db'):
    d='/tmp/sbom_audit/db/'+db.replace(R,'').replace('/','__'); shutil.copy(db,d)
    c=sqlite3.connect(d); tabs=[r[0] for r in c.execute("select name from sqlite_master where type='table'")]
    print(db.replace(R,''),os.path.getsize(d)//1024,'KB',{t:c.execute(f'select count(*) from {t}').fetchone()[0] for t in tabs}); 
    for t in tabs[:1]: print('   ',[r[1] for r in c.execute(f'pragma table_info({t})')])
