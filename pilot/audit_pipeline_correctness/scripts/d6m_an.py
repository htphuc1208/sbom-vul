import json,glob,collections,random
rows=[r for f in glob.glob('/tmp/sbom_audit/d6m_all.json') for r in json.load(open(f))['rows']]
err=[r for r in rows if 'err' in r]; rows=[r for r in rows if 'err' not in r]
print('JARs',len(rows),'errors',len(err),'GAs',len({r['ga'] for r in rows}))
def ci(rs,f,B=1000):
    by=collections.defaultdict(list); [by[r['ga']].append(r) for r in rs]; k=sorted(by); rnd=random.Random(1); v=[]
    for _ in range(B):
        s=[x for _ in k for x in by[rnd.choice(k)]]; 
        try: v.append(f(s))
        except ZeroDivisionError: pass
    v.sort(); return f'[{100*v[int(.025*len(v))]:.1f}-{100*v[int(.975*len(v))]:.1f}]'
pct=lambda a,b:f'{a}/{b}={100*a/b:.1f}%' if b else 'n/a'
for name,rs in(('ALL',rows),('true version in DB',[r for r in rows if r['indb']]),('true version MISSING from DB',[r for r in rows if not r['indb']])):
    if not rs: continue
    F=[r for r in rs if r['found']]
    print(f'\n## {name}: {len(rs)} JARs / {len({r["ga"] for r in rs})} libs'); print(' library found',pct(len(F),len(rs)),ci(rs,lambda s:sum(r['found'] for r in s)/len(s)))
    print(' exact single version',pct(sum(r['exact'] for r in F),len(rs)),'| truth among candidates',pct(sum(r['correct'] for r in F),len(rs)),'| tie size>1',sum(r['tie']>1 for r in F),'| certain_in_db=True',sum(r['certain'] for r in F),'of which WRONG version',sum(r['certain'] and not r['correct'] for r in F),'| containment>=0.95 & wrong',sum(r['cont']>=.95 and not r['correct'] for r in F),'| conf>=0.8 & wrong',pct(sum(r['conf']>=.8 and not r['correct'] for r in F),sum(r['conf']>=.8 for r in F)))
    print(' direction when wrong: only newer picked',sum(r['newer'] for r in F if not r['correct']),'only older',sum(r['older'] for r in F if not r['correct']))
    O=sum(r['oracle'] for r in rs)
    for lab,hit,siz,base in(('CLI rule (advisories of matched versions)','cli_hit','cli',rs),('interval between neighbouring DB versions','brk_hit','brk',rs),('all advisories of the library',None,'lib',rs)):
        h=sum((r.get(hit,0) if hit else (r['oracle'] if r['found'] else 0)) for r in rs); s=sum((r.get(siz,0) if r['found'] else 0) for r in rs)
        g=(lambda S,hit=hit:sum((r.get(hit,0) if hit else (r['oracle'] if r['found'] else 0)) for r in S)/sum(r['oracle'] for r in S))
        print(f'  {lab:44} recall {pct(h,O):22}{ci(rs,g)} precision {pct(h,s):20} checks/JAR {s/len(rs):.1f}')
    a=[r for r in rs if r['oracle']>0]; z=[r for r in a if r['found'] and r['cli']==0]
    print('  affected JARs',len(a),'| at least one real CVE never becomes a candidate',pct(sum((r.get('cli_hit',0))<r['oracle'] for r in a),len(a)),'| found but EMPTY candidate list',len(z),'| library not found',sum(not r['found'] for r in a))
print('\nexamples missing-version, found, empty list:'); 
for r in [r for r in rows if r['oracle']>0 and r['found'] and r['cli']==0][:12]: print('  ',r['ga'],r['v'],'->',r['cand'],'conf',r['conf'],'certain',r['certain'],'oracle',r['oracle'],r['missed'][:3])
print('others per jar',collections.Counter(len(r['others']) for r in rows).most_common(8)); print('ndb',collections.Counter(r['ndb'] for r in rows))
