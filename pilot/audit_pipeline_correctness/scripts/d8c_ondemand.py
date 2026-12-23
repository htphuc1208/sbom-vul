"""Signature construction with stubbed network: outages, a lost branch reference, several fix commits."""
from common import *
import difflib, json, tempfile
from unittest import mock
from sbom_recovery import ondemand as O

GA, CVE = 'org.example:driver', 'CVE-2099-0001'
W = Path('/tmp/sbom_audit/fx/d8c')
W.mkdir(parents=True, exist_ok=True)
FIX = '        if (a > 99) {\n            throw new IllegalArgumentException("big");\n        }\n'


def src(n, k, extra=''):
    return (f'package org.example;\n\npublic class {n} {{\n    public int run(int a) {{\n        int s = 0;\n'
            f'        for (int i = 0; i < a; i++) {{\n            s += i * {k};\n        }}\n{extra}        return s;\n    }}\n}}\n')


def lib(name, **c):
    return jar(compile_({f'org/example/{n}': src(n, *k) for n, k in c.items()}, W / name), W / f'{name}.jar')


JARS = {
    '2.7.13': lib('v2.7.13', Alpha=(2, ''), Beta=(3, '')), '2.7.14': lib('v2.7.14', Alpha=(2, FIX), Beta=(3, FIX)),
    '3.5.8': lib('v3.5.8', Alpha=(5, ''), Beta=(7, '')), '3.5.9': lib('v3.5.9', Alpha=(5, FIX), Beta=(7, FIX)),
}
HALF = lib('half', Alpha=(5, FIX), Beta=(7, ''))
SHA = {'a' * 40: 'Alpha', 'b' * 40: 'Beta'}


def patch(n):
    p = f'src/main/java/org/example/{n}.java'
    d = difflib.unified_diff(src(n, 5).splitlines(True), src(n, 5, FIX).splitlines(True), f'a/{p}', f'b/{p}')
    return f'diff --git a/{p} b/{p}\n' + ''.join(d)


def entry(i, f, vs):
    return {'package': {'ecosystem': 'Maven', 'name': GA}, 'versions': vs,
            'ranges': [{'type': 'ECOSYSTEM', 'events': [{'introduced': i}, {'fixed': f}]}]}


def go(title, commits=1, fail_patch=False, fail_jar=(), then_ok=False, tests=(), iv='3.5.8'):
    td = Path(tempfile.mkdtemp(dir=W))
    adv = {'id': 'GHSA-t', 'aliases': [CVE], 'affected': [entry('0', '2.7.14', ['2.7.13']), entry('3.0.0', '3.5.9', ['3.5.8'])],
           'references': [{'type': 'FIX', 'url': f'https://github.com/org/repo/commit/{s}'} for s in list(SHA)[:commits]]}
    with zipfile.ZipFile(td / 'all.zip', 'w') as z:
        z.writestr('GHSA-t.json', json.dumps(adv))
    st = {'down': True}

    def fetch(url, cf, *, online=True, timeout=20):
        if fail_patch and st['down']:
            return None
        for s, n in SHA.items():
            if s in url:
                if 'raw.githubusercontent' in url:
                    return src(n, 5) if '~1' in url else src(n, 5, FIX)
                return patch(n)
        return None

    def dl(ga, v, cd, *, online=True, timeout=30):
        return None if v in fail_jar and st['down'] else JARS.get(v)

    with mock.patch.object(O, '_fetch_text', fetch), mock.patch.object(O, '_download_maven_jar', dl), \
            mock.patch.object(O, '_fetch_maven_versions', lambda *a, **k: sorted(JARS)), \
            mock.patch.object(O, '_discover_extra_commit_refs', lambda *a, **k: []):
        V = O.OnDemandMethodVerifier(cache_dir=td / 'c', osv_zip=td / 'all.zip', seed_forms_path=None, online=True)
        r = V.resolve_form(GA, CVE, installed_version=iv)
        print(f'* {title}\n    first try: {r.status} | {r.detail[:80]} | vuln={r.vuln_versions} fixed={r.fixed_versions} '
              f'classes={r.form.fix_classes if r.form else None}')
        if r.form:
            print('    vulnerable references really used:', list(r.form.vuln_ref_classes), '| branches stored:', r.form.branch_tags)
        for n, j, t in tests:
            ev, _ = V.verify_finding(j, GA, CVE, installed_version=iv, jar_obfuscated=False)
            print(f'    verdict on {n} (truth {t}): {ev.state} {ev.rule} {ev.confidence}')
        if then_ok:
            st['down'] = False
            r2 = V.resolve_form(GA, CVE, installed_version=iv)
            print('    network back, same cache:', r2.status, '| has form:', bool(r2.form),
                  '| vulnerable references:', list(r2.form.vuln_ref_classes) if r2.form else None)


T = [('3.5.8', JARS['3.5.8'], 'vulnerable'), ('3.5.9', JARS['3.5.9'], 'fixed')]
go('normal, one commit', tests=T)
go('patch download fails once (outage / rate limit)', fail_patch=True, then_ok=True)
go('fixed 3.5.9 and vulnerable 2.7.13 fail once -> pair becomes 3.5.8 vs 2.7.14', fail_jar=('3.5.9', '2.7.13'), then_ok=True,
   tests=T + [('2.7.13', JARS['2.7.13'], 'vulnerable'), ('2.7.14', JARS['2.7.14'], 'fixed')])
go('fix has TWO commits (Alpha, Beta); JAR carries only the first', commits=2, tests=[('3.5.8 + first commit only', HALF, 'vulnerable'), T[1]])
