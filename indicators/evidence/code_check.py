import csv, subprocess, os, sys, base64, codecs, json, glob
import mmh3
SRC = '/work/fwsrc'
REPO = sys.argv[1]
repo_for = {
 'ThreatDefence review of the ARTEX source code': 'ARTEX',
 'ThreatDefence review of the ARTEX Global Edition source code': 'artex-global',
 'ThreatDefence review of the Cairn source code': 'Cairn',
 'ThreatDefence review of the CyberStrikeAI source code': 'CyberStrikeAI',
 'ThreatDefence review of the AntiFox source code': 'antifox',
}
def git(d, *a):
    return subprocess.run(['git', '-C', os.path.join(SRC, d), *a], capture_output=True, text=True, errors='replace').stdout
def favicons(d):
    out = {}
    for p in glob.glob(os.path.join(SRC, d, '**', '*'), recursive=True):
        n = os.path.basename(p).lower()
        if os.path.isfile(p) and (n.startswith('favicon') or n in ('logo.png','logo.svg','icon.png','icon.svg','apple-touch-icon.png')):
            b = open(p,'rb').read()
            h = mmh3.hash(codecs.encode(b, 'base64'))
            out[h] = os.path.relpath(p, os.path.join(SRC, d))
    return out
fav_cache = {}
rows = list(csv.DictReader(open(os.path.join(REPO,'iocs/indicators.csv'), encoding='utf-8')))
res = []
for i, x in enumerate(rows):
    if not (set(x['framework'].split()) & {'artex','cyberstrikeai','cairn'}): continue
    d = repo_for.get(x['source'])
    if not d: continue
    v, t = x['value'], x['type']
    head = git(d, 'rev-parse', '--short', 'HEAD').strip()
    status, where = 'not found', ''
    if t == 'favicon_mmh3':
        fav_cache.setdefault(d, favicons(d))
        hit = fav_cache[d].get(int(v))
        if hit: status, where = 'found at HEAD', hit
        else: where = 'computed: ' + ', '.join(f'{h}={p}' for h,p in list(fav_cache[d].items())[:6])
    else:
        g = git(d, 'grep', '-F', '-l', '-I', '-e', v, 'HEAD')
        if g.strip():
            status, where = 'found at HEAD', ';'.join(l.split(':',1)[1] for l in g.split()[:3])
        else:
            h = git(d, 'log', '--all', '-F', '-S', v, '--format=%h %cs', '-1')
            if h.strip(): status, where = 'found in history only (removed later)', h.strip()
    res.append({'row': i+2, 'framework': x['framework'], 'type': t, 'value': v, 'cited_repo': x['source_url'],
                'checked_repo': d, 'head': head, 'code_status': status, 'where': where})
w = csv.DictWriter(open('code_check.csv','w',newline='',encoding='utf-8'), fieldnames=list(res[0].keys()))
w.writeheader(); w.writerows(res)
from collections import Counter
print(Counter((r['checked_repo'], r['code_status']) for r in res))
for r in res:
    if r['code_status'] != 'found at HEAD': print(r['row'], r['checked_repo'], r['type'], r['value'][:70], '->', r['code_status'], r['where'][:150])
