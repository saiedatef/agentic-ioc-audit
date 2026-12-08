import csv, json, glob, ipaddress, os, re, sys
from urllib.parse import urlparse
WL = '/work/misp-warninglists/lists'
REPO = '/work/upstream'
lists = []
for p in glob.glob(WL + '/*/list.json'):
    d = json.load(open(p, encoding='utf-8'))
    t = d.get('type'); L = d.get('list', [])
    e = {'name': d.get('name'), 'slug': os.path.basename(os.path.dirname(p)), 'type': t}
    if t == 'cidr':
        nets = []
        for x in L:
            try: nets.append(ipaddress.ip_network(x.strip(), strict=False))
            except ValueError: pass
        e['nets'] = nets
    else:
        e['vals'] = set(x.strip().lower().lstrip('.') for x in L if isinstance(x, str))
    lists.append(e)
rows = list(csv.DictReader(open(REPO + '/iocs/indicators.csv', encoding='utf-8')))
out = []
for i, x in enumerate(rows):
    if not (set(x['framework'].split()) & {'artex','cyberstrikeai','cairn'}): continue
    t, v = x['type'], x['value'].strip()
    ip = host = None
    if t in ('ipv4', 'ipv6'):
        try: ip = ipaddress.ip_network(v, strict=False)
        except ValueError: pass
    elif t == 'domain': host = v.lower()
    elif t == 'url': host = (urlparse(v).hostname or '').lower()
    elif t == 'docker_image' and '/' in v and '.' in v.split('/')[0]: host = v.split('/')[0].lower()
    if not ip and not host: continue
    hits = []
    for e in lists:
        if ip and e['type'] == 'cidr':
            if any(ip.version == n.version and ip.subnet_of(n) for n in e['nets']): hits.append(e['slug'])
        elif host and e['type'] in ('hostname', 'string'):
            parts = host.split('.')
            cands = {'.'.join(parts[k:]) for k in range(len(parts)-1)}
            if (e['type'] == 'hostname' and cands & e['vals']) or (e['type'] == 'string' and host in e['vals']): hits.append(e['slug'])
        elif host and e['type'] == 'substring':
            if any(s and s in host for s in e['vals']): hits.append(e['slug'])
    out.append({'row': i+2, 'type': t, 'value': v, 'warninglists': ';'.join(sorted(set(hits)))})
w = csv.DictWriter(open('warninglist_hits.csv', 'w', newline='', encoding='utf-8'), fieldnames=['row','type','value','warninglists'])
w.writeheader(); w.writerows(out)
hit = [o for o in out if o['warninglists']]
print(f"checked {len(out)} network indicators against {len(lists)} warninglists; {len(hit)} hit")
for o in hit: print(o['row'], o['type'], o['value'], '->', o['warninglists'][:160])
