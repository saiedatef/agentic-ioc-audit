#!/usr/bin/env python3
"""Compare each audit verdict with upstream's own confidence, context and review_by.
Usage: fairness.py <upstream_repo_dir> <indicators-graded.csv> <out_dir>"""
import csv, sys, os, collections, re
up_dir, graded, out = sys.argv[1], sys.argv[2], sys.argv[3]
ACTIVE_AS_OF = re.search(r'ACTIVE_AS_OF\s*=\s*"([0-9-]+)"', open(os.path.join(up_dir,'tools/build_feeds.py'),encoding='utf-8').read()).group(1)
up = list(csv.DictReader(open(os.path.join(up_dir,'iocs/indicators.csv'),encoding='utf-8')))
aud = list(csv.DictReader(open(graded,encoding='utf-8')))
PLAIN = {'ipv4','ipv6','domain','url','user_agent','sha256','md5'}
SWEEP = {'ipv4','user_agent','domain','md5','sha256'}
ALERT = ('alert/block','alert','alert (framework artifact)')
def claim(a):
    t, s = a['use_tier'], a['trace_status']
    if s == 'contradicted': return 'not framework-specific'
    if s == 'unverifiable_framework_link': return 'framework link unverified'
    if t.startswith('hunt-only'): return 'unverified'
    if t == 'context only': return 'context only, never alert alone'
    if t.startswith('hunt (exposed'): return 'exposed console, hunt not block'
    if t.startswith('hunt (shared'): return 'shared VPN/proxy egress, never block'
    if t.startswith('retro-hunt'): return 'expired'
    if t == 'hunt': return 'hunt'
    return ''
rows = []
for a in aud:
    u = up[int(a['row'])-2]
    assert u['value'] == a['value'], (a['row'], u['value'], a['value'])
    conf, ctx, rb = u['confidence'], u['context'], u['review_by']
    expired_up = bool(rb) and rb < ACTIVE_AS_OF
    c = claim(a); ctxl = ctx.lower()
    in_plain = u['type'] in PLAIN and conf != 'low' and not expired_up
    in_suri_ip = u['type'] == 'ipv4' and conf != 'low' and not expired_up
    in_sweep = u['type'] in SWEEP and conf in ('high','medium') and not expired_up
    in_zeek = not expired_up
    if not c:
        v = 'audit alerts on a row upstream rates low (context only)' if conf == 'low' else 'no problem claimed'
    elif c == 'not framework-specific':
        v = 'ALREADY DISCLOSED by upstream (low = common or legitimate, context only)' if conf == 'low' else 'PARTLY: upstream context says ordinary users send it, but rates it medium, so it is in the plain list and the sweep'
    elif c == 'context only, never alert alone':
        v = 'ALREADY DISCLOSED by upstream (low = context only)' if conf == 'low' else f'audit stricter than upstream ({conf})'
    elif c == 'exposed console, hunt not block':
        v = 'ALREADY DISCLOSED by upstream (low)' if conf == 'low' else ('PARTLY: upstream medium = alert after baselining or hunt, never drop before baselining' if conf == 'medium' else 'audit stricter than upstream (high)')
    elif c == 'shared VPN/proxy egress, never block':
        said = any(k in ctxl for k in ('vpn','proxy'))
        v = ('ALREADY DISCLOSED by upstream (context names VPN/proxy; ' + conf + ')') if said else f'audit stricter than upstream ({conf})'
    elif c == 'expired':
        v = 'ALREADY HANDLED by upstream (past review_by, dropped from lists, Zeek intel and Suricata)' if expired_up else 'audit stricter: shorter expiry than upstream review_by (policy choice, not an upstream error)'
    elif c == 'unverified':
        if a['row'] == '164': v = 'ALREADY DISCLOSED by upstream (context says it is a hosting range summarising listed addresses)'
        elif a['row'] in ('65','211'): v = 'OPEN: audit could not reproduce the value; not yet shown wrong'
        else: v = 'DISCLOSED as single-source (source column names ThreatDefence); audit applies a stricter standard'
    elif c == 'framework link unverified':
        v = 'OPEN: upstream tags artex at ' + conf + '; its article says Fortinet does not link the campaign to ARTEX, the CSV does not'
    else:
        v = 'no problem claimed'
    rows.append({'row':a['row'],'framework':a['framework'],'type':a['type'],'value':a['value'],'audit_trace':a['trace_status'],'audit_tier':a['use_tier'],'audit_claim':c,
                 'upstream_confidence':conf,'upstream_review_by':rb,'upstream_expired_as_of_'+ACTIVE_AS_OF:expired_up,'audit_expires':a['expires'],
                 'in_plain_lists':in_plain,'in_suricata_address_rules':in_suri_ip,'in_sentinel_sweep':in_sweep,'in_zeek_intel':in_zeek,'in_stix_and_watchlist':True,
                 'fairness_verdict':v,'upstream_context':ctx})
os.makedirs(out, exist_ok=True)
with open(os.path.join(out,'fairness-check.csv'),'w',newline='',encoding='utf-8') as fh:
    w = csv.DictWriter(fh, fieldnames=list(rows[0].keys())); w.writeheader(); w.writerows(rows)
print('ACTIVE_AS_OF', ACTIVE_AS_OF, '| rows', len(rows))
print('\nclaim x verdict:')
for (c,v),n in sorted(collections.Counter((r['audit_claim'] or '(alerting set)', r['fairness_verdict']) for r in rows).items()): print(f'{n:4d} | {c:38s} | {v}')
print('\naudit tier x upstream confidence:')
ct = collections.Counter((r['audit_tier'], r['upstream_confidence']) for r in rows)
for t in sorted({k[0] for k in ct}): print(f"{t[:52]:52s} high={ct[(t,'high')]:3d} medium={ct[(t,'medium')]:3d} low={ct[(t,'low')]:3d}")
al = [r for r in rows if r['audit_tier'] in ALERT]
print('\nalerting set:', len(al), 'upstream conf:', collections.Counter(r['upstream_confidence'] for r in al))
print('alerting rows upstream already expired:', sum(1 for r in al if r['upstream_expired_as_of_'+ACTIVE_AS_OF]))
