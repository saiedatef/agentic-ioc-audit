#!/usr/bin/env python3
"""Apply the 9 December 2026 correction to the graded indicator set.
Usage: apply_correction.py <indicators-graded.csv (first version)> <fairness-check.csv> <out_dir>
Writes indicators-graded.csv, alerting-set.csv and summary.json into out_dir."""
import csv, json, os, sys, collections
graded, fair, out = sys.argv[1:4]
g = list(csv.DictReader(open(graded, encoding='utf-8')))
f = {r['row']: r for r in csv.DictReader(open(fair, encoding='utf-8'))}
ALERT = ('alert/block', 'alert', 'alert (framework artifact)')
for r in g:
    u = f[r['row']]
    conf = u['upstream_confidence']
    r['upstream_confidence'] = conf
    r['upstream_review_by'] = u['upstream_review_by']
    r['fairness_verdict'] = u['fairness_verdict']
    s, kind = r['trace_status'], r['evidence_kind']
    if s in ('contradicted', 'contradicted_attribution'):
        if conf == 'low':
            r['trace_status'] = 'withdrawn'
            r['use_tier'] = 'context only (upstream rates low)'
        else:
            r['trace_status'] = 'open_confidence_level'
            r['use_tier'] = 'context only (open: upstream rates medium)'
    elif s == 'unverifiable_framework_link':
        r['trace_status'] = 'open_framework_link'
        r['use_tier'] = 'open: malicious per Fortinet; ARTEX link single-source'
    elif s == 'unverifiable':
        if kind == 'AUTHOR': r['trace_status'] = 'single_source'
        elif r['row'] == '164': r['trace_status'] = 'range_summary'
        else: r['trace_status'] = 'not_reproduced'
    if r['trace_status'] in ('single_source', 'not_reproduced', 'range_summary'):
        r['use_tier'] = 'hunt-only (single-source or not reproduced)'
    if r['use_tier'] in ALERT:
        if conf == 'low':
            r['use_tier'] = 'context only (upstream rates low)'
        elif r['use_tier'] == 'alert/block':
            r['use_tier'] = 'alert; block only after baselining' if conf == 'medium' else 'alert/block'
os.makedirs(out, exist_ok=True)
cols = list(g[0].keys())
alerting = [r for r in g if r['use_tier'] in ('alert/block', 'alert', 'alert (framework artifact)', 'alert; block only after baselining')]
for name, rows in (('indicators-graded.csv', g), ('alerting-set.csv', alerting)):
    with open(os.path.join(out, name), 'w', newline='', encoding='utf-8') as fh:
        w = csv.DictWriter(fh, fieldnames=cols); w.writeheader(); w.writerows(rows)
summary = {'rows': len(g), 'alerting_set': len(alerting),
           'alerting_by_upstream_confidence': collections.Counter(r['upstream_confidence'] for r in alerting),
           'trace_status': collections.Counter(r['trace_status'] for r in g),
           'use_tier': collections.Counter(r['use_tier'] for r in g)}
json.dump(summary, open(os.path.join(out, 'summary.json'), 'w'), indent=1)
print(json.dumps(summary, indent=1))
