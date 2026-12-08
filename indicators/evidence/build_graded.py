import csv, json, subprocess, os, datetime as dt, collections
REPO='/work/upstream'
SRC='/work/fwsrc'
TODAY=dt.date(2026,12,8)
rows=list(csv.DictReader(open(REPO+'/iocs/indicators.csv',encoding='utf-8')))
R=json.load(open('results.json'))
code={r['row']:r for r in csv.DictReader(open('code_check.csv',encoding='utf-8'))}
ovr=json.load(open('code_overrides.json'))
wl={r['row']:r['warninglists'] for r in csv.DictReader(open('warninglist_hits.csv',encoding='utf-8'))}
# rows missing in source checks
missing={}
for u,res in R.items():
    for m in res['missing']: missing[(u,m)]=True
def in_code(v):
    hits=[]
    for d in ('ARTEX','Cairn','CyberStrikeAI','antifox'):
        if len(v)<6: continue
        g=subprocess.run(['git','-C',os.path.join(SRC,d),'grep','-F','-l','-I','-e',v,'HEAD'],capture_output=True,text=True).stdout
        if g.strip(): hits.append(d)
    return hits
B={'CrowdStrike','Microsoft','Google Threat Intelligence Group','FBI FLASH-20261113-001','JPCERT/CC JPCERT-AT-2026-0030','Kaspersky','Elastic Security Labs','Datadog Security Labs','Wiz Research','Cisco Talos and ReversingLabs','ReversingLabs','Fortinet','Arctic Wolf Labs','Team Cymru','Censys','Dragos','ExtraHop','Eye Security'}
C={'NorForge','Gambit Security','Scutum (BitForest) WAF Tech Blog','RST Cloud','Huntback','Spectrum Security','Threat Landscape','BadByte, via e2e-assure','D4 Project Plum','PenTestIT','MalwareMustDie MMD-072-2026'}
LEGIT={114,115,116,117,118,119,120,189,190,421}
GENERIC={354,359,361,363,366,367,231,233,234,376,35,287,288,289,290,244,245,246,247,248,286,63,212,230,369,239,441,442,203,204,205,206,207,208,121,122,123,46,33}
EXPOSED_SRC={'RST Cloud','Threat Landscape','D4 Project Plum','Spectrum Security'}
out=[]
for i,x in enumerate(rows):
    if not (set(x['framework'].split()) & {'artex','cyberstrikeai','cairn'}): continue
    r=i+2; s=x['source']; t=x['type']; v=x['value']; ctx=x['context']
    rec={'row':r,'framework':x['framework'],'type':t,'value':v,'source':s,'source_url':x['source_url'],'reported':x['reported'],'repo_confidence':x['confidence']}
    note=[]
    if s.startswith('ThreatDefence review') and s!='ThreatDefence review of open container registries in internet scan data':
        c=code[str(r)]; o=ovr.get(str(r))
        if o: trace,why=o
        else: trace,why='verified_code',f"Found at HEAD of {c['checked_repo']} ({c['head']}): {c['where'][:80]}"
        if 'AIPentest' in x['source_url']: why+=' | cited repo AIPentest/CyberStrikeAI is gone; checked Sycun/CyberStrikeAI (history starts 2025-11-08)'
        method='git grep / pickaxe on framework source'; kind='CODE'; adm='A1' if trace=='verified_code' else ('A6' if trace=='unverifiable' else 'A5')
        note.append(why)
    elif s.startswith('ThreatDefence') and s!='ThreatDefence and Fortinet':
        u=x['source_url']; trace='unverifiable'; kind='AUTHOR'; adm='F6'; method='repo authors\' own article/claim'
        if s=='ThreatDefence review of open container registries in internet scan data':
            note.append('Repo authors\' own internet-scan claim; no published evidence')
        else:
            note.append('Only source is ThreatDefence (repo author): "our SOC saw" claim, uncheckable')
        if r in (177,178,179): note.append('Value also published by Fortinet (MS-SQL Gh0st/XMRig campaign); Fortinet does not link it to ARTEX'); trace='contradicted_attribution'; kind='OUT_OF_SCOPE'; adm='B2 (malicious) / F6 (ARTEX link)'
    else:
        u=x['source_url']; res=R.get(u,{})
        method=res.get('method','')
        if (u,r) in missing:
            trace='unverifiable'; note.append(res.get('note','not found in source text'))
        else:
            trace='verified_source'
            if res.get('note'): note.append(res['note'])
        src_rel='B' if s in B else ('C' if s in C else 'F')
        if s=='Fortinet' or s=='ThreatDefence and Fortinet':
            kind='OUT_OF_SCOPE'; trace='contradicted_attribution' if trace=='verified_source' else trace
            note.append('Fortinet reports the MS-SQL Gh0st RAT/XMRig campaign and does not mention ARTEX; ARTEX link is ThreatDefence-only')
            adm='B2 (malicious) / F6 (ARTEX link)'
        elif r in LEGIT: kind='LEGIT'; adm=src_rel+'1'
        elif s in EXPOSED_SRC or (s=='ReversingLabs' and t=='ipv4') or (s=='Cisco Talos and ReversingLabs' and t=='ipv4') or 'not proof of malicious use' in ctx or s=='Team Cymru' and r!=398:
            kind='INF_EXPOSED'; adm=src_rel+'3'
        else:
            kind='OBS'; adm=src_rel+'2'
        if s=='Microsoft' and r in (66,67,68,69,70,71,24): note.append('Microsoft "assesses" ARTEX; basis for the framework label not shown')
        if s=='JPCERT/CC JPCERT-AT-2026-0030': note.append('JPCERT names Cairn/CyberStrikeAI/ARTEX without saying how they were identified')
        if trace=='verified_source' and t in ('user_agent','string','http_header','file_name','file_path','uri_string') and kind=='OBS':
            h=in_code(v)
            if h: note.append('also present in framework code: '+','.join(h)); adm=adm[0]+'1'
        if trace=='unverifiable': adm=src_rel+'6'
    # specificity
    if kind=='LEGIT' or r in GENERIC or r in (235,236,237,238,213,214): spec='low'
    elif t in ('sha256','md5') or t in ('user_agent','http_header','string','uri_string','file_path','docker_image','favicon_mmh3') : spec='high'
    elif t in ('domain','url'): spec='high'
    elif t in ('ipv4','ipv6'): spec='medium'
    else: spec='medium'
    # ttl
    rep=dt.date.fromisoformat(x['reported'][:10]) if len(x['reported'])>=10 else dt.date.fromisoformat(x['reported'][:7]+'-01')
    if t in ('ipv4','ipv6'): ttl=30 if kind=='INF_EXPOSED' else 90
    elif t in ('domain','url'): ttl=180
    elif t in ('sha256','md5'): ttl=730
    else: ttl=365
    exp=rep+dt.timedelta(days=ttl)
    w=wl.get(str(r),'')
    known_good = kind=='LEGIT' or any(k in w for k in ('top1m','top10k','tranco','alexa','crux')) and t in ('domain','url') and r not in (111,267,276,169,170,174,176,177,178,179)
    # tier
    if trace in ('unverifiable',) or kind=='AUTHOR': tier='hunt-only (unverified)'
    elif trace=='contradicted_attribution' and kind=='OUT_OF_SCOPE': tier='exclude from framework sets (verified malicious elsewhere)'
    elif trace=='contradicted_attribution': tier='exclude (not framework-specific)'
    elif kind=='LEGIT' or spec=='low': tier='context only'
    elif kind=='INF_EXPOSED': tier='hunt (exposed console; not proof of misuse)'
    elif kind=='CODE': tier='alert (framework artifact)' if spec=='high' else 'hunt'
    elif kind=='OBS': tier='alert/block' if t in ('ipv4','ipv6','domain','url','sha256','md5') else 'alert'
    else: tier='hunt'
    if ('VPN exits' in ctx or 'Proxy addresses' in ctx or 'Residential proxy' in ctx) and tier.startswith('alert'):
        tier='hunt (shared VPN/proxy egress: never block)'
    if r==164: note.append('Repo aggregation of a range: Talos lists 245 individual 92.255.57.x addresses but not the /24 itself. Hunt on the range, block only listed addresses')
    if (tier.startswith('alert') or tier.startswith('hunt (exposed')) and exp<TODAY and t in ('ipv4','ipv6','domain','url'): tier='retro-hunt only (expired)'
    elif tier.startswith('alert') and exp<TODAY: tier='retro-hunt only (expired)'
    if w and t in ('ipv4','ipv6') and tier.startswith('alert/block'): note.append('shared hosting/cloud range per MISP warninglist ('+w[:60]+'): block only until expiry')
    if w and t in ('domain','url') and r in (111,): note.append('parent eu.cc is a free-subdomain service on top lists: match the full FQDN only')
    if w and r in (267,276): note.append('on Cloudflare top lists because the skimmer is injected into many shops: still malicious')
    if w and r in (169,170,174,176,177,178,179): note.append('vietnam852.com appears in Tranco')
    rec.update({'trace_status':trace,'trace_method':method,'evidence_kind':kind,'admiralty':adm,'specificity':spec,'misp_warninglists':w,'expires':exp.isoformat(),'use_tier':tier,'notes':' | '.join(note)})
    out.append(rec)
os.makedirs('out',exist_ok=True)
f=list(out[0].keys())
with open('out/indicators-graded.csv','w',newline='',encoding='utf-8') as fh:
    wr=csv.DictWriter(fh,fieldnames=f); wr.writeheader(); wr.writerows(out)
print('rows',len(out))
for k in ('trace_status','evidence_kind','use_tier','specificity'):
    print(k, collections.Counter(o[k] for o in out).most_common())
print(collections.Counter((o['framework'].split()[0],o['use_tier']) for o in out).most_common())

# Final relabel (run after the build): framework link vs value verification
o=list(csv.DictReader(open('out/indicators-graded.csv',encoding='utf-8')))
for x in o:
    if x['evidence_kind']=='OUT_OF_SCOPE': x['trace_status']='unverifiable_framework_link'
    if x['trace_status']=='contradicted_attribution': x['trace_status']='contradicted'
for name,rows in (('indicators-graded.csv',o),('alerting-set.csv',[x for x in o if x['use_tier'] in ('alert/block','alert','alert (framework artifact)')])):
    with open('out/'+name,'w',newline='',encoding='utf-8') as fh:
        w=csv.DictWriter(fh,fieldnames=list(o[0].keys())); w.writeheader(); w.writerows(rows)
