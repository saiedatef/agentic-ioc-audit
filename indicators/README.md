# Indicator check: ARTEX, CyberStrikeAI, Cairn

- Source: `ThreatDefence/agentic-attack-detections` at commit `35a22c7`, file `iocs/indicators.csv`.
- Checked 8 December 2026. Corrected 9 December 2026.

Labels:

- **[V]** verified
- **[A]** assumption or the author's assessment
- **[U]** unconfirmed

Every number in this file comes from `indicators-graded.csv`, `../correction/fairness-check.csv` or `evidence/`.

## Correction, 9 December 2026

The first version counted six indicators as "contradicted" and listed six findings about upstream. Most of that restated what upstream already says in its own `confidence` and `context` columns. Five of the six rows are withdrawn, and the alerting set drops from 215 to 200. The full comparison is in [`../correction/`](../correction/).

## Result

**394 indicators traced. 354 are where upstream says they come from. The audit and upstream agree that 200 are worth alerting on [V].**

### Trace result

| `trace_status` | Rows | Meaning |
|---|---|---|
| `verified_source` | 281 | Value found verbatim in the cited third-party report (defang-normalised exact match), or in the IOC file the report links to |
| `verified_code` | 73 | Value found in the framework's own source code, or assembled there from parts (file and line in `notes`) |
| `single_source` | 18 | Upstream's own observation, as its source column says. Not independently checkable. |
| `open_framework_link` | 13 | MS-SQL Gh0st RAT and XMRig campaign rows tagged ARTEX. Malicious per Fortinet; the ARTEX link has one source. |
| `withdrawn` | 5 | Rows the first version called contradicted. Upstream rates them low, the level it uses for common or legitimate values. |
| `not_reproduced` | 2 | The ARTEX favicon hash (row 211) and a console title (row 65) |
| `open_confidence_level` | 1 | Row 235: upstream says ordinary Claude Code users send it, and rates it medium |
| `range_summary` | 1 | Row 164: a /24 that upstream describes as a summary of listed addresses |

### Use tiers

| `use_tier` | Rows | Rule |
|---|---|---|
| `alert/block` | 33 | Verified, observed in a reported intrusion, network or hash, and upstream rates it high |
| `alert; block only after baselining` | 51 | Same, but upstream rates it medium. Upstream's rule for medium: never drop before baselining. |
| `alert` | 68 | Verified host or string artifact |
| `alert (framework artifact)` | 48 | Verified in framework code. These fire on anyone running the tool, your own red team included. |
| `context only (upstream rates low)` | 20 | 15 rows the first version put in the alerting set, and the 5 withdrawn rows |
| `context only` | 47 | Legitimate services, generic strings, ports, ASNs. Upstream rates 27 of these low; the audit is stricter on the other 20. |
| `hunt (exposed console; not proof of misuse)` | 51 | Internet-scan finds of running consoles. Upstream rates 14 low and 36 medium. |
| `hunt (shared VPN/proxy egress: never block)` | 12 | Upstream's own context names the VPN or proxy |
| `hunt` | 5 | Verified, medium specificity |
| `retro-hunt only (expired)` | 24 | 21 are past upstream's own review date. 3 use this audit's shorter expiry. |
| `hunt-only (single-source or not reproduced)` | 21 | See the trace table |
| `open: malicious per Fortinet; ARTEX link single-source` | 13 | Use as general malware indicators |
| `context only (open: upstream rates medium)` | 1 | Row 235 |

### Alerting set by upstream confidence

| Upstream confidence | Rows |
|---|---|
| High | 108 |
| Medium | 92 |

## Open findings

A finding is confirmed only when upstream accepts it or a replayable artifact proves it.

1. **Row 235** [V that the row is in `feeds/user_agents.txt`; A that it belongs at low]. Claude Code's page-fetch user agent is rated medium while its context says ordinary Claude Code users send it. Upstream rates the other agent CLI user agents low, and its own Sigma rule for this string is level low.
2. **The 13 MS-SQL rows** [V]. Rows 169–187 cover vietnam852, zhzy999 and jiancai008, the Gh0st RAT and XMRig hashes and the scheduled-task names. Fortinet (12 November 2026) reports the campaign and does not mention ARTEX. The ARTEX link is ThreatDefence's own observation of 20 November, and upstream's article says Fortinet does not make that link.
3. **Two values not reproduced** [U]. The favicon hash in row 211 does not match any favicon in the ARTEX history checked. The console title in row 65 is not in the Censys page text and may sit inside a screenshot.

## What this file adds to upstream's

- `trace_status` and `trace_method`: where each value was found.
- `admiralty`: a source-reliability and information-credibility grade.
- `misp_warninglists`: 88 of 203 network indicators hit a list, most only `datacenter-ipv4`.
- `expires`: a shorter expiry than upstream's 180-day review date. IP: 90 days (30 for exposed consoles); domain and URL: 180; hash: 730; strings: 365. A policy choice [A], not a standard.
- `upstream_confidence`, `upstream_review_by`, `fairness_verdict`: upstream's own rating beside the audit's.

## Method

| Step | How | Evidence file |
|---|---|---|
| Code-derived (80 rows) | `git grep -F` at HEAD, then pickaxe (`git log -S`) over full history. Favicons hashed with mmh3 over base64, all historical versions. Composed strings checked by reading the code that builds them. Repos: `BaaRai/ARTEX` 3e86d96, `oritera/Cairn` 8e7e0ea, `Sycun/CyberStrikeAI` 1493410, `AntiFox-AI/antifox` deef065, `jiwoochris/artex-global` 06b36d7, `lqqyt2423/go-mitmproxy` v1.9.2 | `evidence/code_check.csv`, `code_overrides.json`, `code_check.py` |
| Third-party (312 rows, 33 sources) | Rendered page text in a real browser, plus link targets and code blocks. Lower-cased, de-fanged, whitespace collapsed, exact substring match; IPs matched with digit boundaries. GitHub-hosted lists read raw. | `evidence/results.json`, `sources_js.json`, `ck.json` |
| FBI FLASH PDF (5 rows) | Read from the PDF text without the exact-match script. **Lower assurance than exact match** [A]. | `evidence/results.json` |
| Warninglists | 233 MISP warninglists at `8bd2048` (6 December 2026) | `evidence/warninglist_hits.csv`, `wl_check.py` |
| Upstream's own rating | Each verdict compared with upstream's `confidence`, `context` and `review_by`, and with its shipped feed files | `../correction/fairness-check.csv`, `fairness.py` |
| Correction | First-version file to corrected file | `../correction/apply_correction.py` |

## Limits

1. **"Verified" means the value is in the cited source.** It does not mean the source's attribution is right. Microsoft's Storm-0940 posts and JPCERT Case E don't show how they identified the framework [U].
2. **The FBI PDF read** is not an exact match.
3. **The scripts in `evidence/` are kept as run.** Their paths point at the audit workspace and need changing before a re-run. The scripts in `../correction/` take paths as arguments.
4. **One upstream commit.** Upstream has added indicators since.

## Files

| File | Holds |
|---|---|
| `indicators-graded.csv` | All 394 rows, corrected |
| `alerting-set.csv` | The 200 rows the audit and upstream both rate worth alerting on |
| `summary.json` | Counts behind the tables above |
| `evidence/` | Raw verification results and the scripts that produced them |
