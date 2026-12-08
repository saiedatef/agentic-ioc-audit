# Agentic attack detections: an independent indicator check

A check of the indicators that [ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) publishes for three AI-driven attack frameworks: **ARTEX, CyberStrikeAI and Cairn**. Each indicator was traced to the report it cites or to the framework's own source code, compared with upstream's own confidence rating, and checked against the MISP warninglists.

**TLP:CLEAR** · Checked 8 December 2026 · Corrected 9 December 2026 · Upstream commit `35a22c7`

## Correction, 9 December 2026

The first version of this README listed six "findings worth knowing before you deploy the upstream rules" and counted six indicators as "contradicted". Most of that was unfair to upstream.

ThreatDefence already rates common or legitimate values **low**, says in each row's context when a value is shared with ordinary tools, keeps low rows out of its plain lists and Suricata address rules, and puts a review date on every address. I compared each value with its cited source and did not compare my verdicts with upstream's own `confidence` and `context` columns. That was my error.

What changed:

| First version said | Now |
|---|---|
| Four "Cairn" user agents are developer tools | Withdrawn for three. Upstream rates them low, the level it uses for agent CLI user agents. One remains open (finding 2). |
| Two "ARTEX" strings are go-mitmproxy defaults | Withdrawn. Upstream rates both low and says so itself. No rule uses them. |
| The model-API domains are legitimate | Withdrawn. That is upstream's own stated policy. |
| 52 of 67 frameworks cite no outside source | Withdrawn as a finding. Upstream's README says those frameworks are covered from source code only. |
| Most ARTEX addresses are exposed consoles; don't block | Reworded. Upstream already says never to drop a medium row before baselining. |
| 215 indicators fit for alerting or blocking | Corrected to 200. Fifteen were rows upstream rates low for reasons I had ignored. |

The row-by-row comparison is in [`correction/fairness-check.csv`](correction/fairness-check.csv).

## Result

| Check | Rows | Status |
|---|---|---|
| Value found in the report upstream cites | 281 | Verified |
| Value found in the framework's source code | 73 | Verified |
| Single-source: upstream's own observation, as its source column says | 18 | Not independently checkable |
| MS-SQL campaign rows tagged ARTEX | 13 | Open (finding 3) |
| Withdrawn "contradicted" rows | 5 | Upstream already rates them low |
| Other | 4 | Row 235 (finding 2); two values not reproduced (finding 4); one range that summarises listed addresses |

The audit and upstream agree that **200 of the 394 rows are worth alerting on**: 108 that upstream rates high and 92 it rates medium. Upstream's guidance applies to them: alert on high, baseline medium first, and drop only what has alerted on your traffic without a false positive.

## Findings

A finding is **confirmed** only when upstream accepts it or an artifact anyone can replay proves it. Until then it is **open**.

| # | Finding | Status |
|---|---|---|
| 1 | 354 of 394 values are where upstream says they come from: 281 in the cited report, 73 in framework code. | Open until the check runs for a stranger with one command |
| 2 | Row 235, Claude Code's page-fetch user agent, is rated medium. That puts it in `feeds/user_agents.txt` and the Sentinel sweep, although its context says ordinary Claude Code users send it. Upstream rates the other agent CLI user agents low. | Open |
| 3 | 13 rows from an MS-SQL Gh0st RAT and XMRig campaign are tagged ARTEX, 12 at high confidence. The ARTEX link rests on ThreatDefence's own observation. Fortinet, which reported the campaign, does not mention ARTEX, and upstream's article says so. | Open: a question for upstream, not an error shown |
| 4 | Two values could not be reproduced: the ARTEX favicon hash in row 211 and the console title in row 65. | Open |

## What upstream already does

Read this before using either repository.

- **Three confidence levels with rules for use.** High: alert. Medium: alert after baselining, or hunt. Low: context for another finding only.
- **Low rows stay out of the plain lists and the Suricata address rules.** They remain in the CSV, the Sentinel watchlist, the Zeek intel files and the STIX bundle, labelled low.
- **Every address has a review date** 180 days after it was reported, and expired addresses drop out of the lists.
- **It states its own limits**: most rules come from reading code, and the frameworks were not run.

## Contents

| Path | What it is |
|---|---|
| [`correction/`](correction/) | The fairness check behind this correction: every audit verdict beside upstream's own rating, and where each row lands in upstream's feeds |
| [`indicators/indicators-graded.csv`](indicators/indicators-graded.csv) | All 394 rows with trace result, source grade, warninglist hits and a shorter expiry date |
| [`indicators/alerting-set.csv`](indicators/alerting-set.csv) | The 200 rows the audit and upstream both rate worth alerting on |
| [`indicators/evidence/`](indicators/evidence/) | Raw check results and the scripts that produced them |
| [`misuse-evidence/`](misuse-evidence/) | Notes on which frameworks have documented real-world misuse, and eight behaviours mapped to data sources |
| [`lab/`](lab/) | Design for an emulation lab to record ground truth. Not yet run. |

## Method in short

| Check | How |
|---|---|
| Third-party indicators (33 sources) | Rendered page text in a browser, de-fanged and matched as exact substrings; raw files for GitHub-hosted lists |
| Code-derived indicators | `git grep` at HEAD and pickaxe over history in the framework repos; favicon hashes recomputed |
| Upstream's own rating | Each verdict compared with upstream's `confidence`, `context` and `review_by`, and with its shipped feed files |
| Known-good infrastructure | 233 MISP warninglists at commit `8bd2048`. 88 of 203 network indicators hit one, mostly datacentre ranges. |

## Limits

- **"Verified" means the value is in the cited source.** It does not mean the source's attribution is right.
- **Nothing here has been tested against live traffic.** The lab in `lab/` is a design that has not been run.
- **The misuse notes rest on one read of 13 reports without exact-match checks,** so they carry less assurance than the indicator trace.
- **The check is of one upstream commit.** Upstream has added indicators since.

## Author

**Saied** ([@saiedatef](https://github.com/saiedatef)): threat hunting and DFIR. Corrections, false-positive reports and pull requests are welcome.

## Licence and attribution

- Indicator data derives from `iocs/indicators.csv` in ThreatDefence/agentic-attack-detections, © 2026 ThreatDefence Pty Ltd and contributors, MIT licence ([`LICENSE-ThreatDefence-MIT.txt`](LICENSE-ThreatDefence-MIT.txt)). Each row keeps its original source and source URL.
- Scripts and CSV files in this repository: MIT ([`LICENSE`](LICENSE)).
- Write-ups (`*.md`): [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/legalcode).
- Quoted and cited third-party material remains the property of its owners.
