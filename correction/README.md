# Fairness check behind the 9 December 2026 correction

First version of the audit: published 8 December 2026. Its graded file is kept here as `indicators-graded.first-version.csv`. Upstream: `ThreatDefence/agentic-attack-detections` at `35a22c7`, the commit the audit used.

Labels: **[V]** verified in the files named · **[A]** assessment · **[U]** unconfirmed.

Files here:

- `fairness-check.csv`: one line per audited row, with upstream's rating and where the row lands in upstream's feeds.
- `fairness.py`: produces that file. Usage: `fairness.py <upstream_repo_dir> <indicators-graded.csv> <out_dir>`.
- `apply_correction.py`: turns the first version's graded file into the corrected one.
- `indicators-graded.first-version.csv`: the graded file as first published.

## Result

**Most of what the audit presented as findings, upstream already discloses or handles.** [V]

The audit put 174 of its 394 rows outside its alerting set and gave a reason for each. Compared with upstream's own `confidence`, `context` and `review_by`:

| Verdict | Rows | Meaning |
|---|---|---|
| Already disclosed or handled by upstream | 80 | Upstream rates the row low ("common or legitimate, context only"), names the VPN or proxy in its context, or has already expired it |
| Partly disclosed | 37 | 36 exposed-console addresses upstream rates medium ("alert after baselining, or hunt"); 1 Claude Code user agent upstream rates medium while saying ordinary users send it |
| Audit is stricter than upstream | 24 | A difference in standard, not an upstream error: 20 generic strings and ports, 1 console favicon hash, 3 shorter expiry dates |
| Disclosed as single-source | 18 | Upstream's source column names ThreatDefence. The audit wants a second source. |
| Open | 15 | 13 MS-SQL campaign rows tagged ARTEX; 2 values the audit could not reproduce |

The audit also erred in the other direction. **15 rows in its "fit for alerting or blocking" set are rows upstream rates low, with a stated reason the audit ignored** [V]:

| Rows | Value | Upstream's reason |
|---|---|---|
| 257–259 | Three Scutum addresses | "Not attributed to Cairn specifically" |
| 108–112, 20 | Five `artex.*` domains, one user agent | "Community-reported", no second source |
| 113 | `xcai.pro` | An AI model reseller the actor used |
| 190 | `api.keenable.ai` | An optional web search backend |
| 395, 396, 420 | Three CyberStrikeAI consoles | "Not seen in the AWS activity"; an exposed workspace |
| 449 | A .NET configuration class name | A generic string from one operator's PowerShell |

With those removed, the audit and upstream agree that **200 rows are worth alerting on** (108 high, 92 medium) [V]. Upstream's guidance for the 92 medium rows is to alert after baselining and never drop before that, so "fit for blocking" overstated them too.

## What upstream's feeds do with low-confidence rows

Read from `tools/build_feeds.py`, the README's Confidence section and `docs/threat-intelligence-platforms.md` [V].

| Feed | Low-confidence rows | Expired addresses (`review_by`, 180 days) |
|---|---|---|
| Plain lists (`ipv4.txt`, `domains.txt`, `urls.txt`, `user_agents.txt`, hashes) | Left out | Left out |
| Suricata address rules and datasets | Left out | Left out |
| Hand-written Suricata rules | In a separate hunting file, alert only | — |
| Sentinel watchlist | Included, with a confidence column. The shipped sweep hunt reads high and medium only. | Included |
| Zeek intel files | Included. The description starts with the level, for example "Cairn low: … Normal on developer machines". | Left out |
| STIX 2.1 bundle | Included as `anomalous-activity`, confidence 30. High and medium rows are `malicious-activity`. | Included, with `valid_until` |
| MISP import of the bundle | Arrives with the IDS flag on. Upstream's doc says so and tells you to filter `rarely-confident`. | — |

## Each public finding, restated as what a feed consumer would experience

| Published finding | Upstream's position | What a consumer experiences | Status |
|---|---|---|---|
| Four "Cairn" user agents are developer tools | Three are low, and the context says "Normal on developer machines". The fourth (row 235, Claude Code's page-fetch user agent) is medium, and its context says "Also sent by ordinary Claude Code users". | The three low rows reach only the Zeek intel file, the watchlist and STIX, labelled low. Row 235 is in `feeds/user_agents.txt` and the Sentinel sweep, so anyone matching that list flags every Claude Code user who fetches a page. Upstream's own Sigma rule for it is level low and its WAF rule is log-only, off by default. | 3 rows **withdrawn**. Row 235 **open**: by upstream's own table, agent CLI user agents are low. |
| Two "ARTEX" strings are go-mitmproxy defaults | Both low. Context: "Shared by every go-mitmproxy deployment" and "Shared with stock mitmproxy". | Nothing fires. The rows exist only in the watchlist and a Splunk lookup. They are not in the STIX bundle or any rule. | **Withdrawn** |
| The MS-SQL Gh0st RAT / XMRig infrastructure is not independently ARTEX | 12 rows high, 1 medium, tagged `artex`. The context of the co-sourced rows credits ThreatDefence's own observation of 20 November. Upstream's article says Fortinet does not link the campaign to ARTEX. | 10 of the 13 are in the plain lists and the ARTEX per-framework lists. A hit is real malware, but it arrives labelled ARTEX on one source's word. | **Open**. A question for upstream, not an error shown. |
| Most ARTEX addresses are exposed consoles; hunt, don't block | 14 low, 36 medium, 1 high. 14 contexts say "An exposed console is not proof of malicious use". The README says never drop a medium row before baselining. | 34 are in `ipv4.txt` and the Suricata address rules, which alert and never drop. Outbound contact is labelled command and control. | **Reworded**: upstream already says not to block. The audit adds only which rows come from scan data alone. |
| The model-API domains are legitimate | Low. The README names "AI model APIs" as its example of low. | Kept out of the plain lists. Matched only by two low policy rules. | **Withdrawn** |
| 52 of 67 frameworks cite no outside source | Upstream says so in its README: "Read from code, not run", and "No public report of use in an attack. Covered from its source code" for those frameworks. | — | **Withdrawn** as a finding. It is a fact upstream states. |
| 215 indicators fit for alerting or blocking, all verified | — | — | **Corrected** to 200, with upstream's baselining guidance. |
| "Graded, with expiry dates" | Upstream already has three confidence levels and a 180-day review date on every address. | — | **Reworded**: the audit adds a source grade and shorter expiry. It did not introduce either idea. |

## What the audit still adds

1. **Independent trace** [V]. 354 of 394 values were found where upstream says they come from: 281 in the cited report, 73 in framework code.
2. **Row 235** [V that it is in the plain list; A that it belongs at low].
3. **The 13 MS-SQL rows** [V that the ARTEX link has one source].
4. **Two values not reproduced** [U]: the ARTEX favicon hash in row 211 and the console title in row 65.
5. **Warninglist data** [V]: 88 of 203 network indicators sit in a MISP warninglist, most of them datacentre ranges.

## Why this was missed

The audit compared each value with its cited source. It never compared its own verdicts with upstream's `confidence` and `context` columns, although it read both. [V]

## Still to do

- Upstream has moved to `45971fa`: 103 new indicator rows from an FBI PSA and a decoys release. This check is of `35a22c7`.
- The two open questions (row 235 and the 13 MS-SQL rows) have not yet been raised with the maintainers.
