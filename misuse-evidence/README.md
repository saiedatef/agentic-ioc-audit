# Misuse evidence: which agentic attack frameworks are actually used in attacks

Read on 8 Dec 2026 against `ThreatDefence/agentic-attack-detections` (`iocs/indicators.csv`).

Labels:

- **[V]** verified: read in the primary source or in the code
- **[A]** assumption or the author's assessment
- **[U]** unconfirmed: claimed, but the basis isn't shown or couldn't be checked

**How this part was checked.** The 13 primary reports in `sources.md` were read once and summarised, without exact-match checks, so statements about what a report says or omits carry less assurance than the exact-match checks in `../indicators/`. The source-code rows were checked with `git grep` at the commits shown.

Files: `framework-evidence.csv` (all 67 frameworks), `source-code-observations.csv`, `behaviour-data-source-map.csv`, `sources.md`.

## 1. Real-world misuse vs. source code only

**Corrected 9 December 2026.** The first version presented the points below as findings about the upstream repository. Upstream states most of them itself: its README marks each framework that has "No public report of use in an attack. Covered from its source code", and says its rules are "Read from code, not run". This section now reports the same facts as a count.

Of the 67 frameworks in `indicators.csv`, 52 cite no source other than ThreatDefence [V]. Four have documented misuse where the report shows how the framework was identified: ARTEX, CyberStrikeAI, Cairn and Hermes [V for the count; the reports were read without exact-match checks].

| Group | Frameworks | Count |
|---|---|---|
| Misuse documented, with the basis shown | ARTEX, CyberStrikeAI, Cairn, Hermes | 4 |
| Reported in the wild, thin detail | PentAGI | 1 |
| Single source | Strix (Gambit only) | 1 |
| Weak (chatter or a bare mention) | HexStrike | 1 |
| Experimentation only | Agent Zero | 1 |
| Shares an indicator with another framework; no report about it | numasec, hexstrike-redteam, aria-x, burp-ai-agent, h-pentest, pentest-harness, clearwing | 7 |
| Covered from source code only, as upstream states | the rest | 52 |

### Notes on reading the upstream file

1. **The `actor` column is a label** [A]. It reads "X operators" for every framework, including those with no reported use. It is not an attribution, and upstream does not present it as one.

2. **A third-party source on a row does not mean the report names every framework tagged on it** [V]. Upstream tags a shared value with each framework that uses it. Examples: `webhook.site` is tagged ARTEX and numasec with GTIG as the source, and model-API domains are tagged with several frameworks with the FBI FLASH as the source. Upstream rates those rows low and describes them as legitimate services. The first version of this page called the numasec row a "contradicted citation". That was wrong.

3. **Two third-party reports don't show their basis** [U].
   - Microsoft "assesses" that Storm-0940 used ARTEX.
   - JPCERT Case E names Cairn, CyberStrikeAI and ARTEX.
   - Neither says how the framework was identified. The misuse itself is real; the framework label in those two reports is unconfirmed.

### Source-code check

| Framework | Repo checked | What the code confirms |
|---|---|---|
| ARTEX | `BaaRai/ARTEX` @ `3e86d96` (7 Dec 2026) | Self-identifying user agents appear only in update and knowledge-build traffic. Attack traffic leans on Playwright, nmap, nuclei, ffuf and sqlmap. A browser-style UA with no platform token (`Mozilla/5.0 Chrome/156.0.0.0 Safari/537.36`) sits in the intercept module; whether it reaches targets is [U] until a lab capture. ReversingLabs reports that the original repo was deleted. `BaaRai/ARTEX` was reachable on 8 Dec 2026; whether it is the original, a restore or a re-upload is [U]. |
| CyberStrikeAI | `Sycun/CyberStrikeAI` @ `1493410` | The `X-Implant-Token` header is in the C2 listener code, which matches Kaspersky's artifact [V]. Self-identifying UAs include `CyberStrikeAI-WebShell/1.0` [V]. `AIPentest/CyberStrikeAI`, which the repo cites 1,823 times, now asks for credentials (removed or private) [V]. Which fork the reported actors ran is [U]. |
| Cairn | `oritera/Cairn` @ `8e7e0ea` | The panel title "Cairn" on port 8000 matches NorForge's scan results [V]. Workers drive Codex, Claude Code and Pi, which matches NorForge's worker names [V]. Cairn orchestrates general coding agents, so on the wire its workers look like those agents [A]. |
| Hermes | `NousResearch/hermes-agent` @ `f262004e` | A general-purpose agent. A keyword search found no offensive tooling and no auto-approve keys [V for the terms searched]. Offensive use comes from the operator's prompts and tools, so a Hermes fingerprint would flag legitimate users [A]. |
| PentAGI | `vxcontrol/pentagi` @ `bfe9bf1` | UA `PentAGI/1.0`, Docker API and Ollama references [V]. Not shortlisted. |

## 2. Framework-agnostic behaviours worth detecting

**The point the reports make together:** each technique is standard. What makes these intrusions agentic is speed, breadth and persistence across many targets at once [V across Microsoft, Elastic, Kaspersky, GTIG and NorForge]. So the deep work is mostly tempo and fan-out features on telemetry most SOCs already have, not new strings.

On evasion cost: tempo rules can be evaded by throttling, but throttling gives up the speed that makes the agent worth running [A].

| ID | Behaviour | Evidence (primary) | Main data source | Priority | Why |
|---|---|---|---|---|---|
| B1 | Machine-speed password spray (cloud + AD) | Microsoft: peak 2,900 failures/min. GTIG: bursts of 2–25 s [V] | Entra sign-ins; DC 4771/4625 | High | Hard numbers to calibrate against; cheap to run. |
| B2 | Workload-identity abuse at machine speed | Microsoft: 200+ SP sign-ins in under 4 min, SP self-assigns Global Admin, Key Vault bulk reads [V] | Entra SP sign-ins + audit; Key Vault | High | Service principals are poorly watched in most tenants [A]. |
| B3 | Stolen AWS credentials used at machine speed | Elastic: 56 userData reads in 141 ms; decrypt to SendCommand in 29 s. Datadog: secret search in logs [V] | CloudTrail | High (if AWS is in scope) | Sub-second tempo is very hard to produce by hand. |
| B4 | Agent-driven probing and exploitation of web apps | JPCERT, Datadog, NorForge, FBI [V] | Web/WAF logs | Medium | Internet scanning is constant background noise. The agentic signal is narrower: placeholder paths, Playwright pre-checks, then targeted exploitation [A]. |
| B5 | Web-tier compromise: web shells, web/DB service spawning shells | CrowdStrike, GTIG, Kaspersky, Hunt.io, NorForge [V] | XDR on web/DB servers | High | Every source converges here; it holds regardless of framework or model. |
| B6 | Windows/AD post-exploitation at machine tempo | Kaspersky: persistence in 2 min; Kerberoast, DCSync, LSASS via comsvcs. CrowdStrike, FBI [V] | XDR on endpoints + DC Security | High | Existing EDR rules catch the techniques. The new value is the tempo and sequence correlation across them [A]. |
| B7 | Agent runtime inside the defended estate: auto-approve agent CLI, model-API egress from servers, agent spawning attack tools | Unit 42, NorForge, FBI [V] | XDR process + proxy | Conditional | In every report read, the agents ran on attacker infrastructure, not victim hosts [V]. This fires only if the agent runs inside the defended estate (an attacker VM in the cloud, a compromised developer box, an insider). The FBI lists outbound LLM API calls as an indicator without saying from which side [U]. |
| B8 | OOB, webhook and tunnel egress | GTIG: 491 rotating webhook.site URLs. FBI, CrowdStrike: Chisel, SoftEther. Kaspersky: dnslog.cn [V] | DNS + proxy | Medium–High | Cheap, and benign use of these services from servers is rare [A]. Needs DNS logs. |

### Left out

**MCP and assistant-file probing.** None of the 13 reports read documents attackers probing MCP endpoints or assistant config files [V]. It is left out until a primary source shows it.
