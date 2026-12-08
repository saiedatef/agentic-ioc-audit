# Primary reports read (8 Dec 2026)

"Basis shown" = the report explains how it tied the activity to the framework.

| Report | Framework(s) | Basis shown | Link |
|---|---|---|---|
| CrowdStrike, VAPOR PANDA uses ARTEX (29 Oct 2026) | ARTEX | Yes: recovered controller, transcripts, operator instructions | https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/ |
| Google Threat Intelligence Group, ARTEX and friends | ARTEX, PentAGI, HexStrike, Cairn, AgentZero | ARTEX yes (Mandiant IR); others named with little or no detail | https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks |
| FBI FLASH-20261113-001 (13 Nov 2026, TLP:CLEAR) | ARTEX only | Yes, mostly observed activity | https://www.ic3.gov/CSA/2026/261113.pdf |
| Microsoft, Storm-0940 uses ARTEX (21 Oct 2026) | ARTEX | No: "assesses" ARTEX use; basis not in this post | https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/ |
| Datadog Security Labs, ARTEX in AWS | ARTEX | Indicator-based: user agents, IPs, console title | https://securitylabs.datadoghq.com/articles/artex-agentic-attacks-aws-environments/ |
| Kaspersky Securelist, CyberStrikeAI attacks (2 Nov 2026) | CyberStrikeAI | Yes: certificate, implant build metadata, X-Implant-Token | https://securelist.com/cyberstrikeai-attacks/121715/ |
| Elastic Security Labs, CyberStrikeAI AWS intrusion (13 Nov 2026) | CyberStrikeAI | Infrastructure only; cannot prove an LLM decided | https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion |
| Team Cymru, Tracking CyberStrikeAI usage (2 Mar 2026) | CyberStrikeAI | One IP linked to FortiGate campaign (banner + NetFlow); 20 others not | https://www.team-cymru.com/post/tracking-cyberstrikeai-usage |
| Unit 42, autonomous AI cyber attack campaign | Hermes (+ Codex, Claude Code, Qwen Code limited) | Yes: actor's exposed server | https://unit42.paloaltonetworks.com/autonomous-ai-cyber-attack-campaign/ |
| Hunt.io, Thailand MoF targeted with Hermes | Hermes | Open directory; attribution low-to-medium; not a confirmed incident | https://hunt.io/blog/thailand-ministry-finance-targeted-with-hermes-ai-agent |
| Gambit Security, AI agents vs online retailers (22 Sep 2026) | Hermes, Strix, Cairn | Yes: staging server; some AI-generated claims flagged as unverifiable | https://gambit.security/blog-posts/autonomous-ai-agents-online-retailers-25-a-company |
| NorForge, Inside Cairn | Cairn | Yes: panels, exposed worker directory, live web shell | https://norforge.com/blog/inside_cairn |
| JPCERT/CC JPCERT-AT-2026-0030 Case E | Cairn, CyberStrikeAI, ARTEX | No: "confirmed" from information provided, no fingerprint given | https://www.jpcert.or.jp/at/2026/at260030.html |
