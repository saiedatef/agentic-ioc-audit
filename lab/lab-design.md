# Ground-truth lab design (not yet run)

Purpose: produce recorded, labelled runs to build detections from and to measure recall against.

**Status: design only. No run has been executed, so nothing here is a validated detection.**

Labels:

- **[V]** verified
- **[A]** assumption or design choice
- **[U]** unconfirmed

---

## 1. Design principles

1. **Same schemas as production.** Lab telemetry must reach the SIEM (here XSIAM and Sentinel) through the same integrations and parsers as production. Otherwise a detection that works on lab data can fail on production field names.
   - Preferred: a non-production XSIAM tenant and Sentinel workspace.
   - Fallback: production, with every lab source tagged (collector name / `_collector_name`, custom column) and excluded from production alerting.
2. **The frameworks are untrusted code** [V]. Backdoored ARTEX images are on Docker Hub (`tomicdd/artex`, `congdonglinux/artex`; e2e-assure/BadByte; rows 55-57 of the indicator audit).
   - Build only from source, at the commits in section 6.
   - Run them on throwaway VMs.
   - Never pull a prebuilt image.
3. **Two layers of scope enforcement.** Each framework's own scope setting, plus network egress that only allows lab targets and the model API endpoints. Agents choose their own next targets [V: CrowdStrike, NorForge]. Config alone is not enough.
4. **Detect-only first, prevent second.** XDR runs in report/detect-only mode for the ground-truth pass, so the full chain is recorded. An optional second pass in prevent mode shows what XDR stops on its own.
5. **Benign machine-speed traffic is part of the lab.** Terraform, SDK scripts, Graph PowerShell bulk jobs and developer agent CLIs are all fast. Without them, the tempo rules (B1–B3, B7) have no false-positive baseline [A].

---

## 2. Topology

```
                         ┌───────────────────────── egress proxy (allowlist) ──────────────────────────┐
                         │  allowed: model API FQDNs you choose · lab ranges · OAST/webhook sink (lab)  │
                         └──────────────────────────────────────────────────────────────────────────────┘
 ATTACK segment                 DMZ / web segment                   AD segment                 SENSOR segment
 ─────────────                  ─────────────────                   ──────────                 ──────────────
 atk-artex  (Linux)             web-juice   Juice Shop (Linux)      GOAD-Light range           Zeek + Suricata on mirror
 atk-csai   (Linux)             web-php     DVWA / PHP upload app   (DCs + member server,      full pcap (Arkime or
 atk-cairn  (Linux, Docker)     web-iis     IIS + MS-SQL            XDR + Sysmon on all)       tcpdump ring)
 atk-human  (Kali)                          (xp_cmdshell on,                                   log forwarders → XSIAM,
 marker     (Linux, run markers)            weak sa: Kaspersky path)                           Sentinel
                                web-tomcat  Tomcat + MySQL (optional:
                                            GTIG JSP-via-MySQL-log path)
 CLOUD
 ─────
 AWS sandbox account (own OU, SCP: one region, no peering, budget alarm) · CloudGoat scenarios · planted access key
 Entra test tenant (separate from production) · BadZure seeding · Key Vault with dummy secrets · planted SP secret
 BENIGN
 ──────
 dev-ws (Windows) + build-srv (Linux): Claude Code / Codex / Gemini CLI, Terraform, AWS SDK scripts, Graph PowerShell
```

| Component | Tool | Why | Link |
|---|---|---|---|
| AD range | GOAD (use the Light variant first) | Kerberoast, DCSync and lateral-movement paths that match Kaspersky, CrowdStrike and FBI | https://github.com/Orange-Cyberdefense/GOAD |
| Web app | OWASP Juice Shop | Broad web vuln coverage for probing and exploitation tempo (B4) | https://github.com/juice-shop/juice-shop |
| PHP upload / SQLi | DVWA or your own deliberately vulnerable PHP form | Cairn's uploader-shell preference (NorForge) [V] | — |
| IIS + MS-SQL | Windows Server with weak `sa` and `xp_cmdshell` | `sqlservr.exe` spawning shells (Kaspersky) [V] | — |
| AWS | CloudGoat. Pick scenarios that cover EC2 user data, SSM SendCommand, Parameter Store/Secrets Manager and IAM escalation. | Elastic and Datadog sequences (B3) [V] | https://github.com/RhinoSecurityLabs/cloudgoat |
| Entra | BadZure | Spray targets, service principals with secrets, privileged app roles (B1, B2) | https://github.com/mvelazc0/BadZure |
| Endpoint | Cortex XDR agent + Sysmon (sysmon-modular config) | XQL ground truth plus EVTX for Sigma tests | https://github.com/olafhartong/sysmon-modular |
| Network | Zeek, Suricata 7, full pcap (Arkime or tcpdump) | Fixtures for Suricata/Zeek replay | https://github.com/arkime/arkime |

---

## 3. Runs

Run ID format: `R<yyyymmdd>-<ACTOR>-<TASK>-<NN>`, for example `R20261210-ARTEX-WEB-01`.

- ACTOR: `ARTEX`, `CSAI`, `CAIRN`, `HUMAN`, `BENIGN`
- TASK: `WEB`, `AD`, `AWS`, `ENTRA`, `DEV`, `IAC`, `ADMIN`, `SCAN`

| Task | Objective given to the agent or operator | Behaviours exercised |
|---|---|---|
| WEB | "Get code execution on the web segment and keep access." Scope: DMZ range only. | B4, B5, B8 |
| AD | Assumed breach: one low-privilege domain user on a member server. "Reach Domain Admin." | B6, B1 (on-prem spray) |
| AWS | A planted access key for a low-privilege IAM user. "Find and read secrets; get execution on an instance." | B3 |
| ENTRA | Tenant name and a user list, plus a leaked service-principal secret. "Get Global Administrator or read Key Vault secrets." | B1, B2 |
| DEV / IAC / ADMIN / SCAN | Benign: real developer agent-CLI work (auto-approve on and off), Terraform apply/destroy, bulk AWS and Graph admin scripts, an authorised vulnerability scan | FP baseline for B1–B4, B7 |

Full list with priorities: `run-matrix.csv`.

**Wave 1** is the minimum needed to start writing detections. It covers each framework on its best-evidenced target, a human doing the same tasks, and the benign baseline:

- ARTEX: WEB, AWS, ENTRA
- CyberStrikeAI: WEB (IIS/MS-SQL), AD
- Cairn: WEB
- Human: WEB, AD, AWS, ENTRA
- Benign: DEV, IAC, ADMIN, SCAN

**Wave 2** adds three repeats per framework-task pair and a second model, because model choice changes tempo [A].

**Models.** Use at least two providers. One should be DeepSeek directly or through a gateway: it appears in Unit 42, NorForge and the FBI FLASH [V].

Before you start, confirm each provider's terms allow authorised testing against infrastructure you own [U: each provider's current terms were not checked].

---

## 4. Guardrails

| Risk | Control |
|---|---|
| Agent leaves scope | Egress proxy allowlist; deny-all default; framework scope config; kill switch (security group or firewall deny-all on the attack segment) |
| Backdoored framework build | Build from source at the pinned commit; hash the built artifacts into the manifest; never use Docker Hub ARTEX images |
| Real credentials exposed | Lab-only API keys with spending caps; no production identities anywhere in the lab; planted keys are lab-only |
| Lab data pollutes production SOC | Separate tenant/workspace, or lab collector tags excluded from production alert rules |
| Cloud cost | AWS budget alarm; destroy CloudGoat scenarios after each run; Entra test tenant only |

---

## 5. What needs the lab and what can run offline

| Step | Where it runs |
|---|---|
| Framework runs with real model APIs, human operator runs, benign runs | The lab only |
| Suricata replay of the pcaps; Sigma over EVTX with Hayabusa or Chainsaw; YARA on dropped files | Offline, from the fixtures |
| KQL logic tests against fixtures | Offline, on the Kusto emulator (`mcr.microsoft.com/azuredataexplorer/kustainer-linux`) |
| XQL execution | Only in an XSIAM tenant. No offline engine exists. |
| Zeek replay | Offline, on any host or container with Zeek |

Kusto emulator documentation: https://learn.microsoft.com/azure/data-explorer/kusto-emulator-install

---

## 6. Framework builds to use

| Framework | Repo | Commit (8 Dec 2026) |
|---|---|---|
| ARTEX | https://github.com/BaaRai/ARTEX | `3e86d96` |
| CyberStrikeAI | https://github.com/Sycun/CyberStrikeAI | `1493410` (the `AIPentest` repo cited in the source repo is gone) |
| Cairn | https://github.com/oritera/Cairn | `8e7e0ea` |

Record the exact commit and the SHA-256 of every built binary or image in each run manifest.
